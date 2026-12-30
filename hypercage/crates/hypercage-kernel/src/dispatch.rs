//! Deny-by-default host-side Linux x86_64 syscall dispatcher (`#![forbid(unsafe_code)]`).

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hypercage_abi::errno::{
    self, E2BIG, EACCES, EAFNOSUPPORT, EAGAIN, EBADF, EBUSY, EFAULT, EFBIG, EINTR, EINVAL, EIO,
    ENAMETOOLONG, ENODEV, ENOENT, ENOMEM, ENOPROTOOPT, ENOSPC, ENOSYS, ENOTSOCK, ENOTTY, ENXIO,
    EOPNOTSUPP, EPERM, EPIPE, ERANGE, ESPIPE, ESRCH, ETIMEDOUT,
};
use hypercage_abi::memory::{GuestMemory, MemoryError};
use hypercage_abi::ratchet::{OuterSeccompTightening, PrivilegeRatchet};
use hypercage_abi::structs::{
    CapUserData, CapUserHeader, GuestRegs, LandlockNetPortAttr, LandlockPathBeneathAttr,
    LandlockRulesetAttr, LinuxEpollEvent, LinuxFlock, LinuxIovec, LinuxItimerspec, LinuxMsghdr,
    LinuxPollFd, LinuxRlimit, LinuxSigAction, LinuxSigInfo, LinuxSysinfo, LinuxTimespec,
    LinuxUtsname,
};
use hypercage_abi::syscall::{
    AF_NETLINK, AF_UNIX, ARCH_GET_FS, ARCH_SET_FS, AT_EMPTY_PATH, AT_FDCWD, AT_NO_AUTOMOUNT,
    AT_REMOVEDIR,
    AT_SYMLINK_NOFOLLOW, CAP_LAST_CAP, CAP_SETGID, CAP_SETPCAP, CAP_SYS_ADMIN,
    CAP_SYS_RESOURCE, CLOCK_BOOTTIME,
    CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW, CLOCK_REALTIME,
    CLOCK_REALTIME_COARSE, CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_FS,
    CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWTIME,
    CLONE_NEWUSER, CLONE_NEWUTS, CLONE_PARENT_SETTID, CLONE_SETTLS, CLONE_SYSVSEM, CLONE_THREAD,
    CLONE_VM, FIOASYNC, FIOCLEX, FIONBIO, FIONCLEX, FIONREAD, FUTEX_BITSET_MATCH_ANY, FUTEX_CLOCK_REALTIME,
    FUTEX_CMD_MASK, FUTEX_CMP_REQUEUE, FUTEX_LOCK_PI, FUTEX_LOCK_PI2, FUTEX_PRIVATE_FLAG,
    FUTEX_REQUEUE, FUTEX_TRYLOCK_PI, FUTEX_UNLOCK_PI, FUTEX_WAIT, FUTEX_WAIT_BITSET, FUTEX_WAKE,
    FUTEX_WAKE_BITSET, F_ADD_SEALS, F_GETFL, F_GETLK, F_GETOWN_EX, F_OFD_GETLK, F_OFD_SETLK,
    F_OFD_SETLKW, F_SEAL_WRITE, F_SETLK, F_SETLKW, F_SETOWN_EX, GRND_INSECURE, GRND_NONBLOCK,
    GRND_RANDOM, ITIMER_PROF, ITIMER_REAL, ITIMER_VIRTUAL,
    LANDLOCK_ACCESS_FS_ALL_READ, LANDLOCK_ACCESS_FS_ALL_WRITE, LANDLOCK_ACCESS_FS_EXECUTE,
    LANDLOCK_ACCESS_NET_BIND_TCP, LANDLOCK_ACCESS_NET_CONNECT_TCP,
    LANDLOCK_CREATE_RULESET_ERRATA, LANDLOCK_CREATE_RULESET_VERSION, LANDLOCK_RULE_NET_PORT,
    LANDLOCK_RULE_PATH_BENEATH, LINUX_CAPABILITY_VERSION_1,
    LINUX_CAPABILITY_VERSION_2, LINUX_CAPABILITY_VERSION_3,
    MAP_ANONYMOUS, MAP_DENYWRITE, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_NORESERVE, MAP_PRIVATE,
    MAP_SHARED, MAP_SHARED_VALIDATE, MAP_TYPE, MNT_DETACH, MNT_EXPIRE, MNT_FORCE, MSG_CMSG_CLOEXEC,
    MSG_CTRUNC, MSG_DONTWAIT, MSG_MORE, MSG_PEEK, MSG_TRUNC, O_ACCMODE, O_CLOEXEC, O_CREAT, O_TRUNC,
    O_WRONLY, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, PROT_WRITE, PR_CAPBSET_DROP,
    PR_CAPBSET_READ, PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, PR_CAP_AMBIENT_IS_SET,
    PR_CAP_AMBIENT_LOWER, PR_CAP_AMBIENT_RAISE, PR_GET_CHILD_SUBREAPER, PR_GET_DUMPABLE,
    PR_GET_NAME, PR_GET_NO_NEW_PRIVS, PR_GET_PDEATHSIG, PR_GET_SECCOMP, PR_GET_SECUREBITS,
    PR_GET_TIMERSLACK, PR_GET_TSC, PR_SET_CHILD_SUBREAPER,
    PR_SET_DUMPABLE, PR_SET_NAME,
    PR_SET_NO_NEW_PRIVS, PR_SET_PDEATHSIG, PR_SET_SECCOMP, PR_SET_SECUREBITS, PR_SET_TIMERSLACK,
    PR_SET_TSC, PR_SET_VMA, PR_SET_VMA_ANON_NAME, PTRACE_ATTACH, PTRACE_CONT, PTRACE_DETACH,
    PTRACE_GETEVENTMSG, PTRACE_GETFPREGS, PTRACE_GETREGS, PTRACE_GETREGSET, PTRACE_GETSIGINFO,
    PTRACE_INTERRUPT, PTRACE_KILL, PTRACE_LISTEN, PTRACE_PEEKDATA, PTRACE_PEEKTEXT,
    PTRACE_PEEKUSER, PTRACE_POKEDATA, PTRACE_POKETEXT, PTRACE_POKEUSER, PTRACE_SEIZE,
    PTRACE_SETFPREGS, PTRACE_SETOPTIONS, PTRACE_SETREGS, PTRACE_SETREGSET, PTRACE_SETSIGINFO,
    PTRACE_SINGLESTEP, PTRACE_SYSCALL, PTRACE_TRACEME, RLIMIT_AS, RLIMIT_CPU, RLIMIT_DATA,
    RLIMIT_FSIZE, RLIMIT_MEMLOCK,
    RLIMIT_NOFILE,
    RLIMIT_SIGPENDING, RLIM_NLIMITS, RUSAGE_CHILDREN, RUSAGE_SELF, RUSAGE_THREAD, RWF_APPEND,
    RWF_DSYNC, RWF_HIPRI, RWF_NOAPPEND, RWF_NOWAIT, RWF_SYNC, SCM_CREDENTIALS, SCM_RIGHTS,
    SECCOMP_FILTER_FLAG_LOG, SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC,
    SECCOMP_FILTER_FLAG_TSYNC_ESRCH, SECCOMP_GET_ACTION_AVAIL, SECCOMP_MODE_FILTER,
    SECCOMP_MODE_STRICT, SECCOMP_RET_ACTION_FULL, SECCOMP_RET_ALLOW, SECCOMP_RET_DATA,
    SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG,
    SECCOMP_RET_TRAP, SECCOMP_SET_MODE_FILTER, SECCOMP_SET_MODE_STRICT, SIGKILL, SIGPIPE,
    SIGSTOP, SIGSYS, SIGXFSZ, SIG_BLOCK, SIG_SETMASK, SIG_UNBLOCK, SIOCGIFINDEX, SI_TIMER, SI_TKILL,
    SI_USER, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM,
    SOL_SOCKET,
    SO_PASSCRED, SO_PEERCRED, SS_DISABLE, SS_ONSTACK, STATX_ATTR_MOUNT_ROOT, SYS_ACCEPT, SYS_ACCEPT4, SYS_ACCESS,
    SYS_ACCT, SYS_ADD_KEY, SYS_ADJTIMEX, SYS_ALARM, SYS_ARCH_PRCTL, SYS_BIND, SYS_BPF, SYS_BRK, SYS_CACHESTAT,
    SYS_CAPGET,
    SYS_CAPSET, SYS_CHDIR, SYS_CHMOD, SYS_CHOWN, SYS_CHROOT, SYS_CLOCK_ADJTIME, SYS_CLOCK_GETRES,
    SYS_CLOCK_GETTIME, SYS_CLOCK_NANOSLEEP, SYS_CLOCK_SETTIME, SYS_CLONE,
    SYS_CLONE3, SYS_CLOSE, SYS_CLOSE_RANGE, SYS_CONNECT, SYS_COPY_FILE_RANGE, SYS_CREAT, SYS_DUP,
    SYS_DUP2, SYS_DUP3, SYS_EPOLL_CREATE, SYS_EPOLL_CREATE1, SYS_EPOLL_CTL, SYS_EPOLL_PWAIT,
    SYS_EPOLL_PWAIT2, SYS_EPOLL_WAIT, SYS_EVENTFD, SYS_EVENTFD2, SYS_EXECVE, SYS_EXECVEAT,
    SYS_EXIT, SYS_EXIT_GROUP, SYS_FACCESSAT, SYS_FACCESSAT2, SYS_FADVISE64, SYS_FALLOCATE,
    SYS_FCHDIR, SYS_FCHMOD, SYS_FCHMODAT, SYS_FCHMODAT2, SYS_FCHOWN, SYS_FCHOWNAT, SYS_FCNTL,
    SYS_FDATASYNC, SYS_FGETXATTR, SYS_FILE_GETATTR, SYS_FILE_SETATTR, SYS_FLISTXATTR, SYS_FLOCK,
    SYS_FORK, SYS_FREMOVEXATTR, SYS_FSCONFIG, SYS_FSETXATTR, SYS_FSMOUNT, SYS_FSOPEN, SYS_FSPICK,
    SYS_FSTAT, SYS_FSTATFS, SYS_FSYNC, SYS_FTRUNCATE, SYS_FUTEX, SYS_FUTEX_WAITV, SYS_FUTIMESAT,
    SYS_GETCPU, SYS_GETCWD, SYS_GETDENTS64, SYS_GETEGID, SYS_GETEUID, SYS_GETGID, SYS_GETGROUPS,
    SYS_GETITIMER, SYS_GETPEERNAME, SYS_GETPGID, SYS_GETPGRP, SYS_GETPID, SYS_GETPPID,
    SYS_GETPRIORITY, SYS_GETRANDOM, SYS_GETRESGID, SYS_GETRESUID, SYS_GETRLIMIT, SYS_GETRUSAGE,
    SYS_GETSID, SYS_GETSOCKNAME, SYS_GETSOCKOPT, SYS_GETTID, SYS_GETTIMEOFDAY, SYS_GETUID,
    SYS_GETXATTR, SYS_INOTIFY_ADD_WATCH, SYS_INOTIFY_INIT, SYS_INOTIFY_INIT1,
    SYS_INOTIFY_RM_WATCH, SYS_IOCTL, SYS_IOPERM, SYS_IOPL, SYS_IOPRIO_GET, SYS_IOPRIO_SET, SYS_IO_CANCEL,
    SYS_IO_DESTROY, SYS_IO_GETEVENTS, SYS_IO_SETUP, SYS_IO_SUBMIT, SYS_IO_URING_ENTER,
    SYS_IO_URING_REGISTER, SYS_IO_URING_SETUP, SYS_KCMP, SYS_KEYCTL, SYS_KILL,
    SYS_LANDLOCK_ADD_RULE, SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_RESTRICT_SELF,
    SYS_LCHOWN, SYS_LGETXATTR, SYS_LINK, SYS_LINKAT, SYS_LISTEN, SYS_LISTMOUNT, SYS_LISTXATTR,
    SYS_LLISTXATTR,
    SYS_LREMOVEXATTR, SYS_LSEEK, SYS_LSETXATTR, SYS_LSM_GET_SELF_ATTR, SYS_LSM_LIST_MODULES,
    SYS_LSM_SET_SELF_ATTR, SYS_LSTAT, SYS_MADVISE, SYS_MEMBARRIER, SYS_MEMFD_CREATE,
    SYS_MINCORE, SYS_MKDIR, SYS_MKDIRAT, SYS_MKNOD, SYS_MKNODAT, SYS_MLOCK, SYS_MLOCKALL,
    SYS_MMAP, SYS_MOUNT, SYS_MOUNT_SETATTR, SYS_MOVE_MOUNT, SYS_MPROTECT, SYS_MQ_GETSETATTR,
    SYS_MQ_NOTIFY, SYS_MQ_OPEN,
    SYS_MQ_TIMEDRECEIVE, SYS_MQ_TIMEDSEND, SYS_MQ_UNLINK, SYS_MREMAP, SYS_MSEAL, SYS_MSGCTL,
    SYS_MSGGET,
    SYS_MSGRCV, SYS_MSGSND, SYS_MSYNC, SYS_MUNLOCK, SYS_MUNLOCKALL,
    SYS_MUNMAP, SYS_NAME_TO_HANDLE_AT, SYS_NANOSLEEP, SYS_NEWFSTATAT, SYS_OPEN, SYS_OPENAT,
    SYS_OPENAT2, SYS_OPEN_BY_HANDLE_AT, SYS_OPEN_TREE, SYS_PAUSE,
    SYS_PERSONALITY, SYS_PIDFD_OPEN, SYS_PIDFD_SEND_SIGNAL, SYS_PIPE, SYS_PIPE2, SYS_PIVOT_ROOT, SYS_PKEY_ALLOC,
    SYS_PKEY_FREE, SYS_PKEY_MPROTECT, SYS_POLL, SYS_PPOLL, SYS_PRCTL, SYS_PREAD64, SYS_PREADV,
    SYS_PREADV2, SYS_PRLIMIT64, SYS_PROCESS_VM_READV, SYS_PROCESS_VM_WRITEV, SYS_PSELECT6,
    SYS_PTRACE, SYS_PWRITE64, SYS_PWRITEV, SYS_PWRITEV2,
    SYS_READ, SYS_READAHEAD,
    SYS_READLINK, SYS_READLINKAT, SYS_READV, SYS_REBOOT, SYS_RECVFROM, SYS_RECVMMSG, SYS_RECVMSG,
    SYS_REMAP_FILE_PAGES, SYS_REMOVEXATTR, SYS_RENAME, SYS_RENAMEAT, SYS_RENAMEAT2,
    SYS_REQUEST_KEY, SYS_RMDIR,
    SYS_RSEQ,
    SYS_RT_SIGACTION, SYS_RT_SIGPENDING, SYS_RT_SIGPROCMASK, SYS_RT_SIGQUEUEINFO,
    SYS_RT_SIGRETURN, SYS_RT_SIGSUSPEND, SYS_RT_SIGTIMEDWAIT, SYS_RT_TGSIGQUEUEINFO,
    SYS_SCHED_GETAFFINITY,
    SYS_SCHED_GETATTR, SYS_SCHED_GETPARAM, SYS_SCHED_GETSCHEDULER, SYS_SCHED_GET_PRIORITY_MAX,
    SYS_SCHED_GET_PRIORITY_MIN, SYS_SCHED_RR_GET_INTERVAL, SYS_SCHED_SETAFFINITY, SYS_SCHED_SETATTR, SYS_SCHED_SETPARAM,
    SYS_SCHED_SETSCHEDULER, SYS_SCHED_YIELD, SYS_SECCOMP, SYS_SELECT, SYS_SEMCTL, SYS_SEMGET,
    SYS_SEMOP, SYS_SEMTIMEDOP, SYS_SENDFILE, SYS_SENDMMSG,
    SYS_SENDMSG, SYS_SENDTO, SYS_SETDOMAINNAME, SYS_SETFSGID, SYS_SETFSUID, SYS_SETGID,
    SYS_SETGROUPS, SYS_SETHOSTNAME, SYS_SETITIMER, SYS_SETPGID, SYS_SETPRIORITY, SYS_SETREGID,
    SYS_SETRESGID, SYS_SETRESUID, SYS_SETREUID, SYS_SETRLIMIT, SYS_SETNS, SYS_SETSID, SYS_SETSOCKOPT,
    SYS_SETTIMEOFDAY, SYS_SETUID, SYS_SETXATTR, SYS_SET_ROBUST_LIST, SYS_SET_TID_ADDRESS,
    SYS_SHMAT, SYS_SHMCTL, SYS_SHMDT, SYS_SHMGET, SYS_SHUTDOWN,
    SYS_SIGALTSTACK, SYS_SIGNALFD, SYS_SIGNALFD4, SYS_SOCKET, SYS_SOCKETPAIR, SYS_SPLICE,
    SYS_STAT, SYS_STATFS, SYS_STATX, SYS_SYMLINK, SYS_SYMLINKAT, SYS_SYNC_FILE_RANGE, SYS_SYSFS,
    SYS_SYSINFO, SYS_TEE,
    SYS_TGKILL, SYS_TIME, SYS_TIMERFD_CREATE,
    SYS_TIMERFD_GETTIME, SYS_TIMERFD_SETTIME, SYS_TIMER_CREATE, SYS_TIMER_DELETE,
    SYS_TIMER_GETOVERRUN, SYS_TIMER_GETTIME, SYS_TIMER_SETTIME, SYS_TIMES, SYS_TKILL,
    SYS_TRUNCATE, SYS_UMASK, SYS_UMOUNT2, SYS_UNAME, SYS_UNLINK, SYS_UNLINKAT, SYS_UNSHARE,
    SYS_USERFAULTFD, SYS_USTAT, SYS_UTIMENSAT, SYS_VFORK, SYS_VMSPLICE, SYS_WAIT4, SYS_WAITID,
    SYS_WRITE, SYS_WRITEV, TCGETS, TIMER_ABSTIME, TIOCGPGRP, TIOCGWINSZ, TIOCSPGRP,
    UFFDIO_API, UFFDIO_CONTINUE, UFFDIO_COPY, UFFDIO_MOVE, UFFDIO_POISON, UFFDIO_REGISTER,
    UFFDIO_UNREGISTER, UFFDIO_WAKE, UFFDIO_WRITEPROTECT, UFFDIO_ZEROPAGE, UFFD_USER_MODE_ONLY,
    UMOUNT_NOFOLLOW, UTIME_NOW, UTIME_OMIT,
};
use hypercage_fuse::abi::{
    FuseBackingMap, FUSE_DEV_IOC_BACKING_CLOSE, FUSE_DEV_IOC_BACKING_CREATE,
    FUSE_DEV_IOC_BACKING_OPEN, FUSE_DEV_IOC_CLONE, FUSE_DEV_IOC_SYNC_INIT,
};
use hypercage_net::{ShutdownHow, SockDomain, SockType};
use hypercage_uring::{IoUringParams, RingMemory};

use crate::ipc::{poll_to_epoll, timespec_to_duration};
use crate::net::{read_guest_sockaddr, write_guest_sockaddr};
use crate::sync::{PendingSignal, SignalState};
use crate::uring::{KernelUringBackend, SharedGuestRingMemory};
use crate::virtfs::SetgroupsState;
use crate::vma::SharedFileBacking;
use crate::{
    CloneThreadRequest, CreateFifoRequest, ExecveRequest, ForkRequest, GuestKernel, KillRequest,
    PidFdOpenRequest, PosixTimer, SyscallOutcome, Wait4Request, WaitIdRequest,
};

const MAX_IO_CHUNK: usize = 4 * 1024 * 1024;
const MAX_MMAP_FILE_READ: usize = 512 * 1024 * 1024;
const MAX_PATH_LEN: usize = 4096;
const MAX_EXEC_STR_LEN: usize = 131_072;
const MAX_EXEC_ARGS: usize = 4096;

pub fn dispatch_syscall<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    regs: &GuestRegs,
) -> SyscallOutcome {
    dispatch_syscall_with_raw_nr(kernel, mem, regs, None)
}

pub fn dispatch_syscall_with_raw_nr<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    regs: &GuestRegs,
    raw_nr_override: Option<u64>,
) -> SyscallOutcome {
    if !kernel.trace_syscalls {
        return dispatch_syscall_inner(kernel, mem, regs, raw_nr_override);
    }
    let nr = regs.syscall_nr();
    let args = regs.syscall_args();
    let name = hypercage_abi::syscall::syscall_name(nr);
    let path_hint = match nr {
        SYS_OPENAT | SYS_NEWFSTATAT | SYS_STATX | SYS_FACCESSAT | SYS_FACCESSAT2
        | SYS_EXECVEAT | SYS_READLINKAT | SYS_MKDIRAT | SYS_UNLINKAT => {
            mem.read_cstr(args[1], 160).ok()
        }
        SYS_OPEN | SYS_STAT | SYS_LSTAT | SYS_ACCESS | SYS_EXECVE | SYS_MEMFD_CREATE
        | SYS_CHDIR => mem.read_cstr(args[0], 160).ok(),
        _ => None,
    };
    let outcome = dispatch_syscall_inner(kernel, mem, regs, raw_nr_override);
    let pid = kernel.config.pid;
    match (&outcome, path_hint) {
        (SyscallOutcome::Continue(ret), Some(p)) => {
            eprintln!("[trace pid={pid}] {name}({:#x}, {p:?}, {:#x}, {:#x}) = {ret}", args[0], args[2], args[3]);
        }
        (SyscallOutcome::Continue(ret), None) => {
            eprintln!("[trace pid={pid}] {name}({:#x}, {:#x}, {:#x}, {:#x}) = {ret}", args[0], args[1], args[2], args[3]);
        }
        (SyscallOutcome::Execve(req), _) => {
            eprintln!("[trace pid={pid}] {name}(vpath={:?}, inline={}) -> EXECVE", req.virtual_path, req.inline_elf.is_some());
        }
        (SyscallOutcome::Exit(code), _) => {
            eprintln!("[trace pid={pid}] {name} -> EXIT({code})");
        }
        _ => {
            eprintln!("[trace pid={pid}] {name}({:#x}, {:#x}) -> OTHER", args[0], args[1]);
        }
    }
    outcome
}

fn dispatch_syscall_inner<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    regs: &GuestRegs,
    raw_nr_override: Option<u64>,
) -> SyscallOutcome {
    if raw_nr_override.is_some()
        || kernel.config.guest_arch == hypercage_abi::hypervisor::Arch::Aarch64
    {
        kernel.stats.guest_arch_aarch64 = true;
    }
    let prev_raw_nr = kernel.stats.set_active_raw_nr(raw_nr_override);
    let outcome = dispatch_syscall_inner_body(kernel, mem, regs, raw_nr_override);
    kernel.stats.set_active_raw_nr(prev_raw_nr);
    outcome
}

fn dispatch_syscall_inner_body<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    regs: &GuestRegs,
    raw_nr_override: Option<u64>,
) -> SyscallOutcome {
    let nr = regs.syscall_nr();
    let args = regs.syscall_args();
    kernel.stats.record_syscall(nr);
    kernel.fs.sync_cap_effective(kernel.cap_effective);

    // Enforce guest strict seccomp mode if active.
    let seccomp_mode = kernel
        .seccomp
        .mode_for(kernel.tid)
        .max(kernel.guest_seccomp_mode);
    if seccomp_mode == SECCOMP_MODE_STRICT as u32
        && !matches!(
            nr,
            SYS_READ | SYS_WRITE | SYS_EXIT | SYS_EXIT_GROUP | SYS_RT_SIGRETURN
        )
    {
        kernel.stats.record_denied(nr);
        kernel.signal_process_exit_signal(SIGKILL as i32);
        return SyscallOutcome::Exit(128 + SIGKILL as i32);
    }

    // Evaluate stacked guest cBPF seccomp filters (if any were installed via `sock_fprog`).
    if seccomp_mode == SECCOMP_MODE_FILTER as u32 {
        let audit_arch = crate::seccomp::SeccompData::audit_arch_for(kernel.config.guest_arch);
        let raw_sys_nr = raw_nr_override.unwrap_or(nr);
        // On x86_64 `syscall`, user RIP right after `0f 05` is saved in `rcx` (KVM) or `rip` (Darwin/InMem).
        // On AArch64 `svc #0`, `regs.rip` already holds ELR_EL1 pointing right after `svc`.
        let call_addr = match kernel.config.guest_arch {
            hypercage_abi::hypervisor::Arch::X86_64 => {
                if regs.rcx != 0 {
                    regs.rcx
                } else {
                    regs.rip
                }
            }
            hypercage_abi::hypervisor::Arch::Aarch64 => regs.rip,
        };
        let data = crate::seccomp::SeccompData::new_for_arch(raw_sys_nr, audit_arch, call_addr, args);
        let action = kernel.seccomp.evaluate(kernel.tid, &data);
        match action & SECCOMP_RET_ACTION_FULL {
            SECCOMP_RET_ALLOW | SECCOMP_RET_LOG => {}
            SECCOMP_RET_ERRNO => {
                kernel.stats.record_denied(nr);
                let code = (action & SECCOMP_RET_DATA) as i32;
                return SyscallOutcome::Continue(if code == 0 { 0 } else { errno::neg(code) });
            }
            SECCOMP_RET_TRAP => {
                kernel.stats.record_denied(nr);
                let si_errno = (action & SECCOMP_RET_DATA) as i32;
                let _ = kernel.signals.queue_to_thread(
                    kernel.tid,
                    PendingSignal {
                        signum: SIGSYS,
                        si_code: 1, // SYS_SECCOMP
                        si_pid: kernel.config.pid as i32,
                        si_uid: kernel.config.uid,
                        si_value: None,
                        si_sigsys: Some((si_errno, call_addr, raw_sys_nr as i32, audit_arch)),
                    },
                );
                // Do NOT overwrite `rax`/`x0` with `-EPERM`: Linux delivers `SIGSYS` with the
                // original syscall register state so `SandboxBPF` (`trap.cc`) can inspect all
                // arguments and write the brokered return value into `ucontext` before `rt_sigreturn`.
                return SyscallOutcome::Continue(regs.rax as i64);
            }
            SECCOMP_RET_KILL_THREAD => {
                kernel.stats.record_denied(nr);
                if kernel.tid == kernel.config.pid {
                    kernel.signal_process_exit_signal(SIGSYS as i32);
                }
                return SyscallOutcome::ThreadExit(128 + SIGSYS as i32);
            }
            SECCOMP_RET_KILL_PROCESS | _ => {
                kernel.stats.record_denied(nr);
                kernel.signal_process_exit_signal(SIGSYS as i32);
                return SyscallOutcome::Exit(128 + SIGSYS as i32);
            }
        }
    }

    match nr {
        SYS_EXIT => SyscallOutcome::ThreadExit((args[0] & 0xFF) as i32),
        SYS_EXIT_GROUP => SyscallOutcome::Exit((args[0] & 0xFF) as i32),

        // === Process & thread lifecycle: fork / vfork / clone / execve / wait4 / waitid ===
        SYS_FORK => sys_clone_or_fork(kernel, regs, 0, 0, 0, 0, 0),
        SYS_VFORK => sys_clone_or_fork(kernel, regs, 0x0000_4000 /* CLONE_VFORK */, 0, 0, 0, 0),
        SYS_CLONE => {
            if kernel.config.guest_arch == hypercage_abi::hypervisor::Arch::Aarch64 {
                // Linux AArch64 `CONFIG_CLONE_BACKWARDS`: clone(flags, stack, ptid, tls, ctid)
                sys_clone_or_fork(kernel, regs, args[0], args[1], args[2], args[4], args[3])
            } else {
                // Linux x86_64: clone(flags, stack, ptid, ctid, tls)
                sys_clone_or_fork(kernel, regs, args[0], args[1], args[2], args[3], args[4])
            }
        }
        SYS_CLONE3 => sys_clone3(kernel, mem, regs, args[0], args[1]),
        SYS_EXECVE => sys_execve(kernel, mem, args[0], args[1], args[2]),
        SYS_EXECVEAT => sys_execveat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
            args[4] as i32,
        ),
        SYS_WAIT4 => SyscallOutcome::Wait4(Wait4Request {
            pid: args[0] as i32,
            wstatus_ptr: args[1],
            options: args[2] as i32,
            rusage_ptr: args[3],
        }),
        SYS_WAITID => SyscallOutcome::WaitId(WaitIdRequest {
            idtype: args[0] as i32,
            id: args[1] as i32,
            infop: args[2],
            options: args[3] as i32,
            rusage_ptr: args[4],
        }),

        // === I/O & Filesystem ===
        SYS_READ => SyscallOutcome::Continue(sys_read(kernel, mem, args[0] as i32, args[1], args[2])),
        SYS_WRITE => {
            SyscallOutcome::Continue(sys_write(kernel, mem, args[0] as i32, args[1], args[2]))
        }
        SYS_READV => {
            SyscallOutcome::Continue(sys_readv(kernel, mem, args[0] as i32, args[1], args[2]))
        }
        SYS_WRITEV => {
            SyscallOutcome::Continue(sys_writev(kernel, mem, args[0] as i32, args[1], args[2]))
        }
        SYS_PREAD64 => SyscallOutcome::Continue(sys_pread64(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
        )),
        SYS_PWRITE64 => SyscallOutcome::Continue(sys_pwrite64(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
        )),
        SYS_PREADV => SyscallOutcome::Continue(sys_preadv(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
            false,
            0,
        )),
        SYS_PREADV2 => SyscallOutcome::Continue(sys_preadv(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
            true,
            args[5] as u32,
        )),
        SYS_PWRITEV => SyscallOutcome::Continue(sys_pwritev(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
            false,
            0,
        )),
        SYS_PWRITEV2 => SyscallOutcome::Continue(sys_pwritev(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
            true,
            args[5] as u32,
        )),
        SYS_SENDFILE => SyscallOutcome::Continue(sys_sendfile(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2],
            args[3],
        )),
        SYS_COPY_FILE_RANGE => SyscallOutcome::Continue(sys_copy_file_range(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3],
            args[4],
            args[5] as u32,
        )),
        SYS_SPLICE => SyscallOutcome::Continue(sys_splice(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3],
            args[4],
            args[5] as u32,
        )),
        SYS_TEE => SyscallOutcome::Continue(
            match kernel
                .fs
                .tee_fds(args[0] as i32, args[1] as i32, args[2] as usize, args[3] as u32)
            {
                Ok(n) => n as i64,
                Err(e) => errno::neg(e),
            },
        ),
        SYS_VMSPLICE => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_VMSPLICE);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_vmsplice(
                kernel,
                mem,
                args[0] as i32,
                args[1],
                args[2],
                args[3] as u32,
            ))
        }
        SYS_NAME_TO_HANDLE_AT => SyscallOutcome::Continue(sys_name_to_handle_at(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
            args[4] as i32,
        )),
        SYS_OPEN_BY_HANDLE_AT => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_OPEN_BY_HANDLE_AT);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_open_by_handle_at(
                kernel,
                mem,
                args[0] as i32,
                args[1],
                args[2] as i32,
            ))
        }
        SYS_REMAP_FILE_PAGES => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_REMAP_FILE_PAGES);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(kernel.vma.remap_file_pages(
                mem, args[0], args[1], args[2], args[3], args[4],
            ))
        }
        SYS_ADJTIMEX => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_ADJTIMEX);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_adjtimex(kernel, mem, args[0]))
        }
        SYS_CLOCK_ADJTIME => {
            SyscallOutcome::Continue(sys_clock_adjtime(kernel, mem, args[0] as i32, args[1]))
        }
        SYS_MEMFD_CREATE => {
            SyscallOutcome::Continue(sys_memfd_create(kernel, mem, args[0], args[1] as u32))
        }
        SYS_FALLOCATE => match kernel.fs.fallocate(
            args[0] as i32,
            args[1] as i32,
            args[2] as i64,
            args[3] as i64,
        ) {
            Ok(()) => SyscallOutcome::Continue(0),
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },

        SYS_OPEN => SyscallOutcome::Continue(sys_openat(
            kernel,
            mem,
            AT_FDCWD,
            args[0],
            args[1] as i32,
            args[2] as u32,
        )),
        SYS_CREAT => SyscallOutcome::Continue(sys_openat(
            kernel,
            mem,
            AT_FDCWD,
            args[0],
            O_CREAT | O_WRONLY | O_TRUNC,
            args[1] as u32,
        )),
        SYS_OPENAT => SyscallOutcome::Continue(sys_openat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3] as u32,
        )),
        SYS_OPENAT2 => SyscallOutcome::Continue(sys_openat2(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
        )),
        SYS_CLOSE => {
            let fd = args[0] as i32;
            if kernel.vma.has_buffered_shared_mappings() {
                if let Some(hp) = kernel.fs.fd_host_path(fd) {
                    kernel.vma.flush_shared_for_path(mem, &hp);
                }
            }
            let writable_hp = if kernel.process_hooks.is_some() {
                kernel.fs.writable_regular_file_host_path(fd)
            } else {
                None
            };
            match kernel.fs.close(fd) {
                Ok(()) => {
                    if let Some(ref hooks) = kernel.process_hooks {
                        if let Some(hp) = writable_hp {
                            hooks.on_writable_file_open(crate::vfs::fnv1a_path_hash(&hp), -1);
                        }
                        hooks.on_clone_files_close(fd);
                    }
                    SyscallOutcome::Continue(0)
                }
                Err(e) => SyscallOutcome::Continue(errno::neg(e)),
            }
        }
        SYS_CLOSE_RANGE => {
            let first = args[0] as u32;
            let last = args[1] as u32;
            let flags = args[2] as u32;
            match kernel.fs.close_range_with_flags(first, last, flags) {
                Ok(()) => {
                    if let Some(ref hooks) = kernel.process_hooks {
                        if (flags & hypercage_abi::syscall::CLOSE_RANGE_UNSHARE) != 0 {
                            hooks.on_clone_files_unshare();
                        } else {
                            hooks.on_clone_files_close_range(first, last, flags);
                        }
                    }
                    SyscallOutcome::Continue(0)
                }
                Err(e) => SyscallOutcome::Continue(errno::neg(e)),
            }
        }
        SYS_DUP => match kernel.fs.dup(args[0] as i32) {
            Ok(fd) => {
                if let Some(ref hooks) = kernel.process_hooks {
                    hooks.on_clone_files_dup2(args[0] as i32, fd, false);
                }
                SyscallOutcome::Continue(i64::from(fd))
            }
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_DUP2 => match kernel.fs.dup2(args[0] as i32, args[1] as i32, false) {
            Ok(fd) => {
                if let Some(ref hooks) = kernel.process_hooks {
                    hooks.on_clone_files_dup2(args[0] as i32, fd, false);
                }
                SyscallOutcome::Continue(i64::from(fd))
            }
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_DUP3 => {
            let oldfd = args[0] as i32;
            let newfd = args[1] as i32;
            let flags = args[2] as i32;
            if oldfd == newfd || (flags & !O_CLOEXEC) != 0 {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else {
                let cloexec = (flags & O_CLOEXEC) != 0;
                match kernel.fs.dup2(oldfd, newfd, cloexec) {
                    Ok(fd) => {
                        if let Some(ref hooks) = kernel.process_hooks {
                            hooks.on_clone_files_dup2(oldfd, fd, cloexec);
                        }
                        SyscallOutcome::Continue(i64::from(fd))
                    }
                    Err(e) => SyscallOutcome::Continue(errno::neg(e)),
                }
            }
        }
        SYS_LSEEK => match kernel.fs.lseek(args[0] as i32, args[1] as i64, args[2] as i32) {
            Ok(off) => SyscallOutcome::Continue(off as i64),
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_FSTAT => SyscallOutcome::Continue(sys_fstat(kernel, mem, args[0] as i32, args[1])),
        SYS_STAT => {
            SyscallOutcome::Continue(sys_newfstatat(kernel, mem, AT_FDCWD, args[0], args[1], 0))
        }
        SYS_LSTAT => SyscallOutcome::Continue(sys_newfstatat(
            kernel,
            mem,
            AT_FDCWD,
            args[0],
            args[1],
            AT_SYMLINK_NOFOLLOW,
        )),
        SYS_NEWFSTATAT => SyscallOutcome::Continue(sys_newfstatat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3] as i32,
        )),
        SYS_STATX => SyscallOutcome::Continue(sys_statx(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3] as u32,
            args[4],
        )),
        SYS_STATFS => SyscallOutcome::Continue(sys_statfs(kernel, mem, args[0], args[1])),
        SYS_FSTATFS => {
            let ret = match kernel.fs.fstatfs(args[0] as i32) {
                Ok(sfs) => match mem.write_bytes(args[1], &sfs.to_bytes()) {
                    Ok(()) => 0,
                    Err(_) => errno::neg(EFAULT),
                },
                Err(e) => errno::neg(e),
            };
            SyscallOutcome::Continue(ret)
        }
        SYS_GETCWD => SyscallOutcome::Continue(sys_getcwd(kernel, mem, args[0], args[1])),
        SYS_CHDIR => SyscallOutcome::Continue(sys_chdir(kernel, mem, args[0])),
        SYS_FCHDIR => {
            let euid = kernel.user_ns.lock().unwrap().euid;
            match kernel.fs.fchdir(args[0] as i32, euid, kernel.cap_effective) {
                Ok(()) => SyscallOutcome::Continue(0),
                Err(e) => SyscallOutcome::Continue(errno::neg(e)),
            }
        }
        SYS_GETDENTS64 => {
            SyscallOutcome::Continue(sys_getdents64(kernel, mem, args[0] as i32, args[1], args[2]))
        }
        SYS_ACCESS => SyscallOutcome::Continue(sys_faccessat(
            kernel,
            mem,
            AT_FDCWD,
            args[0],
            args[1] as i32,
            0,
        )),
        SYS_FACCESSAT => SyscallOutcome::Continue(sys_faccessat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            0,
        )),
        SYS_FACCESSAT2 => SyscallOutcome::Continue(sys_faccessat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3] as i32,
        )),
        SYS_READLINK => SyscallOutcome::Continue(sys_readlinkat(
            kernel, mem, AT_FDCWD, args[0], args[1], args[2],
        )),
        SYS_READLINKAT => SyscallOutcome::Continue(sys_readlinkat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
        )),
        SYS_MKDIR => SyscallOutcome::Continue(sys_mkdirat(
            kernel,
            mem,
            AT_FDCWD,
            args[0],
            args[1] as u32,
        )),
        SYS_MKDIRAT => SyscallOutcome::Continue(sys_mkdirat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
        )),
        SYS_MKNOD => sys_mknodat(kernel, mem, AT_FDCWD, args[0], args[1] as u32, args[2]),
        SYS_MKNODAT => sys_mknodat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
            args[3],
        ),
        SYS_RMDIR => SyscallOutcome::Continue(sys_unlinkat(
            kernel,
            mem,
            AT_FDCWD,
            args[0],
            AT_REMOVEDIR,
        )),
        SYS_UNLINK => SyscallOutcome::Continue(sys_unlinkat(kernel, mem, AT_FDCWD, args[0], 0)),
        SYS_UNLINKAT => SyscallOutcome::Continue(sys_unlinkat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
        )),
        SYS_RENAME => SyscallOutcome::Continue(sys_renameat2(
            kernel, mem, AT_FDCWD, args[0], AT_FDCWD, args[1], 0,
        )),
        SYS_RENAMEAT => SyscallOutcome::Continue(sys_renameat2(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3],
            0,
        )),
        SYS_RENAMEAT2 => SyscallOutcome::Continue(sys_renameat2(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3],
            args[4] as u32,
        )),
        SYS_LINK => {
            SyscallOutcome::Continue(sys_linkat(kernel, mem, AT_FDCWD, args[0], AT_FDCWD, args[1], 0))
        }
        SYS_LINKAT => SyscallOutcome::Continue(sys_linkat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3],
            args[4] as i32,
        )),
        SYS_SYMLINK => {
            SyscallOutcome::Continue(sys_symlinkat(kernel, mem, args[0], AT_FDCWD, args[1]))
        }
        SYS_SYMLINKAT => SyscallOutcome::Continue(sys_symlinkat(
            kernel,
            mem,
            args[0],
            args[1] as i32,
            args[2],
        )),
        SYS_FSYNC => {
            let fd = args[0] as i32;
            if kernel.vma.has_buffered_shared_mappings() {
                if let Some(hp) = kernel.fs.fd_host_path(fd) {
                    kernel.vma.flush_shared_for_path(mem, &hp);
                }
            }
            match kernel.fs.fsync(fd, false) {
                Ok(()) => SyscallOutcome::Continue(0),
                Err(e) => SyscallOutcome::Continue(errno::neg(e)),
            }
        }
        SYS_FDATASYNC => {
            let fd = args[0] as i32;
            if kernel.vma.has_buffered_shared_mappings() {
                if let Some(hp) = kernel.fs.fd_host_path(fd) {
                    kernel.vma.flush_shared_for_path(mem, &hp);
                }
            }
            match kernel.fs.fsync(fd, true) {
                Ok(()) => SyscallOutcome::Continue(0),
                Err(e) => SyscallOutcome::Continue(errno::neg(e)),
            }
        }
        SYS_TRUNCATE => SyscallOutcome::Continue(sys_truncate(kernel, mem, args[0], args[1])),
        SYS_FTRUNCATE => match kernel.fs.ftruncate(args[0] as i32, args[1]) {
            Ok(()) => SyscallOutcome::Continue(0),
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_CHMOD => SyscallOutcome::Continue(sys_fchmodat(
            kernel,
            mem,
            AT_FDCWD,
            args[0],
            args[1] as u32,
            0,
        )),
        SYS_FCHMOD => match kernel.fs.fchmod(args[0] as i32, args[1] as u32) {
            Ok(()) => {
                deliver_pending_dnotify(kernel);
                SyscallOutcome::Continue(0)
            }
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_FCHMODAT => SyscallOutcome::Continue(sys_fchmodat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
            0,
        )),
        SYS_FCHMODAT2 => SyscallOutcome::Continue(sys_fchmodat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
            args[3] as i32,
        )),
        SYS_CHOWN | SYS_LCHOWN => SyscallOutcome::Continue(sys_fchownat(
            kernel,
            mem,
            AT_FDCWD,
            args[0],
            args[1] as u32,
            args[2] as u32,
            if nr == SYS_LCHOWN { AT_SYMLINK_NOFOLLOW } else { 0 },
        )),
        SYS_FCHOWN => {
            let fd = args[0] as i32;
            let (euid, egid, in_uns) = {
                let u = kernel.user_ns.lock().unwrap();
                (u.euid, u.egid, u.active && u.euid == 0)
            };
            let snap = kernel.proc_snapshot();
            match kernel.fs.fchown_fd(
                fd,
                args[1] as u32,
                args[2] as u32,
                euid,
                egid,
                kernel.cap_effective,
                in_uns,
                &snap,
            ) {
                Ok(()) => SyscallOutcome::Continue(0),
                Err(e) => SyscallOutcome::Continue(errno::neg(e)),
            }
        }
        SYS_FCHOWNAT => SyscallOutcome::Continue(sys_fchownat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
            args[3] as u32,
            args[4] as i32,
        )),
        SYS_UTIMENSAT => SyscallOutcome::Continue(sys_utimensat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3] as i32,
        )),
        SYS_FUTIMESAT => SyscallOutcome::Continue(sys_futimesat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
        )),
        SYS_MOUNT => SyscallOutcome::Continue(sys_mount(
            kernel, mem, args[0], args[1], args[2], args[3], args[4],
        )),
        SYS_UMOUNT2 => SyscallOutcome::Continue(sys_umount2(kernel, mem, args[0], args[1] as i32)),
        SYS_FSOPEN => {
            SyscallOutcome::Continue(sys_fsopen(kernel, mem, args[0], args[1] as u32))
        }
        SYS_FSPICK => SyscallOutcome::Continue(sys_fspick(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
        )),
        SYS_FSCONFIG => SyscallOutcome::Continue(sys_fsconfig(
            kernel,
            mem,
            args[0] as i32,
            args[1] as u32,
            args[2],
            args[3],
            args[4] as i32,
        )),
        SYS_FSMOUNT => SyscallOutcome::Continue(sys_fsmount(
            kernel,
            args[0] as i32,
            args[1] as u32,
            args[2],
        )),
        SYS_OPEN_TREE => SyscallOutcome::Continue(sys_open_tree(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
        )),
        SYS_MOVE_MOUNT => SyscallOutcome::Continue(sys_move_mount(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3],
            args[4] as u32,
        )),
        SYS_MOUNT_SETATTR => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_MOUNT_SETATTR);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_mount_setattr(
                kernel,
                mem,
                args[0] as i32,
                args[1],
                args[2] as u32,
                args[3],
                args[4],
            ))
        }
        SYS_SETNS => {
            SyscallOutcome::Continue(sys_setns(kernel, mem, args[0] as i32, args[1] as i32))
        }
        SYS_IO_URING_SETUP => {
            SyscallOutcome::Continue(sys_io_uring_setup(kernel, mem, args[0] as u32, args[1]))
        }
        SYS_IO_URING_ENTER => SyscallOutcome::Continue(sys_io_uring_enter(
            kernel,
            mem,
            args[0] as i32,
            args[1] as u32,
            args[2] as u32,
            args[3] as u32,
        )),
        SYS_IO_URING_REGISTER => SyscallOutcome::Continue(sys_io_uring_register(
            kernel,
            mem,
            args[0] as i32,
            args[1] as u32,
            args[2],
            args[3] as u32,
        )),
        SYS_FADVISE64 => {
            let fd = args[0] as i32;
            let len = args[2] as i64;
            let advice = args[3] as i32;
            if !kernel.fs.is_valid_fd(fd) || kernel.fs.is_path_only_fd(fd) {
                SyscallOutcome::Continue(errno::neg(EBADF))
            } else if kernel.fs.is_pipe_fd(fd) {
                SyscallOutcome::Continue(errno::neg(ESPIPE))
            } else if len < 0 || !(0..=5).contains(&advice) {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else {
                SyscallOutcome::Continue(0)
            }
        }

        // === Memory management (W^X enforced via GuestMemory page tables) ===
        SYS_BRK => SyscallOutcome::Continue(kernel.vma.brk(mem, args[0]) as i64),
        SYS_MMAP => SyscallOutcome::Continue(sys_mmap(kernel, mem, args)),
        SYS_MUNMAP => SyscallOutcome::Continue(kernel.vma.munmap(mem, args[0], args[1])),
        SYS_MREMAP => SyscallOutcome::Continue(kernel.vma.mremap(
            mem,
            args[0],
            args[1],
            args[2],
            args[3] as u32,
            args[4],
        )),
        SYS_MSYNC => SyscallOutcome::Continue(kernel.vma.msync(mem, args[0], args[1], args[2] as u32)),
        SYS_MINCORE => {
            SyscallOutcome::Continue(kernel.vma.mincore(mem, args[0], args[1], args[2]))
        }
        SYS_MLOCK => {
            let rlim = kernel.rlimits.lock().unwrap()[RLIMIT_MEMLOCK as usize].rlim_cur;
            let has_cap = (kernel.cap_effective & (1u64 << 14 /* CAP_IPC_LOCK */)) != 0;
            SyscallOutcome::Continue(kernel.vma.mlock_with_limit(args[0], args[1], true, rlim, has_cap))
        }
        SYS_MUNLOCK => SyscallOutcome::Continue(kernel.vma.mlock(args[0], args[1], false)),
        SYS_MLOCKALL => {
            let rlim = kernel.rlimits.lock().unwrap()[RLIMIT_MEMLOCK as usize].rlim_cur;
            let has_cap = (kernel.cap_effective & (1u64 << 14 /* CAP_IPC_LOCK */)) != 0;
            SyscallOutcome::Continue(kernel.vma.mlockall_with_limit(args[0] as i32, rlim, has_cap))
        }
        SYS_MUNLOCKALL => SyscallOutcome::Continue(kernel.vma.munlockall()),
        SYS_MPROTECT => {
            SyscallOutcome::Continue(kernel.vma.mprotect(mem, args[0], args[1], args[2] as u32))
        }
        SYS_MADVISE => {
            SyscallOutcome::Continue(kernel.vma.madvise(mem, args[0], args[1], args[2] as i32))
        }
        SYS_PKEY_ALLOC | SYS_PKEY_FREE | SYS_PKEY_MPROTECT => {
            SyscallOutcome::Continue(errno::neg(ENOSYS))
        }

        // === Core Linux process, identity, time, TLS, signals, entropy ===
        SYS_UNAME => {
            let nodename = kernel.uts_nodename.lock().unwrap().clone();
            let domainname = kernel.uts_domainname.lock().unwrap().clone();
            let mut uts_struct =
                LinuxUtsname::with_uts_for_arch(&nodename, &domainname, kernel.config.guest_arch);
            if (kernel.personality.load(Ordering::Acquire) & 0x0002_0000) != 0 {
                let mut rel = [0u8; 65];
                let bytes = b"2.6.68-hypercage";
                rel[..bytes.len()].copy_from_slice(bytes);
                uts_struct.release = rel;
            }
            let uts = uts_struct.to_bytes();
            let ret = match mem.write_bytes(args[0], &uts) {
                Ok(()) => 0,
                Err(_) => errno::neg(EFAULT),
            };
            SyscallOutcome::Continue(ret)
        }
        SYS_PERSONALITY => {
            let req = args[0] as u32;
            let old = if req == 0xFFFF_FFFF {
                kernel.personality.load(Ordering::Acquire)
            } else {
                kernel.personality.swap(req, Ordering::AcqRel)
            };
            SyscallOutcome::Continue(i64::from(old))
        }
        SYS_SETHOSTNAME => SyscallOutcome::Continue(sys_set_uts_field(
            kernel,
            mem,
            args[0],
            args[1],
            true,
        )),
        SYS_SETDOMAINNAME => SyscallOutcome::Continue(sys_set_uts_field(
            kernel,
            mem,
            args[0],
            args[1],
            false,
        )),
        SYS_IOPL => SyscallOutcome::Continue(sys_iopl(kernel, args[0])),
        SYS_IOPERM => SyscallOutcome::Continue(sys_ioperm(kernel, args[0], args[1], args[2])),
        SYS_UNSHARE => SyscallOutcome::Continue(sys_unshare(kernel, args[0])),
        SYS_PIVOT_ROOT => SyscallOutcome::Continue(sys_pivot_root(kernel, mem, args[0], args[1])),
        SYS_GETPID => SyscallOutcome::Continue(i64::from(kernel.config.pid)),
        SYS_GETTID => SyscallOutcome::Continue(i64::from(kernel.tid)),
        SYS_GETPPID => {
            let ppid = kernel
                .process_hooks
                .as_ref()
                .and_then(|h| h.effective_ppid())
                .unwrap_or(kernel.config.ppid);
            SyscallOutcome::Continue(i64::from(ppid))
        }
        SYS_GETPGRP => {
            let pgid = kernel
                .process_hooks
                .as_ref()
                .and_then(|h| h.effective_pgid())
                .unwrap_or(kernel.config.pgid);
            SyscallOutcome::Continue(i64::from(pgid))
        }
        SYS_GETPGID => {
            let pid = args[0] as i32;
            let live_pgid = kernel
                .process_hooks
                .as_ref()
                .and_then(|h| h.effective_pgid())
                .unwrap_or(kernel.config.pgid);
            if pid < 0 {
                SyscallOutcome::Continue(errno::neg(ESRCH))
            } else if pid == 0 || pid == kernel.config.pid as i32 {
                SyscallOutcome::Continue(i64::from(live_pgid))
            } else if pid == 1 {
                SyscallOutcome::Continue(1)
            } else if pid == kernel.config.ppid as i32
                || kernel.known_children.lock().unwrap().contains_key(&pid)
                || kernel.signals.has_thread(pid as u32)
            {
                SyscallOutcome::Continue(i64::from(live_pgid))
            } else {
                SyscallOutcome::Continue(errno::neg(ESRCH))
            }
        }
        SYS_SETPGID => {
            let pid = args[0] as i32;
            let pgid = args[1] as i32;
            if pid < 0 || pgid < 0 {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if pid == 0 || pid == kernel.config.pid as i32 {
                let target_pgid = if pgid == 0 {
                    kernel.config.pid
                } else {
                    pgid as u32
                };
                let live_pgid = kernel
                    .process_hooks
                    .as_ref()
                    .and_then(|h| h.effective_pgid())
                    .unwrap_or(kernel.config.pgid);
                let is_session_leader = kernel.config.pid == kernel.config.sid;
                let allowed_target = target_pgid == kernel.config.pid
                    || target_pgid == live_pgid
                    || target_pgid == kernel.config.ppid
                    || target_pgid == kernel.config.sid;
                if (is_session_leader && target_pgid != kernel.config.pid) || !allowed_target {
                    SyscallOutcome::Continue(errno::neg(EPERM))
                } else {
                    kernel.config.pgid = target_pgid;
                    if let Some(ref hooks) = kernel.process_hooks {
                        hooks.on_setpgid(kernel.config.pid as i32, target_pgid);
                    }
                    SyscallOutcome::Continue(0)
                }
            } else if kernel.known_children.lock().unwrap().contains_key(&pid) {
                if kernel
                    .process_hooks
                    .as_ref()
                    .is_some_and(|h| h.has_child_execed(pid))
                {
                    SyscallOutcome::Continue(errno::neg(EACCES))
                } else {
                    let target_pgid = if pgid == 0 { pid as u32 } else { pgid as u32 };
                    let allowed_target = target_pgid == pid as u32
                        || target_pgid == kernel.config.pgid
                        || kernel
                            .known_children
                            .lock()
                            .unwrap()
                            .contains_key(&(target_pgid as i32));
                    if !allowed_target {
                        SyscallOutcome::Continue(errno::neg(EPERM))
                    } else {
                        if let Some(ref hooks) = kernel.process_hooks {
                            hooks.on_setpgid(pid, target_pgid);
                        }
                        SyscallOutcome::Continue(0)
                    }
                }
            } else {
                SyscallOutcome::Continue(errno::neg(ESRCH))
            }
        }
        SYS_GETSID => {
            let pid = args[0] as i32;
            if pid == 0 || pid == kernel.config.pid as i32 {
                SyscallOutcome::Continue(i64::from(kernel.config.sid))
            } else {
                SyscallOutcome::Continue(errno::neg(ESRCH))
            }
        }
        SYS_SETSID => {
            let live_pgid = kernel
                .process_hooks
                .as_ref()
                .and_then(|h| h.effective_pgid())
                .unwrap_or(kernel.config.pgid);
            let child_uses_my_pgid = kernel
                .process_hooks
                .as_ref()
                .is_some_and(|h| h.has_child_pgid(kernel.config.pid));
            if live_pgid == kernel.config.pid || child_uses_my_pgid {
                SyscallOutcome::Continue(errno::neg(EPERM))
            } else {
                kernel.config.sid = kernel.config.pid;
                kernel.config.pgid = kernel.config.pid;
                if let Some(ref hooks) = kernel.process_hooks {
                    hooks.on_setpgid(kernel.config.pid as i32, kernel.config.pgid);
                }
                SyscallOutcome::Continue(i64::from(kernel.config.sid))
            }
        }
        SYS_GETUID => SyscallOutcome::Continue(i64::from(kernel.user_ns.lock().unwrap().ruid)),
        SYS_GETEUID => SyscallOutcome::Continue(i64::from(kernel.user_ns.lock().unwrap().euid)),
        SYS_GETGID => SyscallOutcome::Continue(i64::from(kernel.user_ns.lock().unwrap().rgid)),
        SYS_GETEGID => SyscallOutcome::Continue(i64::from(kernel.user_ns.lock().unwrap().egid)),
        SYS_SETUID => {
            let (old_r, old_e, old_s) = {
                let u = kernel.user_ns.lock().unwrap();
                (u.ruid, u.euid, u.suid)
            };
            let res = kernel.user_ns.lock().unwrap().setuid(args[0] as u32);
            SyscallOutcome::Continue(match res {
                Ok(()) => {
                    sync_caps_after_uid_change(kernel, old_r, old_e, old_s);
                    notify_cred_change(kernel);
                    0
                }
                Err(e) => {
                    if e == EPERM {
                        kernel.stats.record_denied(SYS_SETUID);
                    }
                    errno::neg(e)
                }
            })
        }
        SYS_SETGID => {
            let res = kernel.user_ns.lock().unwrap().setgid(args[0] as u32);
            SyscallOutcome::Continue(match res {
                Ok(()) => {
                    notify_cred_change(kernel);
                    0
                }
                Err(e) => {
                    if e == EPERM {
                        kernel.stats.record_denied(SYS_SETGID);
                    }
                    errno::neg(e)
                }
            })
        }
        SYS_SETREUID => {
            let (old_r, old_e, old_s) = {
                let u = kernel.user_ns.lock().unwrap();
                (u.ruid, u.euid, u.suid)
            };
            let res = kernel
                .user_ns
                .lock()
                .unwrap()
                .setreuid(args[0] as u32, args[1] as u32);
            SyscallOutcome::Continue(match res {
                Ok(()) => {
                    sync_caps_after_uid_change(kernel, old_r, old_e, old_s);
                    notify_cred_change(kernel);
                    0
                }
                Err(e) => {
                    if e == EPERM {
                        kernel.stats.record_denied(SYS_SETREUID);
                    }
                    errno::neg(e)
                }
            })
        }
        SYS_SETREGID => {
            let res = kernel
                .user_ns
                .lock()
                .unwrap()
                .setregid(args[0] as u32, args[1] as u32);
            SyscallOutcome::Continue(match res {
                Ok(()) => {
                    notify_cred_change(kernel);
                    0
                }
                Err(e) => {
                    if e == EPERM {
                        kernel.stats.record_denied(SYS_SETREGID);
                    }
                    errno::neg(e)
                }
            })
        }
        SYS_SETRESUID => {
            let (old_r, old_e, old_s) = {
                let u = kernel.user_ns.lock().unwrap();
                (u.ruid, u.euid, u.suid)
            };
            let res = kernel.user_ns.lock().unwrap().setresuid(
                args[0] as u32,
                args[1] as u32,
                args[2] as u32,
            );
            SyscallOutcome::Continue(match res {
                Ok(()) => {
                    sync_caps_after_uid_change(kernel, old_r, old_e, old_s);
                    notify_cred_change(kernel);
                    0
                }
                Err(e) => {
                    if e == EPERM {
                        kernel.stats.record_denied(SYS_SETRESUID);
                    }
                    errno::neg(e)
                }
            })
        }
        SYS_SETRESGID => {
            let res = kernel.user_ns.lock().unwrap().setresgid(
                args[0] as u32,
                args[1] as u32,
                args[2] as u32,
            );
            SyscallOutcome::Continue(match res {
                Ok(()) => {
                    notify_cred_change(kernel);
                    0
                }
                Err(e) => {
                    if e == EPERM {
                        kernel.stats.record_denied(SYS_SETRESGID);
                    }
                    errno::neg(e)
                }
            })
        }
        SYS_SETFSUID => {
            let old = kernel.user_ns.lock().unwrap().setfsuid(args[0] as u32);
            let new_fsuid = kernel.user_ns.lock().unwrap().fsuid;
            sync_caps_after_fsuid_change(kernel, old, new_fsuid);
            SyscallOutcome::Continue(i64::from(old))
        }
        SYS_SETFSGID => {
            let old = kernel.user_ns.lock().unwrap().setfsgid(args[0] as u32);
            SyscallOutcome::Continue(i64::from(old))
        }
        SYS_GETRESUID => {
            let (ru, eu, su) = {
                let u = kernel.user_ns.lock().unwrap();
                (u.ruid, u.euid, u.suid)
            };
            let ok = (args[0] == 0 || mem.write_u32(args[0], ru).is_ok())
                && (args[1] == 0 || mem.write_u32(args[1], eu).is_ok())
                && (args[2] == 0 || mem.write_u32(args[2], su).is_ok());
            SyscallOutcome::Continue(if ok { 0 } else { errno::neg(EFAULT) })
        }
        SYS_GETRESGID => {
            let (rg, eg, sg) = {
                let u = kernel.user_ns.lock().unwrap();
                (u.rgid, u.egid, u.sgid)
            };
            let ok = (args[0] == 0 || mem.write_u32(args[0], rg).is_ok())
                && (args[1] == 0 || mem.write_u32(args[1], eg).is_ok())
                && (args[2] == 0 || mem.write_u32(args[2], sg).is_ok());
            SyscallOutcome::Continue(if ok { 0 } else { errno::neg(EFAULT) })
        }
        SYS_GETGROUPS => {
            let size = args[0] as i32;
            let groups = kernel.supplementary_groups.lock().unwrap();
            if size < 0 {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if size == 0 {
                SyscallOutcome::Continue(groups.len() as i64)
            } else if (size as usize) < groups.len() {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if args[1] == 0 {
                SyscallOutcome::Continue(errno::neg(EFAULT))
            } else {
                let mut ok = true;
                for (i, &g) in groups.iter().enumerate() {
                    if mem.write_u32(args[1] + (i as u64) * 4, g).is_err() {
                        ok = false;
                        break;
                    }
                }
                SyscallOutcome::Continue(if ok {
                    groups.len() as i64
                } else {
                    errno::neg(EFAULT)
                })
            }
        }
        SYS_SETGROUPS => {
            let size = args[0] as i32;
            let setgroups_denied = {
                let u = kernel.user_ns.lock().unwrap();
                u.active && u.setgroups == SetgroupsState::Deny
            };
            let allowed = !setgroups_denied
                && ((kernel.cap_effective & (1u64 << CAP_SETGID)) != 0
                    || kernel.in_user_ns.load(Ordering::Acquire));
            if !allowed {
                SyscallOutcome::Continue(errno::neg(EPERM))
            } else if !(0..=65536).contains(&size) {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if size == 0 {
                kernel.supplementary_groups.lock().unwrap().clear();
                SyscallOutcome::Continue(0)
            } else if args[1] == 0 {
                SyscallOutcome::Continue(errno::neg(EFAULT))
            } else {
                let mut next = Vec::with_capacity(size as usize);
                let mut ok = true;
                for i in 0..(size as usize) {
                    match mem.read_u32(args[1] + (i as u64) * 4) {
                        Ok(g) => next.push(g),
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    *kernel.supplementary_groups.lock().unwrap() = next;
                    SyscallOutcome::Continue(0)
                } else {
                    SyscallOutcome::Continue(errno::neg(EFAULT))
                }
            }
        }
        SYS_UMASK => {
            let old = kernel.umask.swap((args[0] as u32) & 0o777, Ordering::AcqRel);
            SyscallOutcome::Continue(i64::from(old))
        }
        SYS_CLOCK_GETTIME => {
            SyscallOutcome::Continue(sys_clock_gettime(kernel, mem, args[0] as i32, args[1]))
        }
        SYS_CLOCK_GETRES => {
            let clk_id = args[0] as i32;
            const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
            const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
            const CLOCK_REALTIME_ALARM: i32 = 8;
            const CLOCK_BOOTTIME_ALARM: i32 = 9;
            const CLOCK_TAI: i32 = 11;
            let valid = matches!(
                clk_id,
                CLOCK_REALTIME
                    | CLOCK_MONOTONIC
                    | CLOCK_PROCESS_CPUTIME_ID
                    | CLOCK_THREAD_CPUTIME_ID
                    | CLOCK_MONOTONIC_RAW
                    | CLOCK_REALTIME_COARSE
                    | CLOCK_MONOTONIC_COARSE
                    | CLOCK_BOOTTIME
                    | CLOCK_REALTIME_ALARM
                    | CLOCK_BOOTTIME_ALARM
                    | CLOCK_TAI
            );
            if !valid {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else {
                let ts = LinuxTimespec {
                    tv_sec: 0,
                    tv_nsec: 1,
                };
                if args[1] != 0 && mem.write_bytes(args[1], &ts.to_bytes()).is_err() {
                    SyscallOutcome::Continue(errno::neg(EFAULT))
                } else {
                    SyscallOutcome::Continue(0)
                }
            }
        }
        SYS_PAUSE => {
            let _sleep_guard = SleepStateGuard::enter(&kernel.process_hooks);
            let bus = kernel.fs.event_bus();
            let ret = loop {
                if kernel.futex.is_exiting() || kernel.is_timed_out() {
                    break errno::neg(EINTR);
                }
                if kernel
                    .signals
                    .has_unblocked_pending(kernel.tid, kernel.sigmask)
                {
                    break errno::neg(EINTR);
                }
                let gen = bus.snapshot();
                bus.wait_until(gen, Some(Instant::now() + Duration::from_millis(5)));
            };
            SyscallOutcome::Continue(ret)
        }
        SYS_ALARM => {
            let secs = args[0] as u32;
            let delay = if secs == 0 {
                None
            } else {
                Some(Duration::from_secs(u64::from(secs)))
            };
            let (prev_rem, _) = kernel.alarm.set_real(delay, Duration::ZERO);
            let rem_secs = if prev_rem.is_zero() {
                0
            } else {
                let rounded =
                    prev_rem.as_secs() + u64::from(prev_rem.subsec_nanos() >= 500_000_000);
                rounded.max(1) as i64
            };
            SyscallOutcome::Continue(rem_secs)
        }
        SYS_GETITIMER => {
            let which = args[0] as i32;
            let out_ptr = args[1];
            if !matches!(which, ITIMER_REAL | ITIMER_VIRTUAL | ITIMER_PROF) {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if out_ptr == 0 {
                SyscallOutcome::Continue(errno::neg(EFAULT))
            } else {
                let (rem, intv) = match which {
                    ITIMER_REAL => kernel.alarm.get_real(),
                    ITIMER_VIRTUAL => kernel.alarm.get_soft_timer(false),
                    _ => kernel.alarm.get_soft_timer(true),
                };
                let mut out = [0u8; 32];
                out[0..8].copy_from_slice(&(intv.as_secs() as i64).to_le_bytes());
                out[8..16].copy_from_slice(&(i64::from(intv.subsec_micros())).to_le_bytes());
                out[16..24].copy_from_slice(&(rem.as_secs() as i64).to_le_bytes());
                out[24..32].copy_from_slice(&(i64::from(rem.subsec_micros())).to_le_bytes());
                if mem.write_bytes(out_ptr, &out).is_err() {
                    SyscallOutcome::Continue(errno::neg(EFAULT))
                } else {
                    SyscallOutcome::Continue(0)
                }
            }
        }
        SYS_SETITIMER => {
            let which = args[0] as i32;
            let new_ptr = args[1];
            let old_ptr = args[2];
            if !matches!(which, ITIMER_REAL | ITIMER_VIRTUAL | ITIMER_PROF) {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if new_ptr == 0 {
                SyscallOutcome::Continue(errno::neg(EFAULT))
            } else {
                let mut raw = [0u8; 32];
                if mem.read_bytes(new_ptr, &mut raw).is_err() {
                    SyscallOutcome::Continue(errno::neg(EFAULT))
                } else {
                    let int_sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
                    let int_usec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                    let val_sec = i64::from_le_bytes(raw[16..24].try_into().unwrap());
                    let val_usec = i64::from_le_bytes(raw[24..32].try_into().unwrap());
                    if int_sec < 0
                        || val_sec < 0
                        || !(0..1_000_000).contains(&int_usec)
                        || !(0..1_000_000).contains(&val_usec)
                    {
                        SyscallOutcome::Continue(errno::neg(EINVAL))
                    } else if old_ptr != 0 && !kernel.vma.is_range_writable(old_ptr, 32) {
                        SyscallOutcome::Continue(errno::neg(EFAULT))
                    } else {
                        let delay = Duration::new(val_sec as u64, (val_usec as u32) * 1000);
                        let interval = Duration::new(int_sec as u64, (int_usec as u32) * 1000);
                        let (prev_rem, prev_int) = match which {
                            ITIMER_REAL => kernel.alarm.set_real(
                                if delay.is_zero() { None } else { Some(delay) },
                                interval,
                            ),
                            ITIMER_VIRTUAL => kernel.alarm.set_soft_timer(false, delay, interval),
                            _ => kernel.alarm.set_soft_timer(true, delay, interval),
                        };
                        if old_ptr != 0 {
                            let mut out = [0u8; 32];
                            out[0..8].copy_from_slice(&(prev_int.as_secs() as i64).to_le_bytes());
                            out[8..16]
                                .copy_from_slice(&(i64::from(prev_int.subsec_micros())).to_le_bytes());
                            out[16..24].copy_from_slice(&(prev_rem.as_secs() as i64).to_le_bytes());
                            out[24..32]
                                .copy_from_slice(&(i64::from(prev_rem.subsec_micros())).to_le_bytes());
                            if mem.write_bytes(old_ptr, &out).is_err() {
                                return SyscallOutcome::Continue(errno::neg(EFAULT));
                            }
                        }
                        SyscallOutcome::Continue(0)
                    }
                }
            }
        }
        SYS_NANOSLEEP => SyscallOutcome::Continue(sys_clock_nanosleep(
            kernel,
            mem,
            CLOCK_MONOTONIC,
            0,
            args[0],
            args[1],
        )),
        SYS_CLOCK_NANOSLEEP => SyscallOutcome::Continue(sys_clock_nanosleep(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2],
            args[3],
        )),
        SYS_SYSINFO => SyscallOutcome::Continue(sys_sysinfo(kernel, mem, args[0])),
        SYS_GETRUSAGE => {
            let who = args[0] as i32;
            if !matches!(who, RUSAGE_SELF | RUSAGE_CHILDREN | RUSAGE_THREAD) {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if args[1] == 0 {
                SyscallOutcome::Continue(errno::neg(EFAULT))
            } else {
                let mut raw = [0u8; 144];
                if who != RUSAGE_CHILDREN {
                    let elapsed = kernel.start_instant.elapsed();
                    let utime_us = elapsed.as_micros() as i64;
                    let sec = utime_us / 1_000_000;
                    let usec = utime_us % 1_000_000;
                    raw[0..8].copy_from_slice(&sec.to_le_bytes());
                    raw[8..16].copy_from_slice(&usec.to_le_bytes());
                    let maxrss = kernel.vma.total_mapped_kb() as i64;
                    raw[32..40].copy_from_slice(&maxrss.to_le_bytes());
                }
                if mem.write_bytes(args[1], &raw).is_err() {
                    SyscallOutcome::Continue(errno::neg(EFAULT))
                } else {
                    SyscallOutcome::Continue(0)
                }
            }
        }
        SYS_TIMES => {
            let ticks = (kernel.start_instant.elapsed().as_millis() / 10) as i64;
            let stime = ((kernel.stats.total_syscalls / 500) as i64).min(ticks);
            let utime = ticks.saturating_sub(stime).max(if ticks > 0 { 1 } else { 0 });
            let cutime = kernel.child_utime_ticks.load(Ordering::Acquire) as i64;
            let cstime = kernel.child_stime_ticks.load(Ordering::Acquire) as i64;
            if args[0] != 0 {
                let mut raw = [0u8; 32];
                raw[0..8].copy_from_slice(&utime.to_le_bytes());
                raw[8..16].copy_from_slice(&stime.to_le_bytes());
                raw[16..24].copy_from_slice(&cutime.to_le_bytes());
                raw[24..32].copy_from_slice(&cstime.to_le_bytes());
                if mem.write_bytes(args[0], &raw).is_err() {
                    return SyscallOutcome::Continue(errno::neg(EFAULT));
                }
            }
            SyscallOutcome::Continue(ticks)
        }
        SYS_GETPRIORITY => {
            let which = args[0] as i32;
            let who = args[1] as i32;
            if !matches!(which, 0..=2) {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if who < 0 {
                SyscallOutcome::Continue(errno::neg(ESRCH))
            } else {
                let valid_who = match which {
                    0 /* PRIO_PROCESS */ => {
                        who == 0
                            || who == kernel.config.pid as i32
                            || who == kernel.config.ppid as i32
                            || kernel.known_children.lock().unwrap().contains_key(&who)
                            || kernel.signals.has_thread(who as u32)
                    }
                    1 /* PRIO_PGRP */ => {
                        who == 0
                            || who == kernel.config.pgid as i32
                            || kernel.known_children.lock().unwrap().contains_key(&who)
                            || kernel
                                .process_hooks
                                .as_ref()
                                .is_some_and(|h| h.has_child_pgid(who as u32))
                    }
                    2 /* PRIO_USER */ => {
                        let u = kernel.user_ns.lock().unwrap();
                        who == 0
                            || who == u.ruid as i32
                            || who == u.euid as i32
                            || who == u.suid as i32
                            || u.euid == 0
                    }
                    _ => false,
                };
                if valid_who {
                    let target_tid = if which == 0 {
                        if who == 0 { kernel.tid } else { who as u32 }
                    } else {
                        kernel.tid
                    };
                    let cur_nice = kernel.thread_nice_for(target_tid);
                    SyscallOutcome::Continue(i64::from(20 - cur_nice))
                } else {
                    SyscallOutcome::Continue(errno::neg(ESRCH))
                }
            }
        }
        SYS_SETPRIORITY => {
            let which = args[0] as i32;
            let who = args[1] as i32;
            let prio = args[2] as i32;
            if !matches!(which, 0..=2) {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if who < 0 {
                SyscallOutcome::Continue(errno::neg(ESRCH))
            } else {
                let clamped = prio.clamp(-20, 19);
                let target_tid = if which == 0 && who != 0 {
                    who as u32
                } else {
                    kernel.tid
                };
                let cur = kernel.thread_nice_for(target_tid);
                let has_sys_nice = (kernel.cap_effective & (1u64 << 23)) != 0;
                let euid = kernel.user_ns.lock().unwrap().euid;
                let is_self_or_sibling = who == 0
                    || who == kernel.tid as i32
                    || who == kernel.config.pid as i32
                    || kernel.signals.has_thread(who as u32);
                if which == 0
                    && !is_self_or_sibling
                    && !kernel.known_children.lock().unwrap().contains_key(&who)
                    && euid != 0
                    && !has_sys_nice
                {
                    SyscallOutcome::Continue(errno::neg(EPERM))
                } else if clamped < cur && !has_sys_nice {
                    SyscallOutcome::Continue(errno::neg(EACCES))
                } else {
                    if which == 0 {
                        kernel.thread_nice.lock().unwrap().insert(target_tid, clamped);
                        if target_tid == kernel.config.pid || who == 0 && kernel.tid == kernel.config.pid {
                            kernel.nice.store(clamped, Ordering::Release);
                        }
                        if let Some(ref hooks) = kernel.process_hooks {
                            if target_tid == kernel.tid {
                                hooks.set_host_thread_nice(clamped);
                            }
                            hooks.on_nice_changed(target_tid, clamped);
                        }
                    } else {
                        kernel.nice.store(clamped, Ordering::Release);
                        let tids: Vec<u32> = kernel.signals.live_tids();
                        {
                            let mut tn = kernel.thread_nice.lock().unwrap();
                            for &t in &tids {
                                tn.insert(t, clamped);
                            }
                        }
                        if let Some(ref hooks) = kernel.process_hooks {
                            hooks.set_host_thread_nice(clamped);
                            for t in tids {
                                hooks.on_nice_changed(t, clamped);
                            }
                        }
                    }
                    SyscallOutcome::Continue(0)
                }
            }
        }
        SYS_SCHED_SETPARAM => SyscallOutcome::Continue(sys_sched_setparam(
            kernel,
            mem,
            args[0] as i32,
            args[1],
        )),
        SYS_SCHED_SETSCHEDULER => SyscallOutcome::Continue(sys_sched_setscheduler(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2],
        )),
        SYS_SCHED_SETATTR => SyscallOutcome::Continue(sys_sched_setattr(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
        )),
        SYS_SCHED_GETATTR => SyscallOutcome::Continue(sys_sched_getattr(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
            args[3] as u32,
        )),
        SYS_TIMER_CREATE => SyscallOutcome::Continue(sys_timer_create(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
        )),
        SYS_TIMER_SETTIME => SyscallOutcome::Continue(sys_timer_settime(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2],
            args[3],
        )),
        SYS_TIMER_GETTIME => SyscallOutcome::Continue(sys_timer_gettime(
            kernel,
            mem,
            args[0] as i32,
            args[1],
        )),
        SYS_TIMER_GETOVERRUN => {
            let tid = args[0] as i32;
            let timers = kernel.posix_timers.lock().unwrap();
            match timers.get(&tid) {
                Some(t) => SyscallOutcome::Continue(i64::from(t.overrun.load(Ordering::Acquire))),
                None => SyscallOutcome::Continue(errno::neg(EINVAL)),
            }
        }
        SYS_TIMER_DELETE => {
            let tid = args[0] as i32;
            let mut timers = kernel.posix_timers.lock().unwrap();
            if timers.remove(&tid).is_some() {
                kernel.alarm.cancel_posix_timer(tid);
                SyscallOutcome::Continue(0)
            } else {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            }
        }
        SYS_SCHED_SETAFFINITY => {
            let pid = args[0] as i32;
            let cpusetsize = args[1] as usize;
            let mask_ptr = args[2];
            if pid < 0 || cpusetsize == 0 {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if mask_ptr == 0 {
                SyscallOutcome::Continue(errno::neg(EFAULT))
            } else {
                let mut first = [0u8; 8];
                let take = cpusetsize.min(8);
                if mem.read_bytes(mask_ptr, &mut first[..take]).is_err() {
                    SyscallOutcome::Continue(errno::neg(EFAULT))
                } else if (first[0] & 0x3) == 0 {
                    SyscallOutcome::Continue(errno::neg(EINVAL))
                } else {
                    let self_pid = kernel.config.pid as i32;
                    let is_self = pid == 0
                        || pid == self_pid
                        || kernel.signals.has_thread(pid as u32);
                    if !is_self {
                        let exists = pid == 1
                            || pid == kernel.config.ppid as i32
                            || kernel.known_children.lock().unwrap().contains_key(&pid)
                            || kernel
                                .process_hooks
                                .as_ref()
                                .is_some_and(|h| h.has_live_process(pid));
                        if !exists {
                            return SyscallOutcome::Continue(errno::neg(ESRCH));
                        }
                        if !can_sched_modify_target(kernel, pid) {
                            return SyscallOutcome::Continue(errno::neg(EPERM));
                        }
                    }
                    let masked = u64::from(first[0] & 0x3);
                    if is_self {
                        kernel.sched_affinity_mask.store(masked, Ordering::Release);
                        if kernel.vvar_addr != 0 {
                            let cpu = masked.trailing_zeros();
                            let _ = mem.map_pages(
                                kernel.vvar_addr,
                                4096,
                                hypercage_abi::memory::PagePerms::USER_RW,
                            );
                            let _ = mem.write_u32(
                                kernel.vvar_addr + hypercage_abi::vdso::VVAR_OFF_CPU_ID as u64,
                                cpu,
                            );
                            let _ = mem.map_pages(
                                kernel.vvar_addr,
                                4096,
                                hypercage_abi::memory::PagePerms::USER_RO,
                            );
                        }
                    }
                    SyscallOutcome::Continue(0)
                }
            }
        }
        SYS_SCHED_GETAFFINITY => SyscallOutcome::Continue(sys_sched_getaffinity(
            kernel,
            mem,
            args[0] as i32,
            args[1] as usize,
            args[2],
        )),
        SYS_SCHED_GETPARAM => {
            let pid = args[0] as i32;
            let param_addr = args[1];
            if pid < 0 || param_addr == 0 {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if !sched_pid_exists(kernel, pid) {
                SyscallOutcome::Continue(errno::neg(ESRCH))
            } else {
                let is_other = pid > 0 && pid != kernel.config.pid as i32;
                let prio = if is_other {
                    if let Some((_, p)) = kernel.child_sched_params.lock().unwrap().get(&pid).copied()
                    {
                        p as u32
                    } else if let Some((_, p)) = kernel
                        .process_hooks
                        .as_ref()
                        .and_then(|h| h.get_process_sched_param(pid))
                    {
                        p as u32
                    } else if kernel.sched_reset_on_fork.load(Ordering::Acquire) {
                        0u32
                    } else {
                        kernel.sched_priority.load(Ordering::Acquire) as u32
                    }
                } else {
                    kernel.sched_priority.load(Ordering::Acquire) as u32
                };
                if mem.write_u32(param_addr, prio).is_err() {
                    SyscallOutcome::Continue(errno::neg(EFAULT))
                } else {
                    SyscallOutcome::Continue(0)
                }
            }
        }
        SYS_SCHED_GETSCHEDULER => {
            let pid = args[0] as i32;
            if pid < 0 {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if pid != 0
                && pid != kernel.config.pid as i32
                && pid != kernel.config.ppid as i32
                && pid != 1
                && !kernel.known_children.lock().unwrap().contains_key(&pid)
                && !kernel.signals.has_thread(pid as u32)
            {
                SyscallOutcome::Continue(errno::neg(ESRCH))
            } else {
                let is_child = pid > 0
                    && pid != kernel.config.pid as i32
                    && kernel.known_children.lock().unwrap().contains_key(&pid);
                let pol = if is_child && kernel.sched_reset_on_fork.load(Ordering::Acquire) {
                    0u32
                } else {
                    kernel.sched_policy.load(Ordering::Acquire)
                };
                SyscallOutcome::Continue(i64::from(pol))
            }
        }
        SYS_SCHED_GET_PRIORITY_MAX => match args[0] as i32 {
            0 | 3 | 5 | 6 => SyscallOutcome::Continue(0), // SCHED_OTHER / BATCH / IDLE / DEADLINE
            1 | 2 => SyscallOutcome::Continue(99),        // SCHED_FIFO / SCHED_RR
            _ => SyscallOutcome::Continue(errno::neg(EINVAL)),
        },
        SYS_SCHED_GET_PRIORITY_MIN => match args[0] as i32 {
            0 | 3 | 5 | 6 => SyscallOutcome::Continue(0), // SCHED_OTHER / BATCH / IDLE / DEADLINE
            1 | 2 => SyscallOutcome::Continue(1),         // SCHED_FIFO / SCHED_RR
            _ => SyscallOutcome::Continue(errno::neg(EINVAL)),
        },
        SYS_SCHED_RR_GET_INTERVAL => {
            let pid = args[0] as i32;
            let tp_addr = args[1];
            if pid < 0 {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if !sched_pid_exists(kernel, pid) {
                SyscallOutcome::Continue(errno::neg(ESRCH))
            } else if tp_addr == 0 {
                SyscallOutcome::Continue(errno::neg(EFAULT))
            } else {
                // Linux returns 0s,0ns for SCHED_FIFO (policy 1) and 100ms for SCHED_OTHER/SCHED_RR.
                let cur_policy = kernel.sched_policy.load(Ordering::Acquire);
                let ts = if cur_policy == 1 {
                    LinuxTimespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    }
                } else {
                    LinuxTimespec {
                        tv_sec: 0,
                        tv_nsec: 100_000_000,
                    }
                };
                if mem.write_bytes(tp_addr, &ts.to_bytes()).is_err() {
                    SyscallOutcome::Continue(errno::neg(EFAULT))
                } else {
                    SyscallOutcome::Continue(0)
                }
            }
        }
        SYS_REBOOT => {
            const LINUX_REBOOT_MAGIC1: u32 = 0xfee1_dead;
            const LINUX_REBOOT_MAGIC2: u32 = 0x2812_1969;
            const LINUX_REBOOT_MAGIC2A: u32 = 0x0512_1996;
            const LINUX_REBOOT_MAGIC2B: u32 = 0x1604_1998;
            const LINUX_REBOOT_MAGIC2C: u32 = 0x2011_2000;
            const LINUX_REBOOT_CMD_CAD_ON: u32 = 0x89ab_cdef;
            const LINUX_REBOOT_CMD_CAD_OFF: u32 = 0x0000_0000;
            let magic1 = args[0] as u32;
            let magic2 = args[1] as u32;
            let cmd = args[2] as u32;
            let has_cap_sys_boot = (kernel.cap_effective & (1u64 << 22)) != 0;
            if !has_cap_sys_boot {
                SyscallOutcome::Continue(errno::neg(EPERM))
            } else if magic1 != LINUX_REBOOT_MAGIC1
                || !matches!(
                    magic2,
                    LINUX_REBOOT_MAGIC2
                        | LINUX_REBOOT_MAGIC2A
                        | LINUX_REBOOT_MAGIC2B
                        | LINUX_REBOOT_MAGIC2C
                )
            {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else if matches!(cmd, LINUX_REBOOT_CMD_CAD_ON | LINUX_REBOOT_CMD_CAD_OFF) {
                SyscallOutcome::Continue(0)
            } else {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            }
        }
        SYS_SETXATTR | SYS_LSETXATTR => SyscallOutcome::Continue(sys_setxattr(
            kernel,
            mem,
            Ok((args[0], nr == SYS_LSETXATTR)),
            args[1],
            args[2],
            args[3],
            args[4] as i32,
        )),
        SYS_FSETXATTR => SyscallOutcome::Continue(sys_setxattr(
            kernel,
            mem,
            Err(args[0] as i32),
            args[1],
            args[2],
            args[3],
            args[4] as i32,
        )),
        SYS_GETXATTR | SYS_LGETXATTR => SyscallOutcome::Continue(sys_getxattr(
            kernel,
            mem,
            Ok((args[0], nr == SYS_LGETXATTR)),
            args[1],
            args[2],
            args[3],
        )),
        SYS_FGETXATTR => SyscallOutcome::Continue(sys_getxattr(
            kernel,
            mem,
            Err(args[0] as i32),
            args[1],
            args[2],
            args[3],
        )),
        SYS_LISTXATTR | SYS_LLISTXATTR => SyscallOutcome::Continue(sys_listxattr(
            kernel,
            mem,
            Ok((args[0], nr == SYS_LLISTXATTR)),
            args[1],
            args[2],
        )),
        SYS_FLISTXATTR => SyscallOutcome::Continue(sys_listxattr(
            kernel,
            mem,
            Err(args[0] as i32),
            args[1],
            args[2],
        )),
        SYS_REMOVEXATTR | SYS_LREMOVEXATTR => SyscallOutcome::Continue(sys_removexattr(
            kernel,
            mem,
            Ok((args[0], nr == SYS_LREMOVEXATTR)),
            args[1],
        )),
        SYS_FREMOVEXATTR => SyscallOutcome::Continue(sys_removexattr(
            kernel,
            mem,
            Err(args[0] as i32),
            args[1],
        )),
        SYS_GETTIMEOFDAY => {
            SyscallOutcome::Continue(sys_gettimeofday(kernel, mem, args[0], args[1]))
        }
        SYS_SETTIMEOFDAY => SyscallOutcome::Continue(sys_settimeofday(kernel, mem, args[0], args[1])),
        SYS_CLOCK_SETTIME => {
            SyscallOutcome::Continue(sys_clock_settime(kernel, mem, args[0] as i32, args[1]))
        }
        SYS_TIME => {
            let (secs, _) = kernel.vtime.lock().unwrap().realtime_now_sec_nsec();
            if args[0] != 0 && mem.write_u64(args[0], secs as u64).is_err() {
                SyscallOutcome::Continue(errno::neg(EFAULT))
            } else {
                SyscallOutcome::Continue(secs)
            }
        }
        SYS_GETCPU => {
            let mask = kernel.sched_affinity_mask.load(Ordering::Acquire) & 0x3;
            let cpu = if mask == 0 { 0 } else { mask.trailing_zeros() };
            if args[0] != 0 && mem.write_u32(args[0], cpu).is_err() {
                return SyscallOutcome::Continue(errno::neg(EFAULT));
            }
            if args[1] != 0 && mem.write_u32(args[1], 0).is_err() {
                return SyscallOutcome::Continue(errno::neg(EFAULT));
            }
            SyscallOutcome::Continue(0)
        }
        SYS_GETRANDOM => {
            SyscallOutcome::Continue(sys_getrandom(kernel, mem, args[0], args[1], args[2] as u32))
        }
        SYS_SET_TID_ADDRESS => {
            kernel.clear_child_tid = args[0];
            SyscallOutcome::Continue(i64::from(kernel.tid))
        }
        SYS_SET_ROBUST_LIST => {
            if args[1] != 24 {
                return SyscallOutcome::Continue(errno::neg(EINVAL));
            }
            kernel.robust_list_head = args[0];
            SyscallOutcome::Continue(0)
        }
        SYS_ARCH_PRCTL => SyscallOutcome::Continue(sys_arch_prctl(mem, args[0], args[1])),
        SYS_GETRLIMIT => {
            SyscallOutcome::Continue(sys_prlimit64(kernel, mem, 0, args[0] as u32, 0, args[1]))
        }
        SYS_SETRLIMIT => {
            SyscallOutcome::Continue(sys_prlimit64(kernel, mem, 0, args[0] as u32, args[1], 0))
        }
        SYS_PRLIMIT64 => SyscallOutcome::Continue(sys_prlimit64(
            kernel,
            mem,
            args[0] as i32,
            args[1] as u32,
            args[2],
            args[3],
        )),
        SYS_IOCTL => {
            SyscallOutcome::Continue(sys_ioctl(kernel, mem, args[0] as i32, args[1], args[2]))
        }
        SYS_FCNTL => SyscallOutcome::Continue(sys_fcntl(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
        )),
        SYS_FLOCK => {
            let fd = args[0] as i32;
            let op = args[1] as u32;
            let shared_path = if kernel.vma.has_buffered_shared_mappings() {
                kernel.fs.fd_host_path(fd)
            } else {
                None
            };
            if let Some(ref hp) = shared_path {
                kernel.vma.flush_shared_for_path(mem, hp);
            }
            let is_blocking = (op & hypercage_abi::syscall::LOCK_NB) == 0
                && (op & (hypercage_abi::syscall::LOCK_SH | hypercage_abi::syscall::LOCK_EX)) != 0;
            let res = if is_blocking {
                let _sleep_guard = SleepStateGuard::enter(&kernel.process_hooks);
                let nb_op = op | hypercage_abi::syscall::LOCK_NB;
                let bus = kernel.fs.event_bus();
                loop {
                    match kernel.fs.flock(fd, nb_op) {
                        Err(e) if e == EAGAIN => {
                            if kernel.is_timed_out() || kernel.futex.is_exiting() {
                                break Err(EINTR);
                            }
                            if kernel
                                .signals
                                .has_unblocked_pending(kernel.tid, kernel.sigmask)
                            {
                                break Err(EINTR);
                            }
                            let epoch = bus.snapshot();
                            bus.wait_until(
                                epoch,
                                Some(Instant::now() + Duration::from_millis(2)),
                            );
                        }
                        other => break other,
                    }
                }
            } else {
                kernel.fs.flock(fd, op)
            };
            if let Some(ref hp) = shared_path {
                kernel.vma.refresh_shared_for_path(mem, hp);
            }
            match res {
                Ok(()) => SyscallOutcome::Continue(0),
                Err(e) => SyscallOutcome::Continue(errno::neg(e)),
            }
        }
        SYS_RT_SIGACTION => SyscallOutcome::Continue(sys_rt_sigaction(
            kernel,
            mem,
            args[0] as u32,
            args[1],
            args[2],
            args[3],
        )),
        SYS_RT_SIGPROCMASK => SyscallOutcome::Continue(sys_rt_sigprocmask(
            kernel,
            mem,
            args[0] as u32,
            args[1],
            args[2],
            args[3],
        )),
        SYS_RT_SIGPENDING => {
            SyscallOutcome::Continue(sys_rt_sigpending(kernel, mem, args[0], args[1]))
        }
        SYS_RT_SIGTIMEDWAIT => SyscallOutcome::Continue(sys_rt_sigtimedwait(
            kernel,
            mem,
            args[0],
            args[1],
            args[2],
            args[3],
        )),
        SYS_RT_SIGSUSPEND => {
            SyscallOutcome::Continue(sys_rt_sigsuspend(kernel, mem, args[0], args[1]))
        }
        SYS_RT_SIGRETURN => sys_rt_sigreturn(kernel, mem, regs),
        SYS_KILL => sys_kill(kernel, args[0] as i32, args[1] as u32),
        SYS_PIDFD_OPEN => {
            let pid = args[0] as i32;
            let flags = args[1] as u32;
            const PIDFD_NONBLOCK: u32 = 0o4000;
            const PIDFD_THREAD: u32 = 0o2000;
            if pid <= 0 || (flags & !(PIDFD_NONBLOCK | PIDFD_THREAD)) != 0 {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else {
                SyscallOutcome::PidFdOpen(PidFdOpenRequest { pid, flags })
            }
        }
        SYS_PIDFD_SEND_SIGNAL => {
            let pidfd = args[0] as i32;
            let sig = args[1] as u32;
            let info_ptr = args[2];
            let flags = args[3] as u32;
            if flags != 0 || sig > 64 {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else {
                match kernel.fs.pidfd_pid_for_signal(pidfd) {
                    Ok(target_pid) => {
                        let mut custom_code = SI_USER;
                        let mut custom_val: Option<u64> = None;
                        if info_ptr != 0 {
                            let mut raw_si = [0u8; LinuxSigInfo::SIZE];
                            if mem.read_bytes(info_ptr, &mut raw_si).is_err() {
                                return SyscallOutcome::Continue(errno::neg(EFAULT));
                            }
                            let si_signo =
                                i32::from_le_bytes(raw_si[0..4].try_into().unwrap());
                            let si_code =
                                i32::from_le_bytes(raw_si[8..12].try_into().unwrap());
                            let si_val =
                                u64::from_le_bytes(raw_si[24..32].try_into().unwrap());
                            if si_signo != sig as i32 {
                                return SyscallOutcome::Continue(errno::neg(EINVAL));
                            }
                            if (si_code >= 0 || si_code == SI_TKILL)
                                && target_pid != kernel.config.pid as i32
                            {
                                return SyscallOutcome::Continue(errno::neg(EPERM));
                            }
                            custom_code = si_code;
                            custom_val = Some(si_val);
                        }
                        if target_pid == 1 && kernel.user_ns.lock().unwrap().euid != 0 {
                            return SyscallOutcome::Continue(errno::neg(EPERM));
                        }
                        if target_pid == kernel.config.pid as i32 {
                            if sig > 0 {
                                kernel.signals.queue_to_process(PendingSignal {
                                    signum: sig,
                                    si_code: custom_code,
                                    si_pid: kernel.config.pid as i32,
                                    si_uid: kernel.config.uid,
                                    si_value: custom_val,
                                    si_sigsys: None,
                                });
                            }
                            SyscallOutcome::Continue(0)
                        } else if let Err(e) = kernel.fs.check_landlock_signal(target_pid) {
                            SyscallOutcome::Continue(errno::neg(e))
                        } else {
                            SyscallOutcome::Kill(KillRequest {
                                pid: target_pid,
                                signum: sig,
                                si_code: custom_code,
                                si_value: custom_val,
                            })
                        }
                    }
                    Err(e) => SyscallOutcome::Continue(errno::neg(e)),
                }
            }
        }
        SYS_TKILL => SyscallOutcome::Continue(sys_tkill(kernel, args[0] as i32, args[1] as u32)),
        SYS_TGKILL => SyscallOutcome::Continue(sys_tgkill(
            kernel,
            args[0] as i32,
            args[1] as i32,
            args[2] as u32,
        )),
        SYS_RT_SIGQUEUEINFO => sys_rt_sigqueueinfo(
            kernel,
            mem,
            args[0] as i32,
            args[1] as u32,
            args[2],
        ),
        SYS_RT_TGSIGQUEUEINFO => sys_rt_tgsigqueueinfo(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2] as u32,
            args[3],
        ),
        SYS_SIGALTSTACK => SyscallOutcome::Continue(sys_sigaltstack(kernel, mem, args[0], args[1])),
        SYS_SCHED_YIELD => {
            std::thread::yield_now();
            SyscallOutcome::Continue(0)
        }
        SYS_FUTEX => SyscallOutcome::Continue(sys_futex(kernel, mem, args)),
        SYS_FUTEX_WAITV => SyscallOutcome::Continue(sys_futex_waitv(kernel, mem, args)),
        SYS_RSEQ => SyscallOutcome::Continue(errno::neg(ENOSYS)),

        // === Event & IPC syscalls (pipe2, eventfd2, timerfd, signalfd4, poll/ppoll, epoll, inotify) ===
        SYS_PIPE => SyscallOutcome::Continue(sys_pipe2(kernel, mem, args[0], 0)),
        SYS_PIPE2 => SyscallOutcome::Continue(sys_pipe2(kernel, mem, args[0], args[1] as i32)),
        SYS_EVENTFD => SyscallOutcome::Continue(sys_eventfd2(kernel, args[0] as u32, 0)),
        SYS_EVENTFD2 => {
            SyscallOutcome::Continue(sys_eventfd2(kernel, args[0] as u32, args[1] as i32))
        }
        SYS_TIMERFD_CREATE => {
            SyscallOutcome::Continue(sys_timerfd_create(kernel, args[0] as i32, args[1] as i32))
        }
        SYS_TIMERFD_SETTIME => SyscallOutcome::Continue(sys_timerfd_settime(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2],
            args[3],
        )),
        SYS_TIMERFD_GETTIME => {
            SyscallOutcome::Continue(sys_timerfd_gettime(kernel, mem, args[0] as i32, args[1]))
        }
        SYS_SIGNALFD => SyscallOutcome::Continue(sys_signalfd4(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            0,
        )),
        SYS_SIGNALFD4 => SyscallOutcome::Continue(sys_signalfd4(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3] as i32,
        )),
        SYS_SELECT => SyscallOutcome::Continue(sys_select(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
            args[4],
            false,
            0,
        )),
        SYS_PSELECT6 => SyscallOutcome::Continue(sys_pselect6(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
            args[4],
            args[5],
        )),
        SYS_POLL => SyscallOutcome::Continue(sys_poll(
            kernel,
            mem,
            args[0],
            args[1],
            args[2] as i32,
            0,
        )),
        SYS_PPOLL => SyscallOutcome::Continue(sys_ppoll(
            kernel, mem, args[0], args[1], args[2], args[3],
        )),
        SYS_EPOLL_CREATE => {
            if (args[0] as i32) <= 0 {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else {
                SyscallOutcome::Continue(sys_epoll_create1(kernel, 0))
            }
        }
        SYS_EPOLL_CREATE1 => SyscallOutcome::Continue(sys_epoll_create1(kernel, args[0] as i32)),
        SYS_EPOLL_CTL => SyscallOutcome::Continue(sys_epoll_ctl(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2] as i32,
            args[3],
        )),
        SYS_EPOLL_WAIT => SyscallOutcome::Continue(sys_epoll_pwait(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3] as i32,
            0,
        )),
        SYS_EPOLL_PWAIT => SyscallOutcome::Continue(sys_epoll_pwait(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3] as i32,
            args[4],
        )),
        SYS_EPOLL_PWAIT2 => SyscallOutcome::Continue(sys_epoll_pwait2(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3],
            args[4],
            args[5],
        )),
        SYS_INOTIFY_INIT => SyscallOutcome::Continue(sys_inotify_init1(kernel, 0)),
        SYS_INOTIFY_INIT1 => SyscallOutcome::Continue(sys_inotify_init1(kernel, args[0] as i32)),
        SYS_INOTIFY_ADD_WATCH => SyscallOutcome::Continue(sys_inotify_add_watch(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
        )),
        SYS_INOTIFY_RM_WATCH => {
            SyscallOutcome::Continue(sys_inotify_rm_watch(kernel, args[0] as i32, args[1] as i32))
        }

        // === Co-Permission Dropping (Monotonic Privilege Narrowing) ===
        SYS_PRCTL => SyscallOutcome::Continue(sys_prctl(kernel, mem, args)),
        SYS_PTRACE => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_PTRACE);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_ptrace(
                kernel,
                mem,
                args[0],
                args[1] as i32,
                args[2],
                args[3],
            ))
        }
        SYS_PROCESS_VM_READV => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_PROCESS_VM_READV);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_process_vm_rw(
                kernel,
                mem,
                args[0] as i32,
                args[1],
                args[2],
                args[3],
                args[4],
                args[5],
                false,
            ))
        }
        SYS_PROCESS_VM_WRITEV => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_PROCESS_VM_WRITEV);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_process_vm_rw(
                kernel,
                mem,
                args[0] as i32,
                args[1],
                args[2],
                args[3],
                args[4],
                args[5],
                true,
            ))
        }
        SYS_CAPGET => SyscallOutcome::Continue(sys_capget(kernel, mem, args[0], args[1])),
        SYS_CAPSET => SyscallOutcome::Continue(sys_capset(kernel, mem, args[0], args[1])),
        SYS_LANDLOCK_CREATE_RULESET => SyscallOutcome::Continue(sys_landlock_create_ruleset(
            kernel,
            mem,
            args[0],
            args[1] as usize,
            args[2] as u32,
        )),
        SYS_LANDLOCK_ADD_RULE => SyscallOutcome::Continue(sys_landlock_add_rule(
            kernel,
            mem,
            args[0] as i32,
            args[1] as u32,
            args[2],
            args[3] as u32,
        )),
        SYS_LANDLOCK_RESTRICT_SELF => SyscallOutcome::Continue(sys_landlock_restrict_self(
            kernel,
            args[0] as i32,
            args[1] as u32,
        )),
        SYS_SECCOMP => {
            SyscallOutcome::Continue(sys_seccomp(kernel, mem, args[0], args[1], args[2]))
        }
        SYS_CHROOT => SyscallOutcome::Continue(sys_chroot(kernel, mem, args[0])),
        SYS_ACCT => SyscallOutcome::Continue(sys_acct(kernel, mem, args[0])),

        // === Opt-in Container BPF, Userfaultfd & Linux Keyring (`hypercage-container`) ===
        // Strictly denied with `-ENOSYS` unless `config.allow_container_bpf_keyring` is enabled.
        SYS_USERFAULTFD => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_USERFAULTFD);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_userfaultfd(kernel, args[0] as u32))
        }
        SYS_BPF => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_BPF);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_bpf_container(
                kernel,
                mem,
                args[0] as u32,
                args[1],
                args[2] as u32,
            ))
        }
        SYS_ADD_KEY => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_ADD_KEY);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_add_key_container(
                kernel,
                mem,
                args[0],
                args[1],
                args[2],
                args[3] as usize,
                args[4] as i32,
            ))
        }
        SYS_REQUEST_KEY => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_REQUEST_KEY);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_request_key_container(
                kernel,
                mem,
                args[0],
                args[1],
                args[2],
                args[3] as i32,
            ))
        }
        SYS_KEYCTL => {
            if !kernel.config.allow_container_bpf_keyring {
                kernel.stats.record_denied(SYS_KEYCTL);
                return SyscallOutcome::Continue(errno::neg(ENOSYS));
            }
            SyscallOutcome::Continue(sys_keyctl_container(
                kernel,
                mem,
                args[0] as u32,
                args[1],
                args[2],
                args[3],
                args[4],
            ))
        }

        SYS_MSEAL => SyscallOutcome::Continue(kernel.vma.mseal(args[0], args[1], args[2])),
        SYS_FILE_GETATTR => SyscallOutcome::Continue(sys_file_getattr(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
            args[4] as u32,
        )),
        SYS_FILE_SETATTR => SyscallOutcome::Continue(sys_file_setattr(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3],
            args[4] as u32,
        )),
        SYS_IOPRIO_SET => SyscallOutcome::Continue(sys_ioprio_set(
            kernel,
            args[0] as i32,
            args[1] as i32,
            args[2] as i32,
        )),
        SYS_IOPRIO_GET => SyscallOutcome::Continue(sys_ioprio_get(
            kernel,
            args[0] as i32,
            args[1] as i32,
        )),
        SYS_KCMP => SyscallOutcome::Continue(sys_kcmp(
            kernel,
            args[0] as i32,
            args[1] as i32,
            args[2] as i32,
            args[3],
            args[4],
        )),
        SYS_SYSFS => SyscallOutcome::Continue(sys_sysfs(mem, args[0] as i32, args[1], args[2])),
        SYS_USTAT => SyscallOutcome::Continue(sys_ustat(kernel, mem, args[0] as u32, args[1])),
        SYS_CACHESTAT => SyscallOutcome::Continue(sys_cachestat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3] as u32,
        )),
        SYS_LSM_LIST_MODULES => SyscallOutcome::Continue(sys_lsm_list_modules(
            mem,
            args[0],
            args[1],
            args[2] as u32,
        )),
        SYS_LSM_GET_SELF_ATTR => SyscallOutcome::Continue(sys_lsm_self_attr(
            mem,
            args[0] as u64,
            args[1],
            args[2],
            args[3] as u32,
        )),
        SYS_LSM_SET_SELF_ATTR => SyscallOutcome::Continue(sys_lsm_self_attr(
            mem,
            args[0] as u64,
            args[1],
            args[2],
            args[3] as u32,
        )),
        SYS_READAHEAD => SyscallOutcome::Continue(sys_readahead(kernel, args[0] as i32)),
        SYS_SYNC_FILE_RANGE => SyscallOutcome::Continue(sys_sync_file_range(
            kernel,
            args[0] as i32,
            args[1] as i64,
            args[2] as i64,
            args[3] as u32,
        )),
        SYS_MEMBARRIER => SyscallOutcome::Continue(sys_membarrier(
            kernel,
            args[0] as i32,
            args[1] as u32,
        )),
        SYS_LISTMOUNT => SyscallOutcome::Continue(sys_listmount(
            kernel,
            mem,
            args[0],
            args[1],
            args[2] as usize,
            args[3],
        )),
        SYS_IO_SETUP => SyscallOutcome::Continue(sys_io_setup(
            kernel,
            mem,
            args[0] as i32,
            args[1],
        )),
        SYS_IO_DESTROY => SyscallOutcome::Continue(sys_io_destroy(kernel, args[0])),
        SYS_IO_SUBMIT => SyscallOutcome::Continue(sys_io_submit(
            kernel,
            mem,
            args[0],
            args[1] as i64,
            args[2],
        )),
        SYS_IO_GETEVENTS => SyscallOutcome::Continue(sys_io_getevents(
            kernel,
            mem,
            args[0],
            args[1] as i64,
            args[2] as i64,
            args[3],
            args[4],
        )),
        SYS_IO_CANCEL => SyscallOutcome::Continue(sys_io_cancel(
            kernel,
            mem,
            args[0],
            args[1],
            args[2],
        )),

        // === In-VMM System V IPC (`msg*`, `sem*`, `shm*`) & POSIX Message Queues (`mq_*`) ===
        SYS_MSGGET => {
            let uns = kernel.user_ns.lock().unwrap();
            let (uid, gid) = (uns.euid, uns.egid);
            drop(uns);
            let limit = kernel.fs.msgmni_limit();
            let cap_ipc_owner = (kernel.cap_effective & (1u64 << 15)) != 0;
            SyscallOutcome::Continue(match kernel.sysvipc.msgget_with_limit(
                args[0] as i32,
                args[1] as i32,
                uid,
                gid,
                limit,
                cap_ipc_owner,
            ) {
                Ok(id) => i64::from(id),
                Err(e) => errno::neg(e),
            })
        }
        SYS_MSGSND => SyscallOutcome::Continue(sys_msgsnd(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as isize,
            args[3] as i32,
        )),
        SYS_MSGRCV => SyscallOutcome::Continue(sys_msgrcv(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as isize,
            args[3] as i64,
            args[4] as i32,
        )),
        SYS_MSGCTL => SyscallOutcome::Continue(sys_msgctl(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2],
        )),
        SYS_SEMGET => {
            let uns = kernel.user_ns.lock().unwrap();
            let (uid, gid) = (uns.euid, uns.egid);
            drop(uns);
            SyscallOutcome::Continue(match kernel.sysvipc.semget(
                args[0] as i32,
                args[1] as i32,
                args[2] as i32,
                uid,
                gid,
            ) {
                Ok(id) => i64::from(id),
                Err(e) => errno::neg(e),
            })
        }
        SYS_SEMOP => SyscallOutcome::Continue(sys_semtimedop(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as usize,
            0,
        )),
        SYS_SEMTIMEDOP => SyscallOutcome::Continue(sys_semtimedop(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as usize,
            args[3],
        )),
        SYS_SEMCTL => SyscallOutcome::Continue(sys_semctl(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2] as i32,
            args[3],
        )),
        SYS_SHMGET => {
            let uns = kernel.user_ns.lock().unwrap();
            let (uid, gid) = (uns.euid, uns.egid);
            drop(uns);
            SyscallOutcome::Continue(match kernel.sysvipc.shmget(
                args[0] as i32,
                args[1] as usize,
                args[2] as i32,
                kernel.config.pid as i32,
                uid,
                gid,
            ) {
                Ok(id) => i64::from(id),
                Err(e) => errno::neg(e),
            })
        }
        SYS_SHMAT => SyscallOutcome::Continue(sys_shmat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
        )),
        SYS_SHMDT => SyscallOutcome::Continue(sys_shmdt(kernel, mem, args[0])),
        SYS_SHMCTL => SyscallOutcome::Continue(sys_shmctl(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2],
        )),
        SYS_MQ_OPEN => SyscallOutcome::Continue(sys_mq_open(
            kernel,
            mem,
            args[0],
            args[1] as i32,
            args[2] as u32,
            args[3],
        )),
        SYS_MQ_UNLINK => SyscallOutcome::Continue(sys_mq_unlink(kernel, mem, args[0])),
        SYS_MQ_TIMEDSEND => SyscallOutcome::Continue(sys_mq_timedsend(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as usize,
            args[3] as u32,
            args[4],
        )),
        SYS_MQ_TIMEDRECEIVE => SyscallOutcome::Continue(sys_mq_timedreceive(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as usize,
            args[3],
            args[4],
        )),
        SYS_MQ_NOTIFY => SyscallOutcome::Continue(sys_mq_notify(
            kernel,
            mem,
            args[0] as i32,
            args[1],
        )),
        SYS_MQ_GETSETATTR => SyscallOutcome::Continue(sys_mq_getsetattr(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
        )),

        // === Virtual Networking (`hypercage-net`) or deny-by-default (`--no-net`) ===
        SYS_SOCKET => SyscallOutcome::Continue(sys_socket(
            kernel,
            args[0] as i32,
            args[1] as i32,
            args[2] as i32,
        )),
        SYS_BIND => SyscallOutcome::Continue(sys_bind(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
        )),
        SYS_LISTEN => SyscallOutcome::Continue(sys_listen(kernel, args[0] as i32, args[1] as i32)),
        SYS_ACCEPT => SyscallOutcome::Continue(sys_accept4(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            0,
        )),
        SYS_ACCEPT4 => SyscallOutcome::Continue(sys_accept4(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3] as i32,
        )),
        SYS_CONNECT => SyscallOutcome::Continue(sys_connect(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
        )),
        SYS_SENDTO => SyscallOutcome::Continue(sys_sendto(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3] as u32,
            args[4],
            args[5] as u32,
        )),
        SYS_RECVFROM => SyscallOutcome::Continue(sys_recvfrom(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
            args[3] as u32,
            args[4],
            args[5],
        )),
        SYS_SENDMSG => SyscallOutcome::Continue(sys_sendmsg(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
        )),
        SYS_RECVMSG => SyscallOutcome::Continue(sys_recvmsg(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
        )),
        SYS_SENDMMSG => SyscallOutcome::Continue(sys_sendmmsg(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
            args[3] as u32,
        )),
        SYS_RECVMMSG => SyscallOutcome::Continue(sys_recvmmsg(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as u32,
            args[3] as u32,
            args[4],
        )),
        SYS_GETSOCKNAME => SyscallOutcome::Continue(sys_getsockname(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
        )),
        SYS_GETPEERNAME => SyscallOutcome::Continue(sys_getpeername(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2],
        )),
        SYS_SHUTDOWN => {
            SyscallOutcome::Continue(sys_shutdown(kernel, args[0] as i32, args[1] as i32))
        }
        SYS_SETSOCKOPT => SyscallOutcome::Continue(sys_setsockopt(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2] as i32,
            args[3],
            args[4] as i32,
        )),
        SYS_GETSOCKOPT => SyscallOutcome::Continue(sys_getsockopt(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2] as i32,
            args[3],
            args[4],
        )),
        SYS_SOCKETPAIR => SyscallOutcome::Continue(sys_socketpair(
            kernel,
            mem,
            args[0] as i32,
            args[1] as i32,
            args[2] as i32,
            args[3],
        )),

        // Strict deny-by-default: EVERY unimplemented syscall terminates in safe Rust
        // with `-ENOSYS` and is NEVER forwarded to the host Linux kernel!
        _ => {
            kernel.stats.record_denied(nr);
            SyscallOutcome::Continue(errno::neg(ENOSYS))
        }
    }
}

fn sys_clone3<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    regs: &GuestRegs,
    cl_args_ptr: u64,
    size: u64,
) -> SyscallOutcome {
    // Preserve clean `-ENOSYS` probe fallback for `clone3(NULL, 0)` (used by glibc / tests).
    if cl_args_ptr == 0 && size == 0 {
        return SyscallOutcome::Continue(errno::neg(ENOSYS));
    }
    const CLONE_ARGS_SIZE_VER0: u64 = 64;
    const CLONE_ARGS_SIZE_VER2: u64 = 88;
    const CLONE_PIDFD: u64 = 0x0000_1000;
    const CLONE_DETACHED: u64 = 0x0040_0000;
    const CLONE_INTO_CGROUP: u64 = 0x0002_0000_0000;
    if size < CLONE_ARGS_SIZE_VER0 || size > 4096 {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    if cl_args_ptr == 0 {
        return SyscallOutcome::Continue(errno::neg(EFAULT));
    }
    let mut raw = [0u8; 64];
    if mem.read_bytes(cl_args_ptr, &mut raw).is_err() {
        return SyscallOutcome::Continue(errno::neg(EFAULT));
    }
    // Validate the full requested `size` via Linux `copy_struct_from_user` semantics:
    // bytes within `[64, min(size, 88))` must be readable, and any trailing bytes
    // beyond `CLONE_ARGS_SIZE_VER2` (88) must be readable and all-zero (else `-E2BIG`).
    let mut ext_known = [0u8; 24]; // bytes 64..88: set_tid, set_tid_size, cgroup
    let known_extra_len = (size.min(CLONE_ARGS_SIZE_VER2) - CLONE_ARGS_SIZE_VER0) as usize;
    if known_extra_len > 0
        && mem
            .read_bytes(cl_args_ptr + CLONE_ARGS_SIZE_VER0, &mut ext_known[..known_extra_len])
            .is_err()
    {
        return SyscallOutcome::Continue(errno::neg(EFAULT));
    }
    if size > CLONE_ARGS_SIZE_VER2 {
        let mut tail = vec![0u8; (size - CLONE_ARGS_SIZE_VER2) as usize];
        if mem
            .read_bytes(cl_args_ptr + CLONE_ARGS_SIZE_VER2, &mut tail)
            .is_err()
        {
            return SyscallOutcome::Continue(errno::neg(EFAULT));
        }
        if tail.iter().any(|&b| b != 0) {
            return SyscallOutcome::Continue(errno::neg(E2BIG));
        }
    }
    let flags = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let pidfd = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let child_tid = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    let parent_tid = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    let exit_signal = u64::from_le_bytes(raw[32..40].try_into().unwrap());
    let stack = u64::from_le_bytes(raw[40..48].try_into().unwrap());
    let stack_size = u64::from_le_bytes(raw[48..56].try_into().unwrap());
    let tls = u64::from_le_bytes(raw[56..64].try_into().unwrap());

    if (flags & 0xFF) != 0 || exit_signal > 64 {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    if (flags & CLONE_INTO_CGROUP) != 0 && size < CLONE_ARGS_SIZE_VER2 {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    if (stack == 0) != (stack_size == 0) {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    let child_stack = if stack != 0 {
        let Some(top) = stack.checked_add(stack_size) else {
            return SyscallOutcome::Continue(errno::neg(EINVAL));
        };
        top
    } else {
        0
    };
    if size >= 80 {
        let set_tid_size = u64::from_le_bytes(ext_known[8..16].try_into().unwrap());
        if set_tid_size > 0 {
            let has_priv = (flags & CLONE_NEWUSER) != 0
                || (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) != 0;
            return SyscallOutcome::Continue(errno::neg(if !has_priv { EPERM } else { EINVAL }));
        }
    }
    if (flags & CLONE_PIDFD) != 0 {
        if (flags & (CLONE_DETACHED | CLONE_THREAD)) != 0 {
            return SyscallOutcome::Continue(errno::neg(EINVAL));
        }
        if pidfd == 0
            || mem.read_u32(pidfd).is_err()
            || (kernel.vma.total_mapped_kb() > 0 && !kernel.vma.is_range_writable(pidfd, 4))
        {
            return SyscallOutcome::Continue(errno::neg(EFAULT));
        }
    }
    let eff_flags = flags | (exit_signal & 0xFF);
    sys_clone_or_fork_ex(
        kernel,
        regs,
        eff_flags,
        child_stack,
        parent_tid,
        child_tid,
        tls,
        Some(pidfd),
    )
}

fn sys_clone_or_fork<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    regs: &GuestRegs,
    clone_flags: u64,
    child_stack: u64,
    ptid_ptr: u64,
    ctid_ptr: u64,
    newtls: u64,
) -> SyscallOutcome {
    sys_clone_or_fork_ex(
        kernel,
        regs,
        clone_flags,
        child_stack,
        ptid_ptr,
        ctid_ptr,
        newtls,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn sys_clone_or_fork_ex<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    regs: &GuestRegs,
    clone_flags: u64,
    child_stack: u64,
    ptid_ptr: u64,
    ctid_ptr: u64,
    newtls: u64,
    explicit_pidfd_ptr: Option<u64>,
) -> SyscallOutcome {
    const CLONE_SIGHAND_FLAG: u64 = 0x0000_0800;
    const CLONE_PARENT_FLAG: u64 = 0x0000_8000;
    // Validate flag combinations with `-EINVAL` BEFORE capability checks (`clone302`).
    if (clone_flags & CLONE_SIGHAND_FLAG) != 0 && (clone_flags & CLONE_VM) == 0 {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    if (clone_flags & CLONE_THREAD) != 0 && (clone_flags & CLONE_SIGHAND_FLAG) == 0 {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    if (clone_flags & CLONE_FS) != 0 && (clone_flags & (CLONE_NEWNS | CLONE_NEWUSER)) != 0 {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    if (clone_flags & CLONE_SIGHAND_FLAG) != 0 && (clone_flags & CLONE_NEWUSER) != 0 {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    if (clone_flags & (CLONE_THREAD | CLONE_PARENT_FLAG)) != 0
        && (clone_flags & (CLONE_NEWUSER | CLONE_NEWPID)) != 0
    {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    let creates_user_ns = (clone_flags & CLONE_NEWUSER) != 0;
    let needs_ns_cap = (clone_flags
        & (CLONE_NEWNS
            | CLONE_NEWUTS
            | CLONE_NEWIPC
            | CLONE_NEWPID
            | CLONE_NEWNET
            | CLONE_NEWCGROUP
            | CLONE_NEWTIME))
        != 0;
    if needs_ns_cap
        && !creates_user_ns
        && (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0
    {
        return SyscallOutcome::Continue(errno::neg(EPERM));
    }
    if (clone_flags & CLONE_THREAD) != 0 {
        if (clone_flags & CLONE_VM) == 0 {
            return SyscallOutcome::Continue(errno::neg(EINVAL));
        }
        let child_tid = kernel.next_tid.fetch_add(1, Ordering::SeqCst);
        let mut child_regs = *regs;
        child_regs.rax = 0; // Child thread returns 0 from clone()!
        if child_stack != 0 {
            child_regs.rsp = child_stack;
        }
        return SyscallOutcome::CloneThread(CloneThreadRequest {
            child_tid,
            waitable_child_pid: None,
            child_regs,
            child_aarch64_regs: None,
            child_tls: if (clone_flags & CLONE_SETTLS) != 0 {
                Some(newtls)
            } else {
                None
            },
            parent_tid_ptr: if (clone_flags & CLONE_PARENT_SETTID) != 0 {
                ptid_ptr
            } else {
                0
            },
            child_tid_ptr: ctid_ptr,
            set_child_tid: (clone_flags & CLONE_CHILD_SETTID) != 0,
            clear_child_tid: (clone_flags & CLONE_CHILD_CLEARTID) != 0,
            clone_vfork: false,
            clone_fs: true,
            clone_files: true,
            clone_sighand: true,
            clone_newnet: false,
        });
    }
    // Route waitable in-VM children to a shared-VM vCPU thread:
    // 1. `clone(CLONE_VM | CLONE_FS, child_stack != 0)` (e.g. Chromium `ChrootToSafeEmptyDir`).
    // 2. `clone(CLONE_VM | CLONE_VFORK, child_stack != 0)` (e.g. `clone05` & glibc `posix_spawn`):
    //    child shares parent's address space until it exits or calls `execve()`, pausing the parent.
    // 3. `clone(CLONE_VM | CLONE_SIGHAND)` without `CLONE_VFORK` (e.g. `clone02`).
    const CLONE_SIGHAND: u64 = 0x0000_0800;
    const CLONE_PIDFD: u64 = 0x0000_1000;
    const CLONE_VFORK: u64 = 0x0000_4000;
    let is_shared_fs_vm_child =
        (clone_flags & (CLONE_VM | CLONE_FS)) == (CLONE_VM | CLONE_FS)
            && (clone_flags & CLONE_PIDFD) == 0
            && child_stack != 0;
    let is_vm_vfork_child =
        (clone_flags & (CLONE_VM | CLONE_VFORK)) == (CLONE_VM | CLONE_VFORK)
            && (clone_flags & CLONE_PIDFD) == 0
            && child_stack != 0;
    let is_sighand_vm_child = (clone_flags & CLONE_VM) != 0
        && (clone_flags & CLONE_SIGHAND) != 0
        && (clone_flags & CLONE_VFORK) == 0
        && (clone_flags & CLONE_PIDFD) == 0
        && child_stack != 0;
    let is_shared_files_vm_child =
        (clone_flags & (CLONE_VM | CLONE_FILES)) == (CLONE_VM | CLONE_FILES)
            && (clone_flags & CLONE_PIDFD) == 0
            && child_stack != 0;
    let is_newnet_vm_child = (clone_flags & CLONE_VM) != 0
        && (clone_flags & CLONE_NEWNET) != 0
        && (clone_flags & CLONE_PIDFD) == 0
        && child_stack != 0;
    if is_shared_fs_vm_child
        || is_shared_files_vm_child
        || is_vm_vfork_child
        || is_sighand_vm_child
        || is_newnet_vm_child
    {
        let child_pid = kernel.next_child_pid.fetch_add(1, Ordering::SeqCst);
        let mut child_regs = *regs;
        child_regs.rax = 0;
        child_regs.rsp = child_stack;
        return SyscallOutcome::CloneThread(CloneThreadRequest {
            child_tid: child_pid as u32,
            waitable_child_pid: Some(child_pid),
            child_regs,
            child_aarch64_regs: None,
            child_tls: if (clone_flags & CLONE_SETTLS) != 0 {
                Some(newtls)
            } else {
                None
            },
            parent_tid_ptr: if (clone_flags & CLONE_PARENT_SETTID) != 0 {
                ptid_ptr
            } else {
                0
            },
            child_tid_ptr: ctid_ptr,
            set_child_tid: (clone_flags & CLONE_CHILD_SETTID) != 0,
            clear_child_tid: (clone_flags & CLONE_CHILD_CLEARTID) != 0,
            clone_vfork: (clone_flags & CLONE_VFORK) != 0,
            clone_fs: (clone_flags & CLONE_FS) != 0,
            clone_files: (clone_flags & CLONE_FILES) != 0,
            clone_sighand: (clone_flags & CLONE_SIGHAND) != 0,
            clone_newnet: (clone_flags & CLONE_NEWNET) != 0,
        });
    }
    let child_pid = kernel.next_child_pid.fetch_add(1, Ordering::SeqCst);

    let mut child_regs = *regs;
    child_regs.rax = 0; // Child sees 0 from fork/clone!
    if child_stack != 0 {
        child_regs.rsp = child_stack;
    }

    const CLONE_PARENT: u64 = 0x0000_8000;
    SyscallOutcome::Fork(ForkRequest {
        child_guest_pid: child_pid,
        child_regs,
        child_aarch64_regs: None,
        parent_tid_ptr: if (clone_flags & CLONE_PARENT_SETTID) != 0 {
            ptid_ptr
        } else {
            0
        },
        child_tid_ptr: ctid_ptr,
        set_child_tid: (clone_flags & CLONE_CHILD_SETTID) != 0,
        clear_child_tid: (clone_flags & CLONE_CHILD_CLEARTID) != 0,
        clone_parent: (clone_flags & CLONE_PARENT) != 0,
        pidfd_ptr: if (clone_flags & CLONE_PIDFD) != 0 {
            explicit_pidfd_ptr.unwrap_or(ptid_ptr)
        } else {
            0
        },
        clone_newpid: (clone_flags & CLONE_NEWPID) != 0,
        clone_newuser: (clone_flags & CLONE_NEWUSER) != 0,
        clone_newns: (clone_flags & CLONE_NEWNS) != 0,
        clone_newnet: (clone_flags & CLONE_NEWNET) != 0,
        clone_newipc: (clone_flags & CLONE_NEWIPC) != 0,
        clone_newuts: (clone_flags & CLONE_NEWUTS) != 0,
        clone_vfork: (clone_flags & CLONE_VFORK) != 0,
        clone_flags,
    })
}

fn read_path<M: GuestMemory>(mem: &M, addr: u64) -> Result<String, i32> {
    if addr == 0 {
        return Err(EFAULT);
    }
    mem.read_cstr(addr, MAX_PATH_LEN).map_err(|e| match e {
        MemoryError::StringTooLong => ENAMETOOLONG,
        _ => EFAULT,
    })
}

fn read_iovecs<M: GuestMemory>(
    mem: &M,
    iov_addr: u64,
    iovcnt: u64,
) -> Result<Vec<LinuxIovec>, i32> {
    if (iovcnt as i64) < 0 || iovcnt > 1024 {
        return Err(EINVAL);
    }
    let mut iovs = Vec::with_capacity(iovcnt as usize);
    let mut total_len: u64 = 0;
    for i in 0..iovcnt {
        let mut raw = [0u8; LinuxIovec::SIZE];
        let Some(entry_addr) = iov_addr.checked_add(i * LinuxIovec::SIZE as u64) else {
            return Err(EFAULT);
        };
        if mem.read_bytes(entry_addr, &mut raw).is_err() {
            return Err(EFAULT);
        }
        let iov = LinuxIovec::from_bytes(&raw);
        if (iov.iov_len as i64) < 0 {
            return Err(EINVAL);
        }
        total_len = match total_len.checked_add(iov.iov_len) {
            Some(t) if t <= isize::MAX as u64 => t,
            _ => return Err(EINVAL),
        };
        iovs.push(iov);
    }
    Ok(iovs)
}

fn read_cstr_array<M: GuestMemory>(
    mem: &M,
    array_ptr: u64,
    max_items: usize,
) -> Result<Vec<String>, i32> {
    if array_ptr == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for i in 0..max_items {
        let Some(slot) = array_ptr.checked_add((i * 8) as u64) else {
            return Err(EFAULT);
        };
        let ptr = mem.read_u64(slot).map_err(|_| EFAULT)?;
        if ptr == 0 {
            return Ok(out);
        }
        let s = mem.read_cstr(ptr, MAX_EXEC_STR_LEN).map_err(|_| EFAULT)?;
        out.push(s);
    }
    Err(EINVAL)
}

fn sys_execve<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    path_addr: u64,
    argv_addr: u64,
    envp_addr: u64,
) -> SyscallOutcome {
    let raw_path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
    };
    let argv = match read_cstr_array(mem, argv_addr, MAX_EXEC_ARGS) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
    };
    let envp = match read_cstr_array(mem, envp_addr, MAX_EXEC_ARGS) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
    };
    // Support `execve("/proc/self/fd/<N>")` and `execve("/proc/<pid>/fd/<N>")` (used by `crun`/`runc` memfd re-exec).
    let proc_fd_prefix_self = raw_path.strip_prefix("/proc/self/fd/");
    let proc_fd_prefix_pid = raw_path
        .strip_prefix(&format!("/proc/{}/fd/", kernel.config.pid));
    if let Some(fd_str) = proc_fd_prefix_self.or(proc_fd_prefix_pid) {
        if let Ok(fd_num) = fd_str.parse::<i32>() {
            if let Ok(bytes) = kernel.fs.read_fd_bytes(fd_num) {
                let hp = kernel
                    .fs
                    .fd_host_path(fd_num)
                    .unwrap_or_else(|| PathBuf::from(&raw_path));
                let seals = kernel.fs.fd_memfd_seals(fd_num);
                return SyscallOutcome::Execve(ExecveRequest {
                    virtual_path: raw_path,
                    host_path: hp,
                    inline_elf: Some(bytes),
                    exec_memfd_seals: seals,
                    argv,
                    envp,
                    macho: None,
                    host_exec_sandboxed: false,
                });
            }
        }
    }
    let resolve_path = if raw_path == "/proc/self/exe"
        || raw_path == "/proc/thread-self/exe"
        || raw_path == format!("/proc/{}/exe", kernel.config.pid)
    {
        kernel.config.exe_path.as_str()
    } else {
        raw_path.as_str()
    };
    let (vpath, host_path, _) = match kernel.fs.resolve(AT_FDCWD, resolve_path) {
        Ok(r) => r,
        Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
    };
    let meta = match std::fs::metadata(&host_path) {
        Ok(m) => m,
        Err(e) => return SyscallOutcome::Continue(errno::neg(errno::from_io_error(&e))),
    };
    if meta.is_dir() {
        return SyscallOutcome::Continue(errno::neg(EACCES));
    }
    if !meta.is_file() {
        return SyscallOutcome::Continue(errno::neg(EACCES));
    }
    if kernel.fs.is_under_noexec(&vpath) {
        return SyscallOutcome::Continue(errno::neg(EACCES));
    }
    let exec_hash = crate::vfs::fnv1a_path_hash(&host_path);
    if kernel.fs.has_open_writable_host_path(&host_path)
        || kernel
            .process_hooks
            .as_ref()
            .is_some_and(|h| h.has_remote_writable_path(exec_hash))
    {
        return SyscallOutcome::Continue(errno::neg(hypercage_abi::errno::ETXTBSY));
    }
    if let Err(e) = kernel.fs.check_exec_access(&vpath, &host_path) {
        return SyscallOutcome::Continue(errno::neg(e));
    }
    if let Err(e) = kernel.fs.check_landlock_exec(&vpath) {
        return SyscallOutcome::Continue(errno::neg(e));
    }
    let (macho, host_exec_sandboxed) = if let Some(kind) = crate::macho::is_macho_file(&host_path) {
        match kernel
            .config
            .host_exec_policy
            .evaluate(kernel.guest_no_new_privs, kernel.guest_seccomp_mode != 0)
        {
            crate::macho::HostExecDecision::Allow { sandboxed } => (Some(kind), sandboxed),
            crate::macho::HostExecDecision::Deny(_) => {
                return SyscallOutcome::Continue(errno::neg(EPERM));
            }
        }
    } else {
        (None, false)
    };
    if let Some(ref hooks) = kernel.process_hooks {
        hooks.on_exec_path(exec_hash);
    }
    SyscallOutcome::Execve(ExecveRequest {
        virtual_path: vpath.to_string_lossy().into_owned(),
        host_path,
        inline_elf: None,
        exec_memfd_seals: None,
        argv,
        envp,
        macho,
        host_exec_sandboxed,
    })
}

fn sys_execveat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    dirfd: i32,
    path_addr: u64,
    argv_addr: u64,
    envp_addr: u64,
    flags: i32,
) -> SyscallOutcome {
    if (flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)) != 0 {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    let raw_path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
    };
    let argv = match read_cstr_array(mem, argv_addr, MAX_EXEC_ARGS) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
    };
    let envp = match read_cstr_array(mem, envp_addr, MAX_EXEC_ARGS) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
    };
    let (vpath, host_path, inline_elf, exec_memfd_seals) = if raw_path.is_empty() {
        if (flags & AT_EMPTY_PATH) == 0 {
            return SyscallOutcome::Continue(errno::neg(hypercage_abi::errno::ENOENT));
        }
        let (vp, hp_opt, is_dir, is_sym_opath, seals) = match kernel.fs.fd_exec_info(dirfd) {
            Ok(info) => info,
            Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
        };
        if is_sym_opath {
            return SyscallOutcome::Continue(errno::neg(hypercage_abi::errno::ELOOP));
        }
        if is_dir {
            return SyscallOutcome::Continue(errno::neg(EACCES));
        }
        if let Some(hp) = hp_opt {
            if hp.is_file() && seals.is_none() {
                (vp, hp, None, None)
            } else {
                return SyscallOutcome::Continue(errno::neg(EACCES));
            }
        } else {
            match kernel.fs.read_fd_bytes(dirfd) {
                Ok(bytes) => {
                    let placeholder = vp.clone();
                    (vp, placeholder, Some(bytes), seals)
                }
                Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
            }
        }
    } else {
        if dirfd != AT_FDCWD && !raw_path.starts_with('/') {
            if !kernel.fs.is_valid_fd(dirfd) {
                return SyscallOutcome::Continue(errno::neg(EBADF));
            }
            if let Some(dir_hp) = kernel.fs.fd_host_path(dirfd) {
                if !dir_hp.is_dir() {
                    return SyscallOutcome::Continue(errno::neg(hypercage_abi::errno::ENOTDIR));
                }
            } else if !kernel.fs.fstat(dirfd).is_ok_and(|st| (st.st_mode & hypercage_abi::syscall::S_IFMT) == 0o040000) {
                return SyscallOutcome::Continue(errno::neg(hypercage_abi::errno::ENOTDIR));
            }
        }
        let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
        let resolve_path = if !nofollow
            && (raw_path == "/proc/self/exe"
                || raw_path == "/proc/thread-self/exe"
                || raw_path == format!("/proc/{}/exe", kernel.config.pid))
        {
            kernel.config.exe_path.as_str()
        } else {
            raw_path.as_str()
        };
        if nofollow {
            let psnap = kernel.proc_snapshot_for_path(dirfd, resolve_path);
            if let Ok(st) = kernel.fs.stat_path_ex(dirfd, resolve_path, true, &psnap) {
                const S_IFLNK: u32 = 0o120000;
                if (st.st_mode & hypercage_abi::syscall::S_IFMT) == S_IFLNK {
                    return SyscallOutcome::Continue(errno::neg(hypercage_abi::errno::ELOOP));
                }
            }
        }
        let (vp, hp, _) = match kernel.fs.resolve(dirfd, resolve_path) {
            Ok(r) => r,
            Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
        };
        (vp, hp, None, None)
    };
    if inline_elf.is_none() {
        let meta = match std::fs::metadata(&host_path) {
            Ok(m) => m,
            Err(e) => return SyscallOutcome::Continue(errno::neg(errno::from_io_error(&e))),
        };
        if !meta.is_file() {
            return SyscallOutcome::Continue(errno::neg(EACCES));
        }
        if let Err(e) = kernel.fs.check_exec_access(&vpath, &host_path) {
            return SyscallOutcome::Continue(errno::neg(e));
        }
        if let Err(e) = kernel.fs.check_landlock_exec(&vpath) {
            return SyscallOutcome::Continue(errno::neg(e));
        }
    } else if exec_memfd_seals.is_none() {
        // Inline tmpfs file: still enforce execute permission & Landlock!
        if let Ok(st) = kernel.fs.fstat(dirfd) {
            if (st.st_mode & 0o111) == 0 {
                return SyscallOutcome::Continue(errno::neg(EACCES));
            }
        }
        if let Err(e) = kernel.fs.check_landlock_exec(&vpath) {
            return SyscallOutcome::Continue(errno::neg(e));
        }
    }
    if inline_elf.is_none() {
        let exec_hash = crate::vfs::fnv1a_path_hash(&host_path);
        if kernel.fs.has_open_writable_host_path(&host_path)
            || kernel
                .process_hooks
                .as_ref()
                .is_some_and(|h| h.has_remote_writable_path(exec_hash))
        {
            return SyscallOutcome::Continue(errno::neg(hypercage_abi::errno::ETXTBSY));
        }
        if let Some(ref hooks) = kernel.process_hooks {
            hooks.on_exec_path(exec_hash);
        }
    }
    let (macho, host_exec_sandboxed) = if inline_elf.is_none() {
        if let Some(kind) = crate::macho::is_macho_file(&host_path) {
            match kernel
                .config
                .host_exec_policy
                .evaluate(kernel.guest_no_new_privs, kernel.guest_seccomp_mode != 0)
            {
                crate::macho::HostExecDecision::Allow { sandboxed } => (Some(kind), sandboxed),
                crate::macho::HostExecDecision::Deny(_) => {
                    return SyscallOutcome::Continue(errno::neg(EPERM));
                }
            }
        } else {
            (None, false)
        }
    } else {
        (None, false)
    };
    SyscallOutcome::Execve(ExecveRequest {
        virtual_path: vpath.to_string_lossy().into_owned(),
        host_path,
        inline_elf,
        exec_memfd_seals,
        argv,
        envp,
        macho,
        host_exec_sandboxed,
    })
}

/// Stack scratch buffer threshold for zero-allocation hot-path I/O syscalls.
const HOT_IO_STACK_BUF: usize = 4096;

fn synthesize_proc_pagemap<R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    offset: u64,
    dst: &mut [u8],
) -> usize {
    let entries = dst.len() / 8;
    let base_idx = offset / 8;
    for i in 0..entries {
        let va = base_idx.wrapping_add(i as u64).wrapping_mul(4096);
        let entry: u64 = if kernel.vma.procmap_query(va, 0).is_some() {
            (1u64 << 63) | ((va >> 12) & ((1u64 << 55) - 1))
        } else {
            0
        };
        dst[i * 8..(i + 1) * 8].copy_from_slice(&entry.to_le_bytes());
    }
    entries * 8
}

fn sys_read<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    buf_addr: u64,
    count: u64,
) -> i64 {
    if kernel.fs.is_proc_pagemap_fd(fd) {
        let len = (count as usize).min(MAX_IO_CHUNK);
        let off = kernel.fs.proc_pagemap_cursor(fd).unwrap_or(0);
        let mut tmp = vec![0u8; len];
        let n = synthesize_proc_pagemap(kernel, off, &mut tmp);
        if mem.write_bytes(buf_addr, &tmp[..n]).is_err() {
            return errno::neg(EFAULT);
        }
        let _ = kernel.fs.set_proc_pagemap_cursor(fd, off.saturating_add(n as u64));
        return n as i64;
    }
    let len = (count as usize).min(MAX_IO_CHUNK);
    let mut stack_buf = [0u8; HOT_IO_STACK_BUF];
    let mut heap_buf: Vec<u8> = Vec::new();
    let tmp: &mut [u8] = if len <= HOT_IO_STACK_BUF {
        &mut stack_buf[..len]
    } else {
        heap_buf.resize(len, 0);
        &mut heap_buf
    };
    let _sleep_guard = if kernel.fs.is_blocking_ipc_fd(fd) {
        Some(SleepStateGuard::enter(&kernel.process_hooks))
    } else {
        None
    };
    let tid = kernel.tid;
    let sigmask = kernel.sigmask;
    let futex = Arc::clone(&kernel.futex);
    let signals = Arc::clone(&kernel.signals);
    match kernel.fs.read_interruptible(fd, tid, tmp, || {
        futex.is_exiting() || signals.has_unblocked_pending(tid, sigmask)
    }) {
        Ok(n) => {
            if mem.write_bytes(buf_addr, &tmp[..n]).is_err() {
                errno::neg(EFAULT)
            } else {
                n as i64
            }
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_write<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    buf_addr: u64,
    count: u64,
) -> i64 {
    let len = (count as usize).min(MAX_IO_CHUNK);
    let mut stack_buf = [0u8; HOT_IO_STACK_BUF];
    let mut heap_buf: Vec<u8> = Vec::new();
    let mut write_len = len;
    let buf: &mut [u8] = if len <= HOT_IO_STACK_BUF {
        &mut stack_buf[..len]
    } else {
        heap_buf.resize(len, 0);
        &mut heap_buf
    };
    if len > 0 && mem.read_bytes(buf_addr, buf).is_err() {
        return errno::neg(EFAULT);
    }
    // Enforce RLIMIT_FSIZE on regular/tmpfs files (`SIGXFSZ` + `-EFBIG`).
    let fsize_lim = kernel.rlimits.lock().unwrap()[RLIMIT_FSIZE as usize].rlim_cur;
    if fsize_lim != u64::MAX && write_len > 0 {
        if let Some(cur_off) = kernel.fs.current_regular_write_offset(fd) {
            if cur_off >= fsize_lim {
                let _ = kernel.signals.queue_to_thread(
                    kernel.tid,
                    PendingSignal {
                        signum: SIGXFSZ,
                        si_code: SI_USER,
                        si_pid: kernel.config.pid as i32,
                        si_uid: kernel.config.uid,
                        si_value: None,
                        si_sigsys: None,
                    },
                );
                return errno::neg(EFBIG);
            }
            write_len = (fsize_lim - cur_off).min(write_len as u64) as usize;
        }
    }
    let _sleep_guard = if kernel.fs.is_blocking_ipc_fd(fd) {
        Some(SleepStateGuard::enter(&kernel.process_hooks))
    } else {
        None
    };
    let tid = kernel.tid;
    let sigmask = kernel.sigmask;
    let futex = Arc::clone(&kernel.futex);
    let signals = Arc::clone(&kernel.signals);
    match kernel
        .fs
        .write_interruptible(fd, &buf[..write_len], kernel.cap_effective, || {
            futex.is_exiting() || signals.has_unblocked_pending(tid, sigmask)
        })
    {
        Ok(n) => {
            if n > 0 {
                if let Some(prog_id) = kernel.fs.unix_socket_peer_bpf_prog(fd) {
                    let _ = kernel.bpf.lock().unwrap().run_socket_filter(prog_id, &buf[..n]);
                }
                if let Some(ino) = kernel.fs.pipe_ino(fd) {
                    if let Some(ref hooks) = kernel.process_hooks {
                        hooks.on_pipe_write(ino);
                    }
                }
                if let Some((target_pid, kind)) = kernel.fs.proc_writable_pid_kind(fd) {
                    if let Some(ref hooks) = kernel.process_hooks {
                        hooks.on_child_userns_write(target_pid, kind, &buf[..n]);
                    }
                }
                let async_targets = kernel.fs.collect_async_io_signals_for_write(fd);
                let self_pid = kernel.config.pid as i32;
                let self_pgid = kernel.config.pgid as i32;
                let self_uid = kernel.user_ns.lock().unwrap().euid;
                for (owner_pid, owner_type, signum) in async_targets {
                    let targets_self = (owner_type == 1 && owner_pid == self_pid)
                        || (owner_type == 0 && owner_pid == self_pid)
                        || (owner_type == 2 && owner_pid == self_pgid)
                        || (owner_pid < 0 && owner_pid.unsigned_abs() == self_pgid as u32);
                    if targets_self {
                        kernel.signals.queue_to_process(PendingSignal {
                            signum,
                            si_code: 1, // POLL_IN
                            si_pid: self_pid,
                            si_uid: self_uid,
                            si_value: None,
                            si_sigsys: None,
                        });
                    }
                    if (!targets_self || owner_type == 2 || owner_pid < 0)
                        && kernel.process_hooks.is_some()
                    {
                        if let Some(ref hooks) = kernel.process_hooks {
                            hooks.on_async_io_signal(owner_pid, owner_type, signum);
                        }
                    }
                }
            }
            n as i64
        }
        Err(e) => {
            if e == EPIPE {
                let _ = kernel.signals.queue_to_thread(
                    kernel.tid,
                    PendingSignal {
                        signum: SIGPIPE,
                        si_code: SI_USER,
                        si_pid: kernel.config.pid as i32,
                        si_uid: kernel.config.uid,
                        si_value: None,
                        si_sigsys: None,
                    },
                );
            }
            errno::neg(e)
        }
    }
}

fn sys_readv<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    iov_addr: u64,
    iovcnt: u64,
) -> i64 {
    let iovs = match read_iovecs(mem, iov_addr, iovcnt) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    let mut total: i64 = 0;
    for iov in iovs {
        if iov.iov_len == 0 {
            continue;
        }
        let r = sys_read(kernel, mem, fd, iov.iov_base, iov.iov_len);
        if r < 0 {
            return if total > 0 { total } else { r };
        }
        total += r;
        if (r as u64) < iov.iov_len {
            break;
        }
    }
    total
}

fn sys_writev<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    iov_addr: u64,
    iovcnt: u64,
) -> i64 {
    let iovs = match read_iovecs(mem, iov_addr, iovcnt) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    let mut total: i64 = 0;
    for iov in iovs {
        if iov.iov_len == 0 {
            continue;
        }
        let w = sys_write(kernel, mem, fd, iov.iov_base, iov.iov_len);
        if w < 0 {
            return if total > 0 { total } else { w };
        }
        total += w;
    }
    total
}

fn sys_pread64<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    buf_addr: u64,
    count: u64,
    offset: u64,
) -> i64 {
    if (offset as i64) < 0 {
        return errno::neg(EINVAL);
    }
    if kernel.fs.is_proc_pagemap_fd(fd) {
        let len = (count as usize).min(MAX_IO_CHUNK);
        let mut tmp = vec![0u8; len];
        let n = synthesize_proc_pagemap(kernel, offset, &mut tmp);
        if mem.write_bytes(buf_addr, &tmp[..n]).is_err() {
            return errno::neg(EFAULT);
        }
        return n as i64;
    }
    let len = (count as usize).min(MAX_IO_CHUNK);
    let mut stack_buf = [0u8; HOT_IO_STACK_BUF];
    let mut heap_buf: Vec<u8> = Vec::new();
    let dst: &mut [u8] = if len <= HOT_IO_STACK_BUF {
        &mut stack_buf[..len]
    } else {
        heap_buf.resize(len, 0);
        &mut heap_buf
    };
    match kernel.fs.read_file_at_into(fd, offset, dst) {
        Ok(n) => {
            if mem.write_bytes(buf_addr, &dst[..n]).is_err() {
                errno::neg(EFAULT)
            } else {
                n as i64
            }
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_pwrite64<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    buf_addr: u64,
    count: u64,
    offset: u64,
) -> i64 {
    if (offset as i64) < 0 {
        return errno::neg(EINVAL);
    }
    let len = (count as usize).min(MAX_IO_CHUNK);
    let mut stack_buf = [0u8; HOT_IO_STACK_BUF];
    let mut heap_buf: Vec<u8> = Vec::new();
    let mut write_len = len;
    let buf: &mut [u8] = if len <= HOT_IO_STACK_BUF {
        &mut stack_buf[..len]
    } else {
        heap_buf.resize(len, 0);
        &mut heap_buf
    };
    if len > 0 && mem.read_bytes(buf_addr, buf).is_err() {
        return errno::neg(EFAULT);
    }
    // Enforce RLIMIT_FSIZE on regular/tmpfs files (`SIGXFSZ` + `-EFBIG`).
    let fsize_lim = kernel.rlimits.lock().unwrap()[RLIMIT_FSIZE as usize].rlim_cur;
    if fsize_lim != u64::MAX && write_len > 0 {
        if let Some(cur_off) = kernel.fs.current_regular_write_offset(fd) {
            if cur_off >= fsize_lim {
                let _ = kernel.signals.queue_to_thread(
                    kernel.tid,
                    PendingSignal {
                        signum: SIGXFSZ,
                        si_code: SI_USER,
                        si_pid: kernel.config.pid as i32,
                        si_uid: kernel.config.uid,
                        si_value: None,
                        si_sigsys: None,
                    },
                );
                return errno::neg(EFBIG);
            }
            write_len = (fsize_lim - cur_off).min(write_len as u64) as usize;
        }
    }
    match kernel.fs.write_file_at(fd, offset, &buf[..write_len]) {
        Ok(n) => n as i64,
        Err(e) => errno::neg(e),
    }
}

#[allow(clippy::too_many_arguments)]
fn sys_preadv<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    iov_addr: u64,
    iovcnt: u64,
    pos_l: u64,
    allow_neg_one_cur_pos: bool,
    flags: u32,
) -> i64 {
    let valid_rwf = RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_NOWAIT | RWF_APPEND | RWF_NOAPPEND;
    if (flags & !valid_rwf) != 0 {
        return errno::neg(EOPNOTSUPP);
    }
    if (flags & RWF_NOWAIT) != 0 && kernel.fs.fd_is_tmpfs_or_memfd(fd) {
        return errno::neg(EOPNOTSUPP);
    }
    let iovs = match read_iovecs(mem, iov_addr, iovcnt) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    let signed_off = pos_l as i64;
    if allow_neg_one_cur_pos && signed_off == -1 {
        if (flags & RWF_NOWAIT) != 0 {
            if let Some((revents, _)) = kernel.fs.poll_fd_readiness(fd, kernel.tid) {
                if (revents & (POLLIN | POLLHUP | POLLERR)) == 0 {
                    return errno::neg(EAGAIN);
                }
            }
        }
        return sys_readv(kernel, mem, fd, iov_addr, iovcnt);
    }
    if signed_off < 0 {
        return errno::neg(EINVAL);
    }
    if iovs.is_empty() {
        return match kernel.fs.read_file_at(fd, pos_l, 0) {
            Ok(_) => 0,
            Err(e) => errno::neg(e),
        };
    }
    let mut cur_off = pos_l;
    let mut total: i64 = 0;
    for iov in iovs {
        if iov.iov_len == 0 {
            continue;
        }
        let r = sys_pread64(kernel, mem, fd, iov.iov_base, iov.iov_len, cur_off);
        if r < 0 {
            return if total > 0 { total } else { r };
        }
        total += r;
        cur_off = cur_off.saturating_add(r as u64);
        if (r as u64) < iov.iov_len {
            break;
        }
    }
    total
}

#[allow(clippy::too_many_arguments)]
fn sys_pwritev<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    iov_addr: u64,
    iovcnt: u64,
    pos_l: u64,
    allow_neg_one_cur_pos: bool,
    flags: u32,
) -> i64 {
    let valid_rwf = RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_NOWAIT | RWF_APPEND | RWF_NOAPPEND;
    if (flags & !valid_rwf) != 0 {
        return errno::neg(EOPNOTSUPP);
    }
    if (flags & RWF_NOWAIT) != 0 && kernel.fs.fd_is_tmpfs_or_memfd(fd) {
        return errno::neg(EOPNOTSUPP);
    }
    let iovs = match read_iovecs(mem, iov_addr, iovcnt) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    let signed_off = pos_l as i64;
    let is_append = (flags & RWF_APPEND) != 0;
    let res = if is_append {
        let update_off = allow_neg_one_cur_pos && signed_off == -1;
        let mut combined = Vec::new();
        for iov in iovs {
            if iov.iov_len == 0 {
                continue;
            }
            let len = (iov.iov_len as usize).min(MAX_IO_CHUNK);
            let mut tmp = vec![0u8; len];
            if mem.read_bytes(iov.iov_base, &mut tmp).is_err() {
                return errno::neg(EFAULT);
            }
            combined.extend_from_slice(&tmp);
        }
        match kernel.fs.write_append_at_eof(fd, &combined, update_off) {
            Ok(n) => n as i64,
            Err(e) => return errno::neg(e),
        }
    } else if allow_neg_one_cur_pos && signed_off == -1 {
        sys_writev(kernel, mem, fd, iov_addr, iovcnt)
    } else if signed_off < 0 {
        return errno::neg(EINVAL);
    } else {
        let mut cur_off = pos_l;
        let mut total: i64 = 0;
        for iov in iovs {
            if iov.iov_len == 0 {
                continue;
            }
            let w = sys_pwrite64(kernel, mem, fd, iov.iov_base, iov.iov_len, cur_off);
            if w < 0 {
                return if total > 0 { total } else { w };
            }
            total += w;
            cur_off = cur_off.saturating_add(w as u64);
        }
        total
    };
    if res >= 0 && (flags & (RWF_DSYNC | RWF_SYNC)) != 0 {
        let _ = kernel.fs.fsync(fd, (flags & RWF_SYNC) == 0);
    }
    res
}

fn sys_sendfile<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    out_fd: i32,
    in_fd: i32,
    offset_ptr: u64,
    count: u64,
) -> i64 {
    if !kernel.fs.is_valid_fd(out_fd) || !kernel.fs.fd_is_writable(out_fd) {
        return errno::neg(EBADF);
    }
    if !kernel.fs.is_valid_fd(in_fd) {
        return errno::neg(EBADF);
    }
    const MAX_RW_COUNT: usize = 0x7FFF_F000;
    let total_want = (count as usize).min(MAX_RW_COUNT);
    if offset_ptr != 0 {
        if !kernel.vma.is_range_writable(offset_ptr, 8) {
            return errno::neg(EFAULT);
        }
        let Ok(mut cur_off) = mem.read_u64(offset_ptr) else {
            return errno::neg(EFAULT);
        };
        if (cur_off as i64) < 0 {
            return errno::neg(EINVAL);
        }
        if total_want == 0 {
            return 0;
        }
        let mut total_sent = 0usize;
        let mut buf = vec![0u8; total_want.min(MAX_IO_CHUNK)];
        while total_sent < total_want {
            let chunk = (total_want - total_sent).min(buf.len());
            let nread = match kernel
                .fs
                .read_file_at_into(in_fd, cur_off, &mut buf[..chunk])
            {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    return if total_sent > 0 {
                        let _ = mem.write_u64(offset_ptr, cur_off);
                        total_sent as i64
                    } else {
                        errno::neg(e)
                    };
                }
            };
            match kernel.fs.write(out_fd, &buf[..nread], kernel.cap_effective) {
                Ok(0) => break,
                Ok(n) => {
                    cur_off = cur_off.saturating_add(n as u64);
                    total_sent += n;
                    if n < nread {
                        break;
                    }
                }
                Err(e) => {
                    return if total_sent > 0 {
                        let _ = mem.write_u64(offset_ptr, cur_off);
                        total_sent as i64
                    } else {
                        errno::neg(e)
                    };
                }
            }
        }
        if mem.write_u64(offset_ptr, cur_off).is_err() {
            return errno::neg(EFAULT);
        }
        total_sent as i64
    } else {
        if total_want == 0 {
            return 0;
        }
        let mut total_sent = 0usize;
        let mut buf = vec![0u8; total_want.min(MAX_IO_CHUNK)];
        while total_sent < total_want {
            let chunk = (total_want - total_sent).min(buf.len());
            let nread = match kernel
                .fs
                .read_with_tid(in_fd, kernel.tid, &mut buf[..chunk])
            {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    return if total_sent > 0 {
                        total_sent as i64
                    } else {
                        errno::neg(e)
                    };
                }
            };
            match kernel.fs.write(out_fd, &buf[..nread], kernel.cap_effective) {
                Ok(0) => break,
                Ok(n) => {
                    total_sent += n;
                    if n < nread {
                        break;
                    }
                }
                Err(e) => {
                    return if total_sent > 0 {
                        total_sent as i64
                    } else {
                        errno::neg(e)
                    };
                }
            }
        }
        total_sent as i64
    }
}

#[allow(clippy::too_many_arguments)]
fn sys_splice<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd_in: i32,
    off_in_ptr: u64,
    fd_out: i32,
    off_out_ptr: u64,
    len: u64,
    flags: u32,
) -> i64 {
    let in_off = if off_in_ptr != 0 {
        let Ok(off) = mem.read_u64(off_in_ptr) else {
            return errno::neg(EFAULT);
        };
        if (off as i64) < 0 {
            return errno::neg(EINVAL);
        }
        Some(off)
    } else {
        None
    };
    let out_off = if off_out_ptr != 0 {
        let Ok(off) = mem.read_u64(off_out_ptr) else {
            return errno::neg(EFAULT);
        };
        if (off as i64) < 0 {
            return errno::neg(EINVAL);
        }
        Some(off)
    } else {
        None
    };
    let tid = kernel.tid;
    let sigmask = kernel.sigmask;
    let futex = Arc::clone(&kernel.futex);
    let signals = Arc::clone(&kernel.signals);
    let deadline = kernel.execution_deadline;
    match kernel.fs.splice_fds_interruptible(
        fd_in,
        in_off,
        fd_out,
        out_off,
        len.min(MAX_IO_CHUNK as u64) as usize,
        flags,
        kernel.cap_effective,
        || {
            futex.is_exiting()
                || deadline.is_some_and(|dl| Instant::now() >= dl)
                || signals.has_unblocked_pending(tid, sigmask)
        },
    ) {
        Ok((n, new_in, new_out)) => {
            if off_in_ptr != 0 {
                if let Some(v) = new_in {
                    if mem.write_u64(off_in_ptr, v).is_err() {
                        return errno::neg(EFAULT);
                    }
                }
            }
            if off_out_ptr != 0 {
                if let Some(v) = new_out {
                    if mem.write_u64(off_out_ptr, v).is_err() {
                        return errno::neg(EFAULT);
                    }
                }
            }
            n as i64
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_copy_file_range<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd_in: i32,
    off_in_ptr: u64,
    fd_out: i32,
    off_out_ptr: u64,
    len: u64,
    flags: u32,
) -> i64 {
    if flags != 0 {
        return errno::neg(EINVAL);
    }
    let (in_read, _, _, in_key, in_cur) = match kernel.fs.fd_copy_info(fd_in) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    let (_, out_write, out_append, out_key, out_cur) = match kernel.fs.fd_copy_info(fd_out) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    if !in_read || !out_write || out_append {
        return errno::neg(EBADF);
    }
    let in_off_opt = if off_in_ptr != 0 {
        let Ok(off) = mem.read_u64(off_in_ptr) else {
            return errno::neg(EFAULT);
        };
        if (off as i64) < 0 {
            return errno::neg(EINVAL);
        }
        Some(off)
    } else {
        None
    };
    let out_off_opt = if off_out_ptr != 0 {
        let Ok(off) = mem.read_u64(off_out_ptr) else {
            return errno::neg(EFAULT);
        };
        if (off as i64) < 0 {
            return errno::neg(EINVAL);
        }
        Some(off)
    } else {
        None
    };
    let want = (len as usize).min(MAX_IO_CHUNK);
    if want == 0 {
        return 0;
    }
    if let (Some(k1), Some(k2)) = (in_key, out_key) {
        if k1 == k2 {
            let s1 = in_off_opt.unwrap_or(in_cur);
            let s2 = out_off_opt.unwrap_or(out_cur);
            let e1 = s1.saturating_add(want as u64);
            let e2 = s2.saturating_add(want as u64);
            if s1 < e2 && s2 < e1 {
                return errno::neg(EINVAL);
            }
        }
    }
    let data = if let Some(off) = in_off_opt {
        match kernel.fs.read_file_at(fd_in, off, want) {
            Ok(d) => d,
            Err(e) => return errno::neg(e),
        }
    } else {
        let mut buf = vec![0u8; want];
        match kernel.fs.read_with_tid(fd_in, kernel.tid, &mut buf) {
            Ok(n) => {
                buf.truncate(n);
                buf
            }
            Err(e) => return errno::neg(e),
        }
    };
    if data.is_empty() {
        return 0;
    }
    let written = if let Some(off) = out_off_opt {
        match kernel.fs.write_file_at(fd_out, off, &data) {
            Ok(n) => {
                if mem
                    .write_u64(off_out_ptr, off.saturating_add(n as u64))
                    .is_err()
                {
                    return errno::neg(EFAULT);
                }
                n
            }
            Err(e) => return errno::neg(e),
        }
    } else {
        match kernel.fs.write(fd_out, &data, kernel.cap_effective) {
            Ok(n) => n,
            Err(e) => return errno::neg(e),
        }
    };
    if let Some(off_in) = in_off_opt {
        if mem
            .write_u64(off_in_ptr, off_in.saturating_add(written as u64))
            .is_err()
        {
            return errno::neg(EFAULT);
        }
    }
    written as i64
}

fn sys_openat2<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    dirfd: i32,
    path_addr: u64,
    how_addr: u64,
    size: u64,
) -> i64 {
    if how_addr == 0 {
        return errno::neg(EFAULT);
    }
    if size < 24 || size > 4096 {
        return errno::neg(EINVAL);
    }
    let mut raw = [0u8; 24];
    if mem.read_bytes(how_addr, &mut raw).is_err() {
        return errno::neg(EFAULT);
    }
    if size > 24 {
        let extra_len = (size - 24) as usize;
        let mut extra = vec![0u8; extra_len];
        if mem.read_bytes(how_addr + 24, &mut extra).is_err() {
            return errno::neg(EFAULT);
        }
        if extra.iter().any(|&b| b != 0) {
            return errno::neg(E2BIG);
        }
    }
    let flags_u64 = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let mode_u64 = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let resolve = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    let norm_flags = normalize_open_flags_for_arch(kernel.config.guest_arch, flags_u64 as i32);
    let flags_u64 = (flags_u64 & !0xFFFF_FFFFu64) | (norm_flags as u32 as u64);
    let flags = flags_u64 as i32;
    let has_creat = (flags & O_CREAT) != 0 || (flags & 0o20200000) == 0o20200000;
    if !has_creat && mode_u64 != 0 {
        return errno::neg(EINVAL);
    }
    if (mode_u64 & !0o7777u64) != 0 {
        return errno::neg(EINVAL);
    }
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    if (flags & hypercage_abi::syscall::O_PATH) == 0 {
        let acc = flags & 3;
        let wants_write = acc == O_WRONLY
            || acc == hypercage_abi::syscall::O_RDWR
            || (flags & O_TRUNC) != 0;
        let check_local_leases = kernel.any_local_lease.load(Ordering::Acquire);
        let check_remote_leases = kernel
            .process_hooks
            .as_ref()
            .is_some_and(|h| h.has_any_remote_lease());
        if wants_write || check_local_leases || check_remote_leases {
            let nonblock = (flags & hypercage_abi::syscall::O_NONBLOCK) != 0;
            if let Ok((_, hp, _)) = kernel.fs.resolve(dirfd, &path) {
                if wants_write {
                    if let Some(ref hooks) = kernel.process_hooks {
                        if hooks.is_remote_exec_path(crate::vfs::fnv1a_path_hash(&hp)) {
                            return errno::neg(hypercage_abi::errno::ETXTBSY);
                        }
                    }
                }
                if check_local_leases {
                    let (local_conflict, local_sigs) =
                        kernel.fs.check_and_break_leases(&hp, wants_write);
                    for sig in local_sigs {
                        kernel.signals.queue_to_process(PendingSignal {
                            signum: sig,
                            si_code: 1,
                            si_pid: kernel.config.pid as i32,
                            si_uid: kernel.config.uid,
                            si_value: None,
                            si_sigsys: None,
                        });
                    }
                    if local_conflict && nonblock {
                        return errno::neg(EAGAIN);
                    }
                }
                if check_remote_leases {
                    if let Some(ref hooks) = kernel.process_hooks {
                        if let Err(e) = hooks.on_lease_break_open(&hp, wants_write, nonblock) {
                            return errno::neg(e);
                        }
                    }
                }
            }
        }
    }
    let snap = kernel.proc_snapshot_for_path(dirfd, &path);
    let umask = kernel.umask.load(Ordering::Acquire);
    match kernel.fs.openat2_with_resolve(
        dirfd,
        &path,
        flags,
        mode_u64 as u32,
        umask,
        resolve,
        &snap,
    ) {
        Ok(fd) => {
            if let Some(ref hooks) = kernel.process_hooks {
                if let Some(hp) = kernel.fs.writable_regular_file_host_path(fd) {
                    hooks.on_writable_file_open(crate::vfs::fnv1a_path_hash(&hp), 1);
                }
            }
            i64::from(fd)
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_memfd_create<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    name_addr: u64,
    flags: u32,
) -> i64 {
    if name_addr == 0 {
        return errno::neg(EFAULT);
    }
    // Linux limits memfd names to NAME_MAX - 6 = 249 bytes (+ NUL = 250) and permits
    // arbitrary non-NUL bytes.
    let name_bytes = match mem.read_cstr_bytes(name_addr, 250) {
        Ok(b) => b,
        Err(hypercage_abi::memory::MemoryError::StringTooLong) => return errno::neg(EINVAL),
        Err(_) => return errno::neg(EFAULT),
    };
    let name = String::from_utf8_lossy(&name_bytes);
    match kernel.fs.memfd_create(&name, flags) {
        Ok(fd) => i64::from(fd),
        Err(e) => errno::neg(e),
    }
}

fn sys_mknodat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    dirfd: i32,
    path_addr: u64,
    mode: u32,
    dev: u64,
) -> SyscallOutcome {
    let path = match read_path(mem, path_addr) {
        Ok(s) => s,
        Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
    };
    match kernel
        .fs
        .prepare_mknodat(dirfd, &path, mode, dev, kernel.umask.load(Ordering::Acquire))
    {
        Ok(None) => SyscallOutcome::Continue(0),
        Ok(Some((host_path, final_mode))) => SyscallOutcome::CreateFifo(CreateFifoRequest {
            host_path,
            mode: final_mode,
        }),
        Err(e) => SyscallOutcome::Continue(errno::neg(e)),
    }
}

fn sys_statfs<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    path_addr: u64,
    buf_addr: u64,
) -> i64 {
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let container_magic = kernel
        .netns_registry
        .lock()
        .unwrap()
        .statfs_magic(&path)
        .or_else(|| {
            if kernel.config.allow_container_bpf_keyring {
                kernel.bpf.lock().unwrap().statfs_magic(&path)
            } else {
                None
            }
        });
    if let Some(magic) = container_magic {
        let mut sfs = hypercage_abi::LinuxStatfs::hypercage_default();
        sfs.f_type = magic;
        return if mem.write_bytes(buf_addr, &sfs.to_bytes()).is_err() {
            errno::neg(EFAULT)
        } else {
            0
        };
    }
    let snap = kernel.proc_snapshot_for_path(AT_FDCWD, &path);
    let sfs = match kernel.fs.statfs_path(AT_FDCWD, &path, &snap) {
        Ok(s) => s.to_bytes(),
        Err(e) => return errno::neg(e),
    };
    if mem.write_bytes(buf_addr, &sfs).is_err() {
        errno::neg(EFAULT)
    } else {
        0
    }
}

fn sys_linkat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    olddirfd: i32,
    old_addr: u64,
    newdirfd: i32,
    new_addr: u64,
    flags: i32,
) -> i64 {
    let old_path = match read_path(mem, old_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let new_path = match read_path(mem, new_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let uns = kernel.user_ns.lock().unwrap().clone();
    let groups = kernel.supplementary_groups.lock().unwrap().clone();
    match kernel.fs.linkat_with_creds(
        olddirfd,
        &old_path,
        newdirfd,
        &new_path,
        flags,
        uns.euid,
        uns.egid,
        kernel.cap_effective,
        &groups,
    ) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_fchownat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &M,
    dirfd: i32,
    path_addr: u64,
    uid: u32,
    gid: u32,
    flags: i32,
) -> i64 {
    if (flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)) != 0 {
        return errno::neg(EINVAL);
    }
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let snap = kernel.proc_snapshot_for_path(dirfd, &path);
    let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
    let (euid, egid, in_uns) = {
        let u = kernel.user_ns.lock().unwrap();
        (u.euid, u.egid, u.active && u.euid == 0)
    };
    match kernel.fs.chown_path(
        dirfd,
        &path,
        uid,
        gid,
        nofollow,
        euid,
        egid,
        kernel.cap_effective,
        in_uns,
        &snap,
    ) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

/// Translate Linux AArch64 `asm-generic/fcntl.h` `O_*` bit positions
/// (`O_DIRECTORY=0o40000`, `O_NOFOLLOW=0o100000`, `O_DIRECT=0o200000`,
/// `O_LARGEFILE=0o400000`) to canonical x86_64 `O_*` constants expected by `JailedFs`.
fn normalize_open_flags_for_arch(arch: hypercage_abi::hypervisor::Arch, flags: i32) -> i32 {
    if arch != hypercage_abi::hypervisor::Arch::Aarch64 {
        return flags;
    }
    const AARCH64_O_DIRECTORY: i32 = 0o0040000;
    const AARCH64_O_NOFOLLOW: i32 = 0o0100000;
    const AARCH64_O_DIRECT: i32 = 0o0200000;
    const AARCH64_O_LARGEFILE: i32 = 0o0400000;
    const X86_O_DIRECT: i32 = 0o0040000;
    const X86_O_LARGEFILE: i32 = 0o0100000;
    const MASK: i32 = AARCH64_O_DIRECTORY | AARCH64_O_NOFOLLOW | AARCH64_O_DIRECT | AARCH64_O_LARGEFILE;

    let mut out = flags & !MASK;
    if (flags & AARCH64_O_DIRECTORY) != 0 {
        out |= hypercage_abi::syscall::O_DIRECTORY;
    }
    if (flags & AARCH64_O_NOFOLLOW) != 0 {
        out |= hypercage_abi::syscall::O_NOFOLLOW;
    }
    if (flags & AARCH64_O_DIRECT) != 0 {
        out |= X86_O_DIRECT;
    }
    if (flags & AARCH64_O_LARGEFILE) != 0 {
        out |= X86_O_LARGEFILE;
    }
    out
}

fn sys_openat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    dirfd: i32,
    path_addr: u64,
    flags: i32,
    mode: u32,
) -> i64 {
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let norm_flags = normalize_open_flags_for_arch(kernel.config.guest_arch, flags);
    if (norm_flags & hypercage_abi::syscall::O_PATH) == 0 {
        let acc = norm_flags & 3;
        let wants_write = acc == O_WRONLY
            || acc == hypercage_abi::syscall::O_RDWR
            || (norm_flags & O_TRUNC) != 0;
        let check_local_leases = kernel.any_local_lease.load(Ordering::Acquire);
        let check_remote_leases = kernel
            .process_hooks
            .as_ref()
            .is_some_and(|h| h.has_any_remote_lease());
        if wants_write || check_local_leases || check_remote_leases {
            let nonblock = (norm_flags & hypercage_abi::syscall::O_NONBLOCK) != 0;
            if let Ok((_, hp, _)) = kernel.fs.resolve(dirfd, &path) {
                if wants_write {
                    if let Some(ref hooks) = kernel.process_hooks {
                        if hooks.is_remote_exec_path(crate::vfs::fnv1a_path_hash(&hp)) {
                            return errno::neg(hypercage_abi::errno::ETXTBSY);
                        }
                    }
                }
                if check_local_leases {
                    let (local_conflict, local_sigs) =
                        kernel.fs.check_and_break_leases(&hp, wants_write);
                    for sig in local_sigs {
                        kernel.signals.queue_to_process(PendingSignal {
                            signum: sig,
                            si_code: 1,
                            si_pid: kernel.config.pid as i32,
                            si_uid: kernel.config.uid,
                            si_value: None,
                            si_sigsys: None,
                        });
                    }
                    if local_conflict && nonblock {
                        return errno::neg(EAGAIN);
                    }
                }
                if check_remote_leases {
                    if let Some(ref hooks) = kernel.process_hooks {
                        if let Err(e) = hooks.on_lease_break_open(&hp, wants_write, nonblock) {
                            return errno::neg(e);
                        }
                    }
                }
            }
        }
    }
    let snap = kernel.proc_snapshot_for_path(dirfd, &path);
    let umask = kernel.umask.load(Ordering::Acquire);
    match kernel
        .fs
        .openat_with_mode(dirfd, &path, norm_flags, mode, umask, &snap)
    {
        Ok(fd) => {
            if let Some(ref hooks) = kernel.process_hooks {
                if let Some(hp) = kernel.fs.writable_regular_file_host_path(fd) {
                    hooks.on_writable_file_open(crate::vfs::fnv1a_path_hash(&hp), 1);
                }
            }
            i64::from(fd)
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_fstat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    stat_addr: u64,
) -> i64 {
    match kernel.fs.fstat(fd) {
        Ok(st) => {
            let mut raw = [0u8; 144];
            let n = st.encode_for_arch(kernel.config.guest_arch, &mut raw);
            if mem.write_bytes(stat_addr, &raw[..n]).is_err() {
                errno::neg(EFAULT)
            } else {
                0
            }
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_newfstatat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    dirfd: i32,
    path_addr: u64,
    stat_addr: u64,
    flags: i32,
) -> i64 {
    let valid_flags = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_NO_AUTOMOUNT;
    if (flags & !valid_flags) != 0 {
        return errno::neg(EINVAL);
    }
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let snap = kernel.proc_snapshot_for_path(dirfd, &path);
    let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
    let res = if path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
        kernel.fs.fstat(dirfd)
    } else {
        kernel.fs.stat_path_ex(dirfd, &path, nofollow, &snap)
    };
    match res {
        Ok(st) => {
            let mut raw = [0u8; 144];
            let n = st.encode_for_arch(kernel.config.guest_arch, &mut raw);
            if mem.write_bytes(stat_addr, &raw[..n]).is_err() {
                errno::neg(EFAULT)
            } else {
                0
            }
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_statx<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    dirfd: i32,
    path_addr: u64,
    flags: i32,
    mask: u32,
    statx_addr: u64,
) -> i64 {
    const STATX__RESERVED: u32 = 0x8000_0000;
    const AT_STATX_SYNC_TYPE: i32 = 0x6000;
    const ALLOWED_FLAGS: i32 = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | 0x0800 /* AT_NO_AUTOMOUNT */ | AT_STATX_SYNC_TYPE;
    if (mask & STATX__RESERVED) != 0
        || (flags & !ALLOWED_FLAGS) != 0
        || (flags & AT_STATX_SYNC_TYPE) == AT_STATX_SYNC_TYPE
    {
        return errno::neg(EINVAL);
    }
    if path_addr == 0 || statx_addr == 0 {
        return errno::neg(EFAULT);
    }
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let snap = kernel.proc_snapshot_for_path(dirfd, &path);
    let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
    let res = if path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
        kernel.fs.fstat(dirfd)
    } else {
        kernel.fs.stat_path_ex(dirfd, &path, nofollow, &snap)
    };
    match res {
        Ok(st) => {
            let mut raw = st.to_statx_bytes();
            const STATX_ATTR_COMPRESSED: u64 = 0x0000_0004;
            const STATX_ATTR_IMMUTABLE: u64 = 0x0000_0010;
            const STATX_ATTR_APPEND: u64 = 0x0000_0020;
            const STATX_ATTR_NODUMP: u64 = 0x0000_0040;
            const FS_COMPR_FL: u32 = 0x0000_0004;
            const FS_IMMUTABLE_FL: u32 = 0x0000_0010;
            const FS_APPEND_FL: u32 = 0x0000_0020;
            const FS_NODUMP_FL: u32 = 0x0000_0040;
            let attrs_mask = STATX_ATTR_MOUNT_ROOT
                | STATX_ATTR_COMPRESSED
                | STATX_ATTR_IMMUTABLE
                | STATX_ATTR_APPEND
                | STATX_ATTR_NODUMP;
            let mut attrs = if kernel.fs.is_mount_root(dirfd, &path, flags) {
                STATX_ATTR_MOUNT_ROOT
            } else {
                0
            };
            let ifl = kernel.fs.inode_flags_for_target(dirfd, &path, flags);
            if (ifl & FS_COMPR_FL) != 0 {
                attrs |= STATX_ATTR_COMPRESSED;
            }
            if (ifl & FS_IMMUTABLE_FL) != 0 {
                attrs |= STATX_ATTR_IMMUTABLE;
            }
            if (ifl & FS_APPEND_FL) != 0 {
                attrs |= STATX_ATTR_APPEND;
            }
            if (ifl & FS_NODUMP_FL) != 0 {
                attrs |= STATX_ATTR_NODUMP;
            }
            // Populate `stx_mnt_id = 1` and advertise `STATX_MNT_ID | STATX_MNT_ID_UNIQUE`
            // so `listmount(root_id, ...)` receives a valid root mount ID (`listmount03`).
            let mut stx_mask = u32::from_le_bytes(raw[0..4].try_into().unwrap());
            stx_mask |= 0x1000 | 0x4000;
            raw[0..4].copy_from_slice(&stx_mask.to_le_bytes());
            raw[8..16].copy_from_slice(&attrs.to_le_bytes());
            raw[56..64].copy_from_slice(&attrs_mask.to_le_bytes());
            raw[144..152].copy_from_slice(&1u64.to_le_bytes());
            if mem.write_bytes(statx_addr, &raw).is_err() {
                errno::neg(EFAULT)
            } else {
                0
            }
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_readlinkat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    dirfd: i32,
    path_addr: u64,
    buf_addr: u64,
    bufsiz: u64,
) -> i64 {
    if (bufsiz as i64) <= 0 {
        return errno::neg(EINVAL);
    }
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let snap = kernel.proc_snapshot_for_path(dirfd, &path);
    match kernel.fs.readlink(dirfd, &path, &snap) {
        Ok(target) => {
            let bytes = target.as_bytes();
            let n = bytes.len().min(bufsiz as usize);
            if mem.write_bytes(buf_addr, &bytes[..n]).is_err() {
                errno::neg(EFAULT)
            } else {
                n as i64
            }
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_getcwd<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    buf_addr: u64,
    size: u64,
) -> i64 {
    if kernel.fs.is_cwd_outside_chroot() {
        return errno::neg(hypercage_abi::errno::ENOENT);
    }
    let cwd_path = kernel.fs.cwd();
    let cwd = cwd_path.to_string_lossy();
    let bytes = cwd.as_bytes();
    if (bytes.len() + 1) as u64 > size {
        return errno::neg(ERANGE);
    }
    if mem.write_bytes(buf_addr, bytes).is_err()
        || mem.write_bytes(buf_addr + bytes.len() as u64, &[0]).is_err()
    {
        return errno::neg(EFAULT);
    }
    (bytes.len() + 1) as i64
}

fn sys_chdir<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    path_addr: u64,
) -> i64 {
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let mut snap = kernel.proc_snapshot_for_path(AT_FDCWD, &path);
    let uns = kernel.user_ns.lock().unwrap();
    snap.uid = uns.ruid;
    snap.euid = uns.euid;
    snap.gid = uns.rgid;
    snap.egid = uns.egid;
    drop(uns);
    snap.cap_effective = kernel.cap_effective;
    snap.groups = kernel.supplementary_groups.lock().unwrap().clone();
    match kernel.fs.chdir(&path, &snap) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_getdents64<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    buf_addr: u64,
    count: u64,
) -> i64 {
    let max_bytes = (count as usize).min(MAX_IO_CHUNK);
    match kernel.fs.getdents64(fd, max_bytes) {
        Ok(data) => {
            if mem.write_bytes(buf_addr, &data).is_err() {
                errno::neg(EFAULT)
            } else {
                data.len() as i64
            }
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_faccessat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    dirfd: i32,
    path_addr: u64,
    mode: i32,
    flags: i32,
) -> i64 {
    const AT_EACCESS: i32 = 0x200;
    const AT_SYMLINK_NOFOLLOW_LOCAL: i32 = 0x100;
    if (flags & !(AT_EACCESS | AT_SYMLINK_NOFOLLOW_LOCAL)) != 0 {
        return errno::neg(EINVAL);
    }
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let mut snap = kernel.proc_snapshot_for_path(dirfd, &path);
    {
        let uns = kernel.user_ns.lock().unwrap();
        if (flags & AT_EACCESS) != 0 {
            snap.uid = uns.euid;
            snap.euid = uns.euid;
            snap.gid = uns.egid;
            snap.egid = uns.egid;
        } else {
            snap.uid = uns.ruid;
            snap.euid = uns.euid;
            snap.gid = uns.rgid;
            snap.egid = uns.egid;
        }
        // Only grant CAP_DAC_OVERRIDE bypass when checking against an ID that holds caps.
        // Per Linux `access(2)`, `!AT_EACCESS` checks against real UID with permitted caps,
        // while `AT_EACCESS` checks against effective UID with effective caps.
        snap.cap_effective = if snap.uid == 0 {
            if (flags & AT_EACCESS) != 0 {
                kernel.cap_effective
            } else {
                kernel.cap_permitted
            }
        } else {
            0
        };
    }
    snap.groups = kernel.supplementary_groups.lock().unwrap().clone();
    let nofollow = (flags & AT_SYMLINK_NOFOLLOW_LOCAL) != 0;
    match kernel.fs.access_ex(dirfd, &path, mode, nofollow, &snap) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_truncate<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    path_addr: u64,
    length: u64,
) -> i64 {
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    if (length as i64) < 0 {
        return errno::neg(EINVAL);
    }
    let fsize_lim = kernel.rlimits.lock().unwrap()[RLIMIT_FSIZE as usize].rlim_cur;
    if fsize_lim != u64::MAX && length > fsize_lim {
        let _ = kernel.signals.queue_to_thread(
            kernel.tid,
            PendingSignal {
                signum: SIGXFSZ,
                si_code: SI_USER,
                si_pid: kernel.config.pid as i32,
                si_uid: kernel.config.uid,
                si_value: None,
                si_sigsys: None,
            },
        );
        return errno::neg(EFBIG);
    }
    let check_local_leases = kernel.any_local_lease.load(Ordering::Acquire);
    let check_remote_leases = kernel
        .process_hooks
        .as_ref()
        .is_some_and(|h| h.has_any_remote_lease());
    if check_local_leases || check_remote_leases {
        if let Ok((_, hp, _)) = kernel.fs.resolve(AT_FDCWD, &path) {
            if check_local_leases {
                let (_, local_sigs) = kernel.fs.check_and_break_leases(&hp, true);
                for sig in local_sigs {
                    kernel.signals.queue_to_process(PendingSignal {
                        signum: sig,
                        si_code: 1,
                        si_pid: kernel.config.pid as i32,
                        si_uid: kernel.config.uid,
                        si_value: None,
                        si_sigsys: None,
                    });
                }
            }
            if check_remote_leases {
                if let Some(ref hooks) = kernel.process_hooks {
                    if let Err(e) = hooks.on_lease_break_open(&hp, true, false) {
                        return errno::neg(e);
                    }
                }
            }
        }
    }
    match kernel.fs.truncate_path(AT_FDCWD, &path, length) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_fchmodat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    dirfd: i32,
    path_addr: u64,
    mode: u32,
    flags: i32,
) -> i64 {
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    match kernel.fs.fchmodat(dirfd, &path, mode, flags) {
        Ok(()) => {
            deliver_pending_dnotify(kernel);
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn deliver_pending_dnotify<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>) {
    for (watch_fd, signum) in kernel.fs.drain_dnotify_signals() {
        kernel.signals.queue_to_process(PendingSignal {
            signum,
            si_code: 1, // POLL_IN
            si_pid: 0,
            si_uid: 0,
            si_value: Some(watch_fd as u32 as u64),
            si_sigsys: None,
        });
    }
}

fn parse_utimens_slot(ts: LinuxTimespec) -> Result<Option<SystemTime>, i32> {
    if ts.tv_nsec == UTIME_OMIT {
        return Ok(None);
    }
    if ts.tv_nsec == UTIME_NOW {
        return Ok(Some(SystemTime::now()));
    }
    if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return Err(EINVAL);
    }
    if ts.tv_sec >= 0 {
        Ok(Some(
            UNIX_EPOCH + Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32),
        ))
    } else {
        let neg_secs = ts.tv_sec.unsigned_abs();
        Ok(Some(
            UNIX_EPOCH
                .checked_sub(Duration::from_secs(neg_secs))
                .unwrap_or(UNIX_EPOCH),
        ))
    }
}

fn sys_utimensat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    dirfd: i32,
    path_addr: u64,
    times_addr: u64,
    flags: i32,
) -> i64 {
    if (flags & !AT_SYMLINK_NOFOLLOW) != 0 {
        return errno::neg(EINVAL);
    }
    let path_opt = if path_addr == 0 {
        if dirfd == AT_FDCWD {
            return errno::neg(EFAULT);
        }
        if flags != 0 {
            return errno::neg(EINVAL);
        }
        None
    } else {
        match mem.read_cstr(path_addr, MAX_PATH_LEN) {
            Ok(p) => Some(p),
            Err(_) => return errno::neg(EFAULT),
        }
    };
    let (atime, mtime, times_is_now) = if times_addr == 0 {
        let now = SystemTime::now();
        (Some(now), Some(now), true)
    } else {
        let mut raw0 = [0u8; LinuxTimespec::SIZE];
        let mut raw1 = [0u8; LinuxTimespec::SIZE];
        if mem.read_bytes(times_addr, &mut raw0).is_err()
            || mem
                .read_bytes(times_addr + LinuxTimespec::SIZE as u64, &mut raw1)
                .is_err()
        {
            return errno::neg(EFAULT);
        }
        let ts0 = LinuxTimespec::from_bytes(&raw0);
        let ts1 = LinuxTimespec::from_bytes(&raw1);
        let both_now = (ts0.tv_nsec == UTIME_NOW || ts0.tv_nsec == UTIME_OMIT)
            && (ts1.tv_nsec == UTIME_NOW || ts1.tv_nsec == UTIME_OMIT);
        let a = match parse_utimens_slot(ts0) {
            Ok(v) => v,
            Err(e) => return errno::neg(e),
        };
        let m = match parse_utimens_slot(ts1) {
            Ok(v) => v,
            Err(e) => return errno::neg(e),
        };
        (a, m, both_now)
    };
    let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
    match kernel.fs.utimensat_with_mode(
        dirfd,
        path_opt.as_deref(),
        atime,
        mtime,
        nofollow,
        times_is_now,
    ) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_mmap<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    args: [u64; 6],
) -> i64 {
    let addr = args[0];
    let len = args[1];
    let prot = args[2] as u32;
    let flags = args[3] as u32;
    let fd = args[4] as i32;
    let offset = args[5];

    if (flags & MAP_ANONYMOUS) == 0 && (fd < 0 || !kernel.fs.is_valid_fd(fd)) {
        return errno::neg(EBADF);
    }
    if len == 0 {
        return errno::neg(EINVAL);
    }
    let map_type = flags & MAP_TYPE;
    if map_type == 0 {
        return errno::neg(EINVAL);
    }
    if map_type == MAP_SHARED_VALIDATE {
        let known = MAP_TYPE
            | MAP_FIXED
            | MAP_ANONYMOUS
            | MAP_DENYWRITE
            | MAP_NORESERVE
            | MAP_FIXED_NOREPLACE
            | 0x0040 // MAP_32BIT
            | 0x0100 // MAP_GROWSDOWN
            | 0x2000 // MAP_LOCKED
            | 0x8000 // MAP_POPULATE
            | 0x1_0000 // MAP_NONBLOCK
            | 0x2_0000 // MAP_STACK
            | 0x4_0000; // MAP_HUGETLB
        if (flags & !known) != 0 {
            return errno::neg(EOPNOTSUPP);
        }
    }

    if (flags & MAP_ANONYMOUS) != 0 {
        if (flags & MAP_SHARED) != 0 && len > 0 {
            let aligned_len = len
                .checked_add(4095)
                .map(|x| x & !4095u64)
                .unwrap_or(0);
            if aligned_len > 0 && aligned_len <= mem.ram_size() {
                if let Some(file) = kernel.fs.create_anon_shared_file(aligned_len) {
                    let sb = SharedFileBacking {
                        file,
                        host_path: PathBuf::from("/dev/zero"),
                        file_offset: 0,
                        mapped_len: aligned_len,
                        writable: true,
                        host_direct_mmap: false,
                        memfd_seals: None,
                        shm_removed: None,
                        last_synced: Vec::new(),
                    };
                    return kernel.vma.mmap_with_backing(
                        mem,
                        addr,
                        len,
                        prot,
                        flags,
                        None,
                        Some("/dev/zero (deleted)"),
                        Some(sb),
                    );
                }
            }
        }
        return kernel.vma.mmap(mem, addr, len, prot, flags, None, None);
    }
    if fd < 0 {
        return errno::neg(EBADF);
    }
    if kernel.fs.is_io_uring_fd(fd) {
        let gva = kernel.vma.mmap(
            mem,
            addr,
            len,
            prot,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            Some("[io_uring]"),
        );
        if gva < 0 {
            return gva;
        }
        let Some(shared) = mem.shared_memory() else {
            return errno::neg(ENOSYS);
        };
        let ring_mem: Arc<dyn RingMemory> = Arc::new(SharedGuestRingMemory::new(shared));
        if let Some(ring) = kernel.fs.io_uring_get(fd) {
            if let Err(e) = ring.record_mmap(offset, gva as u64, ring_mem) {
                return errno::neg(e);
            }
        }
        return gva;
    }
    let is_shared = (flags & MAP_SHARED) != 0;
    let is_shared_write = is_shared && (prot & PROT_WRITE) != 0;
    if !kernel.fs.is_valid_fd(fd) {
        return errno::neg(EBADF);
    }
    if let Ok(fl) = kernel.fs.fcntl(fd, F_GETFL, 0) {
        if (fl as i32 & O_ACCMODE) == O_WRONLY {
            return errno::neg(EACCES);
        }
    }
    if is_shared_write && !kernel.fs.fd_is_writable(fd) {
        return errno::neg(EACCES);
    }
    if kernel.fs.is_dev_zero_fd(fd) {
        let fd_writable = kernel.fs.fd_is_writable(fd);
        if is_shared && len > 0 {
            let aligned_len = len
                .checked_add(4095)
                .map(|x| x & !4095u64)
                .unwrap_or(0);
            if aligned_len > 0 && aligned_len <= mem.ram_size() {
                if let Some(file) = kernel.fs.create_anon_shared_file(aligned_len) {
                    let sb = SharedFileBacking {
                        file,
                        host_path: PathBuf::from("/dev/zero"),
                        file_offset: 0,
                        mapped_len: aligned_len,
                        writable: fd_writable,
                        host_direct_mmap: false,
                        memfd_seals: None,
                        shm_removed: None,
                        last_synced: Vec::new(),
                    };
                    return kernel.vma.mmap_with_backing(
                        mem,
                        addr,
                        len,
                        prot,
                        flags | MAP_ANONYMOUS,
                        None,
                        Some("/dev/zero"),
                        Some(sb),
                    );
                }
            }
        }
        return kernel.vma.mmap(
            mem,
            addr,
            len,
            prot,
            flags | MAP_ANONYMOUS,
            None,
            Some("/dev/zero"),
        );
    }
    let label = kernel.fs.fd_virtual_path(fd);
    if !is_shared && (offset & 0xFFF) == 0 && len >= 4096 {
        if let Some((file, file_len, tail)) =
            kernel.fs.private_readonly_file_for_mmap(fd, offset, len)
        {
            use std::os::unix::io::AsRawFd;
            if let Some(res) = kernel.vma.mmap_private_readonly_file(
                mem,
                addr,
                len,
                prot,
                flags,
                file.as_raw_fd(),
                offset,
                file_len,
                &tail,
                label.as_deref(),
            ) {
                return res;
            }
        }
    }
    if is_shared && (offset & 0xFFF) == 0 && len > 0 {
        if let Some((file, host_path, fd_writable)) =
            kernel.fs.clone_regular_file_with_path_for_mmap(fd)
        {
            if let Some(aligned_len) = len.checked_add(4095).map(|x| x & !4095u64) {
                let sb = SharedFileBacking {
                    file,
                    host_path,
                    file_offset: offset,
                    mapped_len: aligned_len,
                    writable: fd_writable,
                    host_direct_mmap: false,
                    memfd_seals: kernel.fs.memfd_seals_arc(fd),
                    shm_removed: None,
                    last_synced: Vec::new(),
                };
                let res = kernel.vma.mmap_with_backing(
                    mem,
                    addr,
                    len,
                    prot,
                    flags,
                    None,
                    label.as_deref(),
                    Some(sb),
                );
                if res != errno::neg(hypercage_abi::errno::ENODEV) {
                    return res;
                }
            }
        }
    }
    let read_len = (len as usize)
        .min(MAX_MMAP_FILE_READ)
        .min(mem.ram_size() as usize);
    match kernel.fs.read_file_at(fd, offset, read_len) {
        Ok(data) => {
            let shared_backing = if is_shared {
                kernel
                    .fs
                    .clone_regular_file_with_path_for_mmap(fd)
                    .map(|(file, host_path, fd_writable)| SharedFileBacking {
                        file,
                        host_path,
                        file_offset: offset,
                        mapped_len: read_len as u64,
                        writable: fd_writable,
                        host_direct_mmap: false,
                        memfd_seals: kernel.fs.memfd_seals_arc(fd),
                        shm_removed: None,
                        last_synced: Vec::new(),
                    })
            } else {
                None
            };
            kernel.vma.mmap_with_backing(
                mem,
                addr,
                len,
                prot,
                flags,
                Some(&data),
                label.as_deref(),
                shared_backing,
            )
        }
        Err(e) if e == hypercage_abi::errno::ESPIPE && is_shared => {
            // Non-preadable shared host FDs (e.g. AMD RADV `dma-buf` FDs received via
            // `SCM_RIGHTS` from `sv-gpu-server`) cannot be copied with `pread`, so pass
            // them straight to `mmap_with_backing` for zero-copy `MAP_SHARED` direct mmap.
            let Some((file, host_path, fd_writable)) =
                kernel.fs.clone_regular_file_with_path_for_mmap(fd)
            else {
                return errno::neg(hypercage_abi::errno::ENODEV);
            };
            let aligned_len = len
                .checked_add(4095)
                .map(|x| x & !4095u64)
                .unwrap_or(0);
            let sb = SharedFileBacking {
                file,
                host_path,
                file_offset: offset,
                mapped_len: aligned_len,
                writable: fd_writable,
                host_direct_mmap: false,
                memfd_seals: kernel.fs.memfd_seals_arc(fd),
                shm_removed: None,
                last_synced: Vec::new(),
            };
            kernel.vma.mmap_with_backing(
                mem,
                addr,
                len,
                prot,
                flags,
                None,
                label.as_deref(),
                Some(sb),
            )
        }
        Err(e) => errno::neg(e),
    }
}

fn clear_vvar_tsc_valid<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
) {
    if kernel.vvar_addr != 0 {
        let flags_va = kernel.vvar_addr + hypercage_abi::vdso::VVAR_OFF_FLAGS as u64;
        if let Ok(cur) = mem.read_u32(flags_va) {
            let next = cur & !hypercage_abi::vdso::VVAR_FLAG_TSC_VALID;
            if next != cur {
                let _ = mem.map_pages(
                    kernel.vvar_addr,
                    4096,
                    hypercage_abi::memory::PagePerms::USER_RW,
                );
                let _ = mem.write_u32(flags_va, next);
                let _ = mem.map_pages(
                    kernel.vvar_addr,
                    4096,
                    hypercage_abi::memory::PagePerms::USER_RO,
                );
            }
        }
    }
}

fn sys_clock_settime<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    clk_id: i32,
    tp_addr: u64,
) -> i64 {
    if tp_addr == 0 {
        return errno::neg(EFAULT);
    }
    if clk_id != CLOCK_REALTIME {
        return errno::neg(EINVAL);
    }
    let mut raw = [0u8; LinuxTimespec::SIZE];
    if mem.read_bytes(tp_addr, &mut raw).is_err() {
        return errno::neg(EFAULT);
    }
    let ts = LinuxTimespec::from_bytes(&raw);
    // Linux ktime_t max seconds (~292 years, i64::MAX / 1e9).
    if ts.tv_sec < 0 || ts.tv_sec > 9_223_372_036 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return errno::neg(EINVAL);
    }
    if (kernel.cap_effective & (1u64 << 25 /* CAP_SYS_TIME */)) == 0 {
        return errno::neg(EPERM);
    }
    kernel
        .vtime
        .lock()
        .unwrap()
        .set_realtime_sec_nsec(ts.tv_sec, ts.tv_nsec);
    rearm_realtime_posix_timers(kernel);
    clear_vvar_tsc_valid(kernel, mem);
    kernel.fs.event_bus().notify();
    0
}

fn rearm_realtime_posix_timers<R: PrivilegeRatchet>(kernel: &GuestKernel<R>) {
    let now_dur = kernel.vtime.lock().unwrap().realtime_now_dur();
    let now_ns = now_dur.as_nanos() as i128;
    let mut actions = Vec::new();
    {
        let mut timers = kernel.posix_timers.lock().unwrap();
        for (&timerid, t) in timers.iter_mut() {
            if t.clockid != CLOCK_REALTIME || t.armed_at.is_none() {
                continue;
            }
            let Some(abs_ns) = t.abs_realtime_ns else {
                continue;
            };
            let interval_ns = t.interval_ns;
            let int_dur = Duration::from_nanos(interval_ns);
            if abs_ns <= now_ns {
                let past_ns = (now_ns - abs_ns) as u128;
                if interval_ns > 0 {
                    let ov = (past_ns / u128::from(interval_ns)).min(i32::MAX as u128) as i32;
                    t.overrun.store(ov, Ordering::Release);
                    t.value_ns = interval_ns;
                    t.armed_at = Some(Instant::now());
                    t.abs_realtime_ns = Some(now_ns + i128::from(interval_ns));
                    actions.push((
                        timerid,
                        t.signum,
                        t.sigev_notify,
                        t.sigev_value,
                        Arc::clone(&t.overrun),
                        true,
                        Some(int_dur.max(Duration::from_millis(1))),
                        int_dur,
                    ));
                } else {
                    t.value_ns = 0;
                    t.armed_at = None;
                    t.abs_realtime_ns = None;
                    actions.push((
                        timerid,
                        t.signum,
                        t.sigev_notify,
                        t.sigev_value,
                        Arc::clone(&t.overrun),
                        true,
                        None,
                        Duration::ZERO,
                    ));
                }
            } else {
                let rem_ns = (abs_ns - now_ns).min(u64::MAX as i128) as u64;
                let rem = Duration::from_nanos(rem_ns);
                t.value_ns = rem_ns;
                t.armed_at = Some(Instant::now());
                actions.push((
                    timerid,
                    t.signum,
                    t.sigev_notify,
                    t.sigev_value,
                    Arc::clone(&t.overrun),
                    false,
                    Some(rem),
                    int_dur,
                ));
            }
        }
    }
    for (timerid, signum, sigev_notify, sigev_value, overrun_arc, fire_now, next_delay, int_dur) in
        actions
    {
        if sigev_notify != 1 {
            if fire_now {
                kernel.signals.queue_to_process(PendingSignal {
                    signum,
                    si_code: SI_TIMER,
                    si_pid: 0,
                    si_uid: 0,
                    si_value: Some(sigev_value),
                    si_sigsys: None,
                });
                kernel.alarm.kick_now();
            }
            kernel.alarm.set_posix_timer(
                timerid,
                next_delay,
                int_dur,
                signum,
                sigev_value,
                overrun_arc,
                None,
            );
        }
    }
}

fn sys_clock_gettime<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    clk_id: i32,
    tp_addr: u64,
) -> i64 {
    let has_vtime_offset = kernel.vtime.lock().unwrap().has_any_offset();
    let ts = if !has_vtime_offset {
        if let Some((tv_sec, tv_nsec)) = mem.read_vvar_clock(clk_id) {
            LinuxTimespec { tv_sec, tv_nsec }
        } else {
            match compute_guest_clock_timespec(kernel, clk_id) {
                Ok(t) => t,
                Err(e) => return errno::neg(e),
            }
        }
    } else {
        match compute_guest_clock_timespec(kernel, clk_id) {
            Ok(t) => t,
            Err(e) => return errno::neg(e),
        }
    };
    if mem.write_bytes(tp_addr, &ts.to_bytes()).is_err() {
        errno::neg(EFAULT)
    } else {
        0
    }
}

fn compute_guest_clock_timespec<R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    clk_id: i32,
) -> Result<LinuxTimespec, i32> {
    const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
    const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
    const CLOCK_REALTIME_ALARM: i32 = 8;
    const CLOCK_BOOTTIME_ALARM: i32 = 9;
    const CLOCK_TAI: i32 = 11;
    let vt = kernel.vtime.lock().unwrap();
    match clk_id {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE | CLOCK_REALTIME_ALARM => {
            let (tv_sec, tv_nsec) = vt.realtime_now_sec_nsec();
            Ok(LinuxTimespec { tv_sec, tv_nsec })
        }
        CLOCK_TAI => {
            let (tv_sec, tv_nsec) = vt.realtime_now_sec_nsec();
            Ok(LinuxTimespec {
                tv_sec: tv_sec + i64::from(vt.timex_tai),
                tv_nsec,
            })
        }
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE => {
            let (tv_sec, tv_nsec) = vt.apply_mono(kernel.monotonic_now());
            Ok(LinuxTimespec { tv_sec, tv_nsec })
        }
        CLOCK_BOOTTIME | CLOCK_BOOTTIME_ALARM => {
            let (tv_sec, tv_nsec) = vt.apply_boottime(kernel.monotonic_now());
            Ok(LinuxTimespec { tv_sec, tv_nsec })
        }
        CLOCK_PROCESS_CPUTIME_ID => {
            if let Some((tv_sec, tv_nsec)) = kernel
                .process_hooks
                .as_ref()
                .and_then(|h| h.read_host_process_cputime())
            {
                Ok(LinuxTimespec { tv_sec, tv_nsec })
            } else {
                let dur = kernel.start_instant.elapsed();
                Ok(LinuxTimespec {
                    tv_sec: dur.as_secs() as i64,
                    tv_nsec: i64::from(dur.subsec_nanos()),
                })
            }
        }
        CLOCK_THREAD_CPUTIME_ID => {
            if let Some((tv_sec, tv_nsec)) = kernel
                .process_hooks
                .as_ref()
                .and_then(|h| h.read_host_thread_cputime())
            {
                Ok(LinuxTimespec { tv_sec, tv_nsec })
            } else {
                let dur = kernel.start_instant.elapsed();
                Ok(LinuxTimespec {
                    tv_sec: dur.as_secs() as i64,
                    tv_nsec: i64::from(dur.subsec_nanos()),
                })
            }
        }
        // Linux dynamic per-process/per-thread CPU clocks (`clock_getcpuclockid` / `pthread_getcpuclockid`):
        // negative clk_id with low 2 bits in `0..=2` (PROF/VIRT/SCHED), bit 2 = per-thread.
        c if c < 0 && (c & 3) != 3 => {
            let target_id = !(c >> 3);
            if target_id < 0 {
                return Err(EINVAL);
            }
            let per_thread = (c & 4) != 0;
            if per_thread {
                let target_tid = if target_id == 0 {
                    kernel.tid
                } else {
                    target_id as u32
                };
                if target_tid == kernel.tid {
                    if let Some((tv_sec, tv_nsec)) = kernel
                        .process_hooks
                        .as_ref()
                        .and_then(|h| h.read_host_thread_cputime())
                    {
                        return Ok(LinuxTimespec { tv_sec, tv_nsec });
                    }
                } else if let Some(&host_tid) =
                    kernel.thread_host_tids.lock().unwrap().get(&target_tid)
                {
                    if let Some((tv_sec, tv_nsec)) = kernel
                        .process_hooks
                        .as_ref()
                        .and_then(|h| h.read_host_tid_cputime(host_tid))
                    {
                        return Ok(LinuxTimespec { tv_sec, tv_nsec });
                    }
                } else if let Some(&(tv_sec, tv_nsec)) =
                    kernel.exited_thread_cputime.lock().unwrap().get(&target_tid)
                {
                    return Ok(LinuxTimespec { tv_sec, tv_nsec });
                }
            } else if target_id == 0 || target_id == kernel.config.pid as i32 {
                if let Some((tv_sec, tv_nsec)) = kernel
                    .process_hooks
                    .as_ref()
                    .and_then(|h| h.read_host_process_cputime())
                {
                    return Ok(LinuxTimespec { tv_sec, tv_nsec });
                }
            }
            let dur = kernel.start_instant.elapsed();
            Ok(LinuxTimespec {
                tv_sec: dur.as_secs() as i64,
                tv_nsec: i64::from(dur.subsec_nanos()),
            })
        }
        _ => Err(EINVAL),
    }
}

fn sys_gettimeofday<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    tv_addr: u64,
    tz_addr: u64,
) -> i64 {
    if tz_addr != 0 && mem.zero_bytes(tz_addr, 8).is_err() {
        return errno::neg(EFAULT);
    }
    if tv_addr == 0 {
        return 0;
    }
    let (tv_sec, tv_nsec) = kernel.vtime.lock().unwrap().realtime_now_sec_nsec();
    let tv = LinuxTimespec {
        tv_sec,
        tv_nsec: tv_nsec / 1000,
    };
    if mem.write_bytes(tv_addr, &tv.to_bytes()).is_err() {
        errno::neg(EFAULT)
    } else {
        0
    }
}

fn sys_getrandom<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    buf_addr: u64,
    buflen: u64,
    flags: u32,
) -> i64 {
    let valid_flags = GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE;
    if (flags & !valid_flags) != 0 {
        return errno::neg(EINVAL);
    }
    let len = (buflen as usize).min(MAX_IO_CHUNK);
    let mut out = vec![0u8; len];
    let mut i = 0;
    while i < len {
        let r = kernel.next_random_u64().to_le_bytes();
        let take = (len - i).min(8);
        out[i..i + take].copy_from_slice(&r[..take]);
        i += take;
    }
    if mem.write_bytes(buf_addr, &out).is_err() {
        errno::neg(EFAULT)
    } else {
        len as i64
    }
}

fn sys_clock_nanosleep<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    clk_id: i32,
    flags: i32,
    req_addr: u64,
    rem_addr: u64,
) -> i64 {
    const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
    const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
    if clk_id == CLOCK_THREAD_CPUTIME_ID {
        return errno::neg(EOPNOTSUPP);
    }
    let valid_clk = matches!(
        clk_id,
        CLOCK_REALTIME
            | CLOCK_MONOTONIC
            | CLOCK_PROCESS_CPUTIME_ID
            | CLOCK_MONOTONIC_RAW
            | CLOCK_BOOTTIME
    );
    if !valid_clk || (flags & !TIMER_ABSTIME) != 0 {
        return errno::neg(EINVAL);
    }
    if req_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mut raw = [0u8; LinuxTimespec::SIZE];
    if mem.read_bytes(req_addr, &mut raw).is_err() {
        return errno::neg(EFAULT);
    }
    let ts = LinuxTimespec::from_bytes(&raw);
    let req_dur = match timespec_to_duration(&ts) {
        Ok(d) => d,
        Err(e) => return errno::neg(e),
    };
    let sleep_dur = if (flags & TIMER_ABSTIME) != 0 {
        let vt = kernel.vtime.lock().unwrap();
        let now_dur = match clk_id {
            CLOCK_REALTIME => vt.realtime_now_dur(),
            CLOCK_BOOTTIME => {
                let (s, ns) = vt.apply_boottime(kernel.monotonic_now());
                Duration::new(s.max(0) as u64, ns.clamp(0, 999_999_999) as u32)
            }
            _ => {
                let (s, ns) = vt.apply_mono(kernel.monotonic_now());
                Duration::new(s.max(0) as u64, ns.clamp(0, 999_999_999) as u32)
            }
        };
        req_dur.saturating_sub(now_dur)
    } else {
        req_dur
    };
    if sleep_dur.is_zero() {
        return 0;
    }
    let mut deadline = Instant::now() + sleep_dur;
    let bus = kernel.fs.event_bus();
    let is_abs_realtime = (flags & TIMER_ABSTIME) != 0 && clk_id == CLOCK_REALTIME;
    loop {
        if kernel.futex.is_exiting()
            || kernel.is_timed_out()
            || kernel
                .signals
                .has_unblocked_pending(kernel.tid, kernel.sigmask)
        {
            if rem_addr != 0 && (flags & TIMER_ABSTIME) == 0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                let rem_ts = LinuxTimespec {
                    tv_sec: rem.as_secs() as i64,
                    tv_nsec: i64::from(rem.subsec_nanos()),
                };
                if !kernel.vma.is_range_writable(rem_addr, LinuxTimespec::SIZE as u64)
                    || mem.write_bytes(rem_addr, &rem_ts.to_bytes()).is_err()
                {
                    return errno::neg(EFAULT);
                }
            }
            return errno::neg(EINTR);
        }
        if is_abs_realtime {
            let cur_rt = kernel.vtime.lock().unwrap().realtime_now_dur();
            if cur_rt >= req_dur {
                return 0;
            }
            deadline = Instant::now() + (req_dur - cur_rt);
        }
        let now = Instant::now();
        if now >= deadline {
            return 0;
        }
        let gen = bus.snapshot();
        let rem = deadline - now;
        if rem <= Duration::from_millis(25) {
            bus.wait_until_precise(gen, deadline);
        } else {
            bus.wait_until(gen, Some(now + Duration::from_millis(25)));
        }
    }
}

fn sys_sysinfo<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    info_addr: u64,
) -> i64 {
    if info_addr == 0 {
        return errno::neg(EFAULT);
    }
    let total = mem.ram_size();
    let used = kernel.vma.total_mapped_kb().saturating_mul(1024);
    let uptime = kernel
        .vtime
        .lock()
        .unwrap()
        .apply_boottime(kernel.monotonic_now())
        .0
        .max(0);
    let info = LinuxSysinfo {
        uptime,
        loads: [0, 0, 0],
        totalram: total,
        freeram: total.saturating_sub(used),
        sharedram: 0,
        bufferram: 0,
        totalswap: 0,
        freeswap: 0,
        procs: 1,
        totalhigh: 0,
        freehigh: 0,
        mem_unit: 1,
    };
    if mem.write_bytes(info_addr, &info.to_bytes()).is_err() {
        errno::neg(EFAULT)
    } else {
        0
    }
}

fn sys_sched_getaffinity<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    pid: i32,
    cpusetsize: usize,
    mask_addr: u64,
) -> i64 {
    if pid != 0 && pid != kernel.config.pid as i32 && pid != kernel.tid as i32 {
        return errno::neg(ESRCH);
    }
    if cpusetsize < 8 || (cpusetsize & 7) != 0 {
        return errno::neg(EINVAL);
    }
    if mask_addr == 0 {
        return errno::neg(EFAULT);
    }
    let write_len = cpusetsize.min(128);
    let mut buf = vec![0u8; write_len];
    buf[0] = (kernel.sched_affinity_mask.load(Ordering::Acquire) & 0x3) as u8;
    if buf[0] == 0 {
        buf[0] = 0x3;
    }
    if mem.write_bytes(mask_addr, &buf).is_err() {
        return errno::neg(EFAULT);
    }
    8
}

fn sys_fcntl<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    cmd: u64,
    arg: u64,
) -> i64 {
    if matches!(
        cmd,
        F_GETLK | F_SETLK | F_SETLKW | F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW
    ) {
        if arg == 0 {
            return errno::neg(EFAULT);
        }
        let mut raw = [0u8; LinuxFlock::SIZE];
        if mem.read_bytes(arg, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let req = LinuxFlock::from_bytes(&raw);
        let pid = kernel.config.pid as i32;
        // Synchronize MAP_SHARED mappings (e.g. SQLite WAL `-shm` index) around
        // POSIX byte-range lock transitions: publish local dirty bytes before the
        // lock call and refresh remote writes immediately after.
        let shared_path = if kernel.vma.has_buffered_shared_mappings() {
            kernel.fs.fd_host_path(fd)
        } else {
            None
        };
        if let Some(ref hp) = shared_path {
            kernel.vma.flush_shared_for_path(mem, hp);
        }
        let lock_res = if cmd == F_OFD_SETLKW {
            let _sleep_guard = SleepStateGuard::enter(&kernel.process_hooks);
            let bus = kernel.fs.event_bus();
            let mut spins = 0u32;
            loop {
                match kernel.fs.fcntl_lock(fd, F_OFD_SETLK, req, pid) {
                    Err(e) if e == EAGAIN => {
                        if kernel.is_timed_out() || kernel.futex.is_exiting() {
                            break Err(EINTR);
                        }
                        if kernel
                            .signals
                            .has_unblocked_pending(kernel.tid, kernel.sigmask)
                        {
                            break Err(EINTR);
                        }
                        if spins < 8 {
                            spins += 1;
                            std::thread::yield_now();
                        } else {
                            let epoch = bus.snapshot();
                            bus.wait_until(epoch, Some(Instant::now() + Duration::from_millis(2)));
                        }
                    }
                    other => break other,
                }
            }
        } else if cmd == F_SETLKW {
            let _sleep_guard = SleepStateGuard::enter(&kernel.process_hooks);
            loop {
                match kernel.fs.fcntl_lock(fd, cmd, req, pid) {
                    Err(e) if e == EINTR => {
                        if kernel.is_timed_out()
                            || kernel.futex.is_exiting()
                            || kernel
                                .signals
                                .has_unblocked_pending(kernel.tid, kernel.sigmask)
                        {
                            break Err(EINTR);
                        }
                    }
                    other => break other,
                }
            }
        } else {
            kernel.fs.fcntl_lock(fd, cmd, req, pid)
        };
        if let Some(ref hp) = shared_path {
            kernel.vma.refresh_shared_for_path(mem, hp);
        }
        return match lock_res {
            Ok(Some(out)) => {
                if mem.write_bytes(arg, &out.to_bytes()).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            Ok(None) => 0,
            Err(e) => errno::neg(e),
        };
    }
    if cmd == F_GETOWN_EX {
        if arg == 0 {
            return errno::neg(EFAULT);
        }
        return match kernel.fs.fcntl_getown_ex(fd) {
            Ok((owner_type, pid)) => {
                let mut raw = [0u8; 8];
                raw[0..4].copy_from_slice(&owner_type.to_le_bytes());
                raw[4..8].copy_from_slice(&pid.to_le_bytes());
                if mem.write_bytes(arg, &raw).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            Err(e) => errno::neg(e),
        };
    }
    if cmd == F_SETOWN_EX {
        if arg == 0 {
            return errno::neg(EFAULT);
        }
        let mut raw = [0u8; 8];
        if mem.read_bytes(arg, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let owner_type = i32::from_le_bytes(raw[0..4].try_into().unwrap());
        let pid = i32::from_le_bytes(raw[4..8].try_into().unwrap());
        return match kernel.fs.fcntl_setown_ex(fd, owner_type, pid) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        };
    }
    if cmd == F_ADD_SEALS && (arg as u32 & F_SEAL_WRITE) != 0 {
        if let Some(seals_arc) = kernel.fs.memfd_seals_arc(fd) {
            if kernel.vma.has_writable_shared_memfd(&seals_arc) {
                return errno::neg(EBUSY);
            }
        }
    }
    match kernel.fs.fcntl(fd, cmd, arg) {
        Ok(v) => {
            if cmd == hypercage_abi::syscall::F_SETLEASE
                && (arg as i16) != hypercage_abi::syscall::F_UNLCK
            {
                kernel.any_local_lease.store(true, Ordering::Release);
                if let Some(ref hooks) = kernel.process_hooks {
                    hooks.on_lease_set();
                }
            }
            v
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_prlimit64<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    pid: i32,
    resource: u32,
    new_limit_addr: u64,
    old_limit_addr: u64,
) -> i64 {
    if pid != 0 && pid != kernel.config.pid as i32 {
        return errno::neg(ESRCH);
    }
    let idx = resource as usize;
    if idx >= RLIM_NLIMITS {
        return errno::neg(EINVAL);
    }
    let current = kernel.rlimits.lock().unwrap()[idx];
    if old_limit_addr != 0 && mem.write_bytes(old_limit_addr, &current.to_bytes()).is_err() {
        return errno::neg(EFAULT);
    }
    if new_limit_addr != 0 {
        let mut raw = [0u8; LinuxRlimit::SIZE];
        if mem.read_bytes(new_limit_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let next = LinuxRlimit::from_bytes(&raw);
        if next.rlim_cur > next.rlim_max {
            return errno::neg(EINVAL);
        }
        let sysctl_nr_open = kernel.fs.sysctl_nr_open();
        if resource == RLIMIT_NOFILE && next.rlim_max > sysctl_nr_open {
            return errno::neg(EPERM);
        }
        if next.rlim_max > current.rlim_max
            && (kernel.cap_effective & (1u64 << CAP_SYS_RESOURCE)) == 0
        {
            return errno::neg(EPERM);
        }
        kernel.rlimits.lock().unwrap()[idx] = next;
        match resource {
            RLIMIT_CPU => kernel.alarm.set_cpu_limit(next.rlim_cur, next.rlim_max),
            RLIMIT_NOFILE => {
                // Monotonic upward host RLIMIT_NOFILE propagation:
                // never lower host RLIMIT_NOFILE when a guest lowers its own limit.
                if next.rlim_cur > current.rlim_cur {
                    let target_host = next.rlim_cur.saturating_add(crate::vfs::VMM_FD_RESERVE);
                    let _ = hypercage_container::raise_nofile_limit(target_host);
                }
                kernel.fs.set_nofile_limit(next.rlim_cur);
            }
            RLIMIT_AS => kernel.vma.set_rlimit_as(next.rlim_cur),
            RLIMIT_DATA => kernel.vma.set_rlimit_data(next.rlim_cur),
            _ => {}
        }
    }
    0
}

fn sys_arch_prctl<M: GuestMemory>(mem: &mut M, code: u64, addr: u64) -> i64 {
    const ARCH_GET_CPUID: u64 = 0x1011;
    const ARCH_SET_CPUID: u64 = 0x1012;
    match code {
        ARCH_SET_FS => match mem.set_fs_base(addr) {
            Ok(()) => 0,
            Err(_) => errno::neg(EINVAL),
        },
        ARCH_GET_FS => match mem.write_u64(addr, mem.fs_base()) {
            Ok(()) => 0,
            Err(_) => errno::neg(EFAULT),
        },
        ARCH_GET_CPUID => 1,
        ARCH_SET_CPUID => errno::neg(ENODEV),
        _ => errno::neg(EINVAL),
    }
}

fn sys_ioctl<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    req: u64,
    arg: u64,
) -> i64 {
    if !kernel.fs.is_valid_fd(fd) || kernel.fs.is_path_only_fd(fd) {
        return errno::neg(EBADF);
    }
    if let Err(e) = kernel.fs.check_landlock_ioctl_dev(fd, req) {
        return errno::neg(e);
    }
    // Standard Linux socket ioctls (`SIOCGIFCONF`, `SIOCGIFFLAGS`, `SIOCGIFADDR`,
    // `SIOCGIFNETMASK`, `SIOCGIFBRDADDR`, `SIOCGIFMTU`, `SIOCGIFHWADDR`, `SIOCGIFINDEX`,
    // `FIOSETOWN`/`SIOCSPGRP`/`FIOGETOWN`/`SIOCGPGRP`/`SIOCATMARK`) (`sockioctl01`).
    if let Some(rc) = try_socket_ioctl(kernel, mem, fd, req, arg) {
        return rc;
    }
    if let Some(rc) = try_userfaultfd_ioctl(kernel, mem, fd, req, arg) {
        return rc;
    }
    // Linux 6.13+ `PIDFD_GET_INFO` ioctl (`_IOWR(0xFF, 11, struct pidfd_info)`).
    if let Some((target_pid, is_exited, unmapped_in_ns)) = kernel.fs.pidfd_info(fd) {
        let ioc_type = (req >> 8) & 0xFF;
        let ioc_nr = req & 0xFF;
        let ioc_size = ((req >> 16) & 0x3FFF) as usize;
        if ioc_type == 0xFF && ioc_nr == 11 {
            if ioc_size < 64 {
                return errno::neg(ENOTTY);
            }
            if arg == 0 {
                return errno::neg(EINVAL);
            }
            if unmapped_in_ns {
                return errno::neg(ESRCH);
            }
            let mut buf = vec![0u8; ioc_size.min(256)];
            if mem.read_bytes(arg, &mut buf).is_err() {
                return errno::neg(EFAULT);
            }
            let req_mask = u64::from_le_bytes(buf[0..8].try_into().unwrap());
            const PIDFD_INFO_EXIT: u64 = 1 << 3;
            let recorded_wstatus = kernel
                .known_child_wstatus
                .lock()
                .unwrap()
                .get(&target_pid)
                .copied();
            let exited_now = is_exited || recorded_wstatus.is_some();
            if exited_now && (req_mask & PIDFD_INFO_EXIT) == 0 {
                return errno::neg(ESRCH);
            }
            // struct pidfd_info: mask(u64 @0), cgroupid(u64 @8), pid(u32 @16), tgid(u32 @20),
            // ppid(u32 @24), ruid(u32 @28), rgid(u32 @32), euid(u32 @36), egid(u32 @40),
            // suid(u32 @44), sgid(u32 @48), fsuid(u32 @52), fsgid(u32 @56), exit_code(i32 @60)
            let (ruid, rgid, euid, egid, suid, sgid) = {
                let u = kernel.user_ns.lock().unwrap();
                (u.ruid, u.rgid, u.euid, u.egid, u.suid, u.sgid)
            };
            let mut out_mask: u64 = 0x3; // PIDFD_INFO_PID | PIDFD_INFO_CREDS
            let exit_code_val: i32 = if exited_now {
                out_mask |= PIDFD_INFO_EXIT;
                recorded_wstatus.unwrap_or(0)
            } else {
                0
            };
            buf[0..8].copy_from_slice(&out_mask.to_le_bytes());
            buf[16..20].copy_from_slice(&(target_pid as u32).to_le_bytes());
            buf[20..24].copy_from_slice(&(target_pid as u32).to_le_bytes());
            buf[24..28].copy_from_slice(&kernel.config.pid.to_le_bytes());
            buf[28..32].copy_from_slice(&ruid.to_le_bytes());
            buf[32..36].copy_from_slice(&rgid.to_le_bytes());
            buf[36..40].copy_from_slice(&euid.to_le_bytes());
            buf[40..44].copy_from_slice(&egid.to_le_bytes());
            buf[44..48].copy_from_slice(&suid.to_le_bytes());
            buf[48..52].copy_from_slice(&sgid.to_le_bytes());
            buf[52..56].copy_from_slice(&euid.to_le_bytes());
            buf[56..60].copy_from_slice(&egid.to_le_bytes());
            buf[60..64].copy_from_slice(&exit_code_val.to_le_bytes());
            if mem.write_bytes(arg, &buf).is_err() {
                return errno::neg(EFAULT);
            }
            return 0;
        }
    }
    // Handle `/dev/fuse` FUSE 7.45-7.48 ioctls with direct GuestMemory access.
    if let Some((_transport, passthrough, vfs)) = kernel.fs.fuse_device_parts(fd) {
        let req32 = req as u32;
        if req32 == FUSE_DEV_IOC_BACKING_OPEN || req32 == FUSE_DEV_IOC_BACKING_CREATE {
            let mut raw = [0u8; FuseBackingMap::SIZE];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return errno::neg(EFAULT);
            }
            let Ok(map) = FuseBackingMap::decode(&raw) else {
                return errno::neg(EINVAL);
            };
            let backing = match kernel.fs.clone_backing_file(map.fd) {
                Ok(b) => b,
                Err(e) => return errno::neg(e),
            };
            let res = if req32 == FUSE_DEV_IOC_BACKING_CREATE {
                passthrough.backing_create(backing, map.flags, 1)
            } else {
                passthrough.backing_open(backing, map.flags)
            };
            return match res {
                Ok(id) => i64::from(id),
                Err(e) => errno::neg(e.to_errno()),
            };
        }
        if req32 == FUSE_DEV_IOC_BACKING_CLOSE {
            let Ok(id_u32) = mem.read_u32(arg) else {
                return errno::neg(EFAULT);
            };
            return match passthrough.backing_close(id_u32 as i32) {
                Ok(()) => 0,
                Err(e) => errno::neg(e.to_errno()),
            };
        }
        if req32 == FUSE_DEV_IOC_SYNC_INIT {
            return match vfs.wait_for_session(std::time::Duration::from_secs(5)) {
                Ok(_) => 0,
                Err(e) => errno::neg(e.to_errno()),
            };
        }
        if req32 == FUSE_DEV_IOC_CLONE {
            let Ok(src_fd) = mem.read_u32(arg) else {
                return errno::neg(EFAULT);
            };
            return match kernel.fs.clone_fuse_device_fd(fd, src_fd as i32) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            };
        }
    }
    // Handle `/proc/*/ns/*` namespace ioctls (`NS_GET_USERNS`, `NS_GET_PARENT`,
    // `NS_GET_NSTYPE`, `NS_GET_OWNER_UID`) (`ioctl_ns01..06`).
    if let Some((other_pid, ns_name)) = kernel.fs.proc_ns_info(fd, kernel.config.pid) {
        return match req {
            0xB701 /* NS_GET_USERNS */ => {
                if other_pid.is_none() && ns_name == "user" {
                    errno::neg(EPERM)
                } else {
                    let snap = kernel.proc_snapshot();
                    match kernel
                        .fs
                        .openat_with_mode(AT_FDCWD, "/proc/self/ns/user", 0, 0, 0, &snap)
                    {
                        Ok(nfd) => i64::from(nfd),
                        Err(e) => errno::neg(e),
                    }
                }
            }
            0xB702 /* NS_GET_PARENT */ => {
                if ns_name != "pid" && ns_name != "user" {
                    errno::neg(EINVAL)
                } else if other_pid.is_none() {
                    errno::neg(EPERM)
                } else {
                    let snap = kernel.proc_snapshot();
                    let target = format!("/proc/self/ns/{ns_name}");
                    match kernel
                        .fs
                        .openat_with_mode(AT_FDCWD, &target, 0, 0, 0, &snap)
                    {
                        Ok(nfd) => i64::from(nfd),
                        Err(e) => errno::neg(e),
                    }
                }
            }
            0xB703 /* NS_GET_NSTYPE */ => match ns_name.as_str() {
                "pid" => CLONE_NEWPID as i64,
                "user" => CLONE_NEWUSER as i64,
                "uts" => CLONE_NEWUTS as i64,
                "mnt" => CLONE_NEWNS as i64,
                "net" => CLONE_NEWNET as i64,
                "ipc" => CLONE_NEWIPC as i64,
                "cgroup" => CLONE_NEWCGROUP as i64,
                "time" | "time_for_children" => CLONE_NEWTIME as i64,
                _ => errno::neg(EINVAL),
            },
            0xB704 /* NS_GET_OWNER_UID */ => {
                if ns_name != "user" {
                    errno::neg(EINVAL)
                } else if arg == 0 {
                    errno::neg(EFAULT)
                } else {
                    let uid = kernel.user_ns.lock().unwrap().ruid;
                    if mem.write_u32(arg, uid).is_err() {
                        errno::neg(EFAULT)
                    } else {
                        0
                    }
                }
            }
            _ => errno::neg(ENOTTY),
        };
    }
    // Handle `FS_IOC_GETFLAGS` (`0x80086601`/`0x80046601`) and `FS_IOC_SETFLAGS`
    // (`0x40086602`/`0x40046602`) for per-inode `FS_IMMUTABLE_FL` / `FS_APPEND_FL`
    // (`setxattr03`, `unlink09`). Note: Linux x86_64 encodes `sizeof(long)` in the ioctl
    // number but ALWAYS reads/writes a 4-byte `int` (`u32`) at `arg`.
    let req32_fs = req as u32;
    if req32_fs == 0x8008_6601 || req32_fs == 0x8004_6601 {
        if arg == 0 {
            return errno::neg(EFAULT);
        }
        return match kernel.fs.get_inode_flags(fd) {
            Ok(fl) => {
                if mem.write_u32(arg, fl).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            Err(e) => errno::neg(e),
        };
    }
    if req32_fs == 0x4008_6602 || req32_fs == 0x4004_6602 {
        if arg == 0 {
            return errno::neg(EFAULT);
        }
        let Ok(fl) = mem.read_u32(arg) else {
            return errno::neg(EFAULT);
        };
        return match kernel.fs.set_inode_flags(fd, fl, kernel.cap_effective) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        };
    }
    // Handle `/dev/urandom` & `/dev/random` `RNDGETENTCNT` (`ioctl07`).
    if kernel.fs.is_urandom_fd(fd) && req == 0x8004_5200 {
        if arg == 0 {
            return errno::neg(EFAULT);
        }
        return if mem.write_u32(arg, 256).is_err() {
            errno::neg(EFAULT)
        } else {
            0
        };
    }
    // Handle `/dev/net/tun` `TUNGETFEATURES` (`0x800454cf`, `'T'`, 207) for `ioctl03`.
    if kernel.fs.is_tun_fd(fd) && (req as u32) == 0x8004_54cf {
        if arg == 0 {
            return errno::neg(EFAULT);
        }
        // Standard Linux TUN/TAP feature flags:
        // IFF_TUN (0x1) | IFF_TAP (0x2) | IFF_MULTI_QUEUE (0x100) |
        // IFF_NO_PI (0x1000) | IFF_ONE_QUEUE (0x2000) | IFF_VNET_HDR (0x4000).
        let features: u32 = 0x7103;
        return if mem.write_u32(arg, features).is_err() {
            errno::neg(EFAULT)
        } else {
            0
        };
    }
    // Handle Linux 6.11+ `PROCMAP_QUERY` ioctl on `/proc/self/maps` (`ioctl10`).
    if kernel.fs.is_proc_maps_fd(fd) && (req as u32) == 0xC068_6611 {
        if arg == 0 {
            return errno::neg(EFAULT);
        }
        let mut qbuf = [0u8; 104];
        if mem.read_bytes(arg, &mut qbuf).is_err() {
            return errno::neg(EFAULT);
        }
        let qsize = u64::from_le_bytes(qbuf[0..8].try_into().unwrap());
        if qsize < 104 {
            return errno::neg(EINVAL);
        }
        let query_flags = u64::from_le_bytes(qbuf[8..16].try_into().unwrap());
        if (query_flags & !0x3F) != 0 {
            return errno::neg(EINVAL);
        }
        let query_addr = u64::from_le_bytes(qbuf[16..24].try_into().unwrap());
        let name_cap = u32::from_le_bytes(qbuf[80..84].try_into().unwrap()) as usize;
        let name_ptr = u64::from_le_bytes(qbuf[88..96].try_into().unwrap());
        let Some((vma_start, vma_end, vma_flags, vma_offset, label)) =
            kernel.vma.procmap_query(query_addr, query_flags)
        else {
            return errno::neg(ENOENT);
        };
        qbuf[24..32].copy_from_slice(&vma_start.to_le_bytes());
        qbuf[32..40].copy_from_slice(&vma_end.to_le_bytes());
        qbuf[40..48].copy_from_slice(&vma_flags.to_le_bytes());
        qbuf[48..56].copy_from_slice(&4096u64.to_le_bytes());
        qbuf[56..64].copy_from_slice(&vma_offset.to_le_bytes());
        qbuf[64..72].copy_from_slice(&0u64.to_le_bytes()); // inode
        qbuf[72..76].copy_from_slice(&0u32.to_le_bytes()); // dev_major
        qbuf[76..80].copy_from_slice(&0u32.to_le_bytes()); // dev_minor
        let name_len_with_nul = if label.is_empty() { 0 } else { label.len() + 1 };
        if name_ptr != 0 && name_cap > 0 && name_len_with_nul > 0 {
            if name_cap < name_len_with_nul {
                return errno::neg(ENAMETOOLONG);
            }
            let mut nbytes = label.into_bytes();
            nbytes.push(0);
            if mem.write_bytes(name_ptr, &nbytes).is_err() {
                return errno::neg(EFAULT);
            }
        }
        qbuf[80..84].copy_from_slice(&(name_len_with_nul as u32).to_le_bytes());
        qbuf[84..88].copy_from_slice(&0u32.to_le_bytes()); // build_id_size
        if mem.write_bytes(arg, &qbuf).is_err() {
            return errno::neg(EFAULT);
        }
        return 0;
    }
    // Handle pure-Rust in-VMM `/dev/userfaultfd` factory ioctl (`USERFAULTFD_IOC_NEW = 0xAA00`).
    if kernel.fs.is_dev_userfaultfd(fd) {
        const USERFAULTFD_IOC_NEW: u32 = 0x0000_AA00;
        if req as u32 == USERFAULTFD_IOC_NEW {
            return sys_userfaultfd(kernel, arg as u32);
        }
        return errno::neg(ENOTTY);
    }
    // Handle pure-Rust in-VMM `/dev/loop-control` ioctls (zero host devices).
    if kernel.fs.is_loop_control_fd(fd) {
        return match req {
            0x4C82 /* LOOP_CTL_GET_FREE */ => match kernel.fs.loop_ctl_get_free() {
                Ok(i) => i,
                Err(e) => errno::neg(e),
            },
            0x4C80 /* LOOP_CTL_ADD */ => {
                if arg < 8 { arg as i64 } else { errno::neg(ENOSPC) }
            }
            0x4C81 /* LOOP_CTL_REMOVE */ => 0,
            _ => errno::neg(ENOTTY),
        };
    }
    // Handle pure-Rust in-VMM `/dev/loop0..7` ioctls (zero host devices).
    if let Some(loop_idx) = kernel.fs.loop_dev_index(fd) {
        return match req {
            0x4C00 /* LOOP_SET_FD */ => match kernel.fs.loop_set_fd(loop_idx, arg as i32) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            },
            0x4C01 /* LOOP_CLR_FD */ => match kernel.fs.loop_clr_fd(loop_idx) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            },
            0x4C02 /* LOOP_SET_STATUS */ => {
                let mut raw = [0u8; 168];
                if arg == 0 || mem.read_bytes(arg, &mut raw).is_err() {
                    return errno::neg(EFAULT);
                }
                let lo_offset = u32::from_le_bytes(raw[32..36].try_into().unwrap()) as u64;
                let lo_flags = u32::from_le_bytes(raw[44..48].try_into().unwrap());
                let mut lo_name = [0u8; 64];
                lo_name.copy_from_slice(&raw[48..112]);
                match kernel
                    .fs
                    .loop_set_status(loop_idx, lo_offset, 0, lo_flags, lo_name)
                {
                    Ok(()) => 0,
                    Err(e) => errno::neg(e),
                }
            }
            0x4C03 /* LOOP_GET_STATUS */ => {
                let slot = match kernel.fs.loop_get_slot(loop_idx) {
                    Ok(s) if s.attached => s,
                    _ => return errno::neg(ENXIO),
                };
                let mut raw = [0u8; 168];
                raw[0..4].copy_from_slice(&(loop_idx as i32).to_le_bytes());
                raw[32..36].copy_from_slice(&(slot.lo_offset as u32).to_le_bytes());
                raw[44..48].copy_from_slice(&slot.lo_flags.to_le_bytes());
                raw[48..112].copy_from_slice(&slot.lo_name);
                if arg == 0 || mem.write_bytes(arg, &raw).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            0x4C04 /* LOOP_SET_STATUS64 */ => {
                let mut raw = [0u8; 232];
                if arg == 0 || mem.read_bytes(arg, &mut raw).is_err() {
                    return errno::neg(EFAULT);
                }
                let lo_offset = u64::from_le_bytes(raw[24..32].try_into().unwrap());
                let lo_sizelimit = u64::from_le_bytes(raw[32..40].try_into().unwrap());
                let lo_flags = u32::from_le_bytes(raw[52..56].try_into().unwrap());
                let mut lo_name = [0u8; 64];
                lo_name.copy_from_slice(&raw[56..120]);
                match kernel
                    .fs
                    .loop_set_status(loop_idx, lo_offset, lo_sizelimit, lo_flags, lo_name)
                {
                    Ok(()) => 0,
                    Err(e) => errno::neg(e),
                }
            }
            0x4C05 /* LOOP_GET_STATUS64 */ => {
                let slot = match kernel.fs.loop_get_slot(loop_idx) {
                    Ok(s) if s.attached => s,
                    _ => return errno::neg(ENXIO),
                };
                let mut raw = [0u8; 232];
                raw[24..32].copy_from_slice(&slot.lo_offset.to_le_bytes());
                raw[32..40].copy_from_slice(&slot.lo_sizelimit.to_le_bytes());
                raw[40..44].copy_from_slice(&u32::from(loop_idx).to_le_bytes());
                raw[52..56].copy_from_slice(&slot.lo_flags.to_le_bytes());
                raw[56..120].copy_from_slice(&slot.lo_name);
                if arg == 0 || mem.write_bytes(arg, &raw).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            0x4C07 /* LOOP_SET_CAPACITY */
            | 0x4C08 /* LOOP_SET_DIRECT_IO */
            | 0x4C09 /* LOOP_SET_BLOCK_SIZE */ => {
                match kernel.fs.loop_get_slot(loop_idx) {
                    Ok(s) if s.attached => 0,
                    _ => errno::neg(ENXIO),
                }
            }
            0x8008_1272 /* BLKGETSIZE64 */ => {
                let sz = kernel
                    .fs
                    .loop_get_slot(loop_idx)
                    .map(|s| if s.attached { s.backing_size } else { 0 })
                    .unwrap_or(0);
                if arg == 0 || mem.write_u64(arg, sz).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            0x1260 /* BLKGETSIZE */ => {
                let sectors = kernel
                    .fs
                    .loop_get_slot(loop_idx)
                    .map(|s| if s.attached { s.backing_size / 512 } else { 0 })
                    .unwrap_or(0);
                if arg == 0 || mem.write_u64(arg, sectors).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            0x1268 /* BLKSSZGET */ => {
                if arg == 0 || mem.write_u32(arg, 512).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            0x8008_1270 /* BLKBSZGET */ => {
                if arg == 0 || mem.write_u32(arg, 4096).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            0x125E /* BLKROGET */ => {
                if arg == 0 || mem.write_u32(arg, 0).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            0x1261 /* BLKFLSBUF */ => 0,
            _ => errno::neg(ENOTTY),
        };
    }
    // Handle pure-Rust in-VMM `/dev/ptmx` & `/dev/pts/<0..15>` PTY ioctls (`ioctl01`, `openpty`).
    if let Some((pty_idx, is_master, pty_state)) = kernel.fs.pty_state(fd) {
        const TCGETA: u64 = 0x5405;
        const TCSETA: u64 = 0x5406;
        const TCSETAW: u64 = 0x5407;
        const TCSETAF: u64 = 0x5408;
        const TCSBRK: u64 = 0x5409;
        const TCXONC: u64 = 0x540A;
        const TCFLSH: u64 = 0x540B;
        const TIOCSCTTY: u64 = 0x540E;
        const TCSETS: u64 = 0x5402;
        const TCSETSW: u64 = 0x5403;
        const TCSETSF: u64 = 0x5404;
        const TIOCNOTTY: u64 = 0x5422;
        const TCSBRKP: u64 = 0x5425;
        const TIOCGSID: u64 = 0x5429;
        const TCGETS2: u64 = 0x802C_542A;
        const TCSETS2: u64 = 0x402C_542B;
        const TCSETSW2: u64 = 0x402C_542C;
        const TCSETSF2: u64 = 0x402C_542D;
        const TIOCGPTN: u64 = 0x8004_5430;
        const TIOCSPTLCK: u64 = 0x4004_5431;
        const TIOCGPTLCK: u64 = 0x8004_5439;
        const TIOCGPTPEER: u64 = 0x5441;
        const TIOCSWINSZ: u64 = 0x5414;
        return match req {
            TIOCGPTN if is_master => {
                if arg == 0 || mem.write_u32(arg, u32::from(pty_idx)).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            TIOCGPTPEER if is_master => {
                match kernel.fs.open_pty_slave_peer(fd, arg as i32) {
                    Ok(slave_fd) => i64::from(slave_fd),
                    Err(e) => errno::neg(e),
                }
            }
            TIOCSPTLCK if is_master => {
                let Ok(v) = (if arg == 0 { Err(()) } else { mem.read_u32(arg).map_err(|_| ()) })
                else {
                    return errno::neg(EFAULT);
                };
                pty_state.lock().unwrap().locked = v != 0;
                0
            }
            TIOCGPTLCK if is_master => {
                let locked = u32::from(pty_state.lock().unwrap().locked);
                if arg == 0 || mem.write_u32(arg, locked).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            TCGETS => {
                let termios = pty_state.lock().unwrap().termios;
                if arg == 0 || mem.write_bytes(arg, &termios).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            TCGETS2 => {
                let termios = pty_state.lock().unwrap().termios;
                if arg == 0 || mem.write_bytes(arg, &termios[..44]).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            TCGETA => {
                let t = pty_state.lock().unwrap().termios;
                let mut termio = [0u8; 18];
                termio[0..2].copy_from_slice(&(u32::from_le_bytes(t[0..4].try_into().unwrap()) as u16).to_le_bytes());
                termio[2..4].copy_from_slice(&(u32::from_le_bytes(t[4..8].try_into().unwrap()) as u16).to_le_bytes());
                termio[4..6].copy_from_slice(&(u32::from_le_bytes(t[8..12].try_into().unwrap()) as u16).to_le_bytes());
                termio[6..8].copy_from_slice(&(u32::from_le_bytes(t[12..16].try_into().unwrap()) as u16).to_le_bytes());
                termio[8] = t[16];
                termio[9..17].copy_from_slice(&t[17..25]);
                if arg == 0 || mem.write_bytes(arg, &termio).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            TCSETS | TCSETSW | TCSETSF => {
                let mut tmp = [0u8; 60];
                if arg == 0 || mem.read_bytes(arg, &mut tmp).is_err() {
                    errno::neg(EFAULT)
                } else {
                    pty_state.lock().unwrap().termios = tmp;
                    0
                }
            }
            TCSETS2 | TCSETSW2 | TCSETSF2 => {
                let mut tmp = [0u8; 44];
                if arg == 0 || mem.read_bytes(arg, &mut tmp).is_err() {
                    errno::neg(EFAULT)
                } else {
                    pty_state.lock().unwrap().termios[..44].copy_from_slice(&tmp);
                    0
                }
            }
            TCSETA | TCSETAW | TCSETAF => {
                let mut tmp = [0u8; 18];
                if arg == 0 || mem.read_bytes(arg, &mut tmp).is_err() {
                    errno::neg(EFAULT)
                } else {
                    let mut st = pty_state.lock().unwrap();
                    let iflag = u32::from(u16::from_le_bytes(tmp[0..2].try_into().unwrap()));
                    let oflag = u32::from(u16::from_le_bytes(tmp[2..4].try_into().unwrap()));
                    let cflag = u32::from(u16::from_le_bytes(tmp[4..6].try_into().unwrap()));
                    let lflag = u32::from(u16::from_le_bytes(tmp[6..8].try_into().unwrap()));
                    st.termios[0..4].copy_from_slice(&iflag.to_le_bytes());
                    st.termios[4..8].copy_from_slice(&oflag.to_le_bytes());
                    st.termios[8..12].copy_from_slice(&cflag.to_le_bytes());
                    st.termios[12..16].copy_from_slice(&lflag.to_le_bytes());
                    st.termios[16] = tmp[8];
                    st.termios[17..25].copy_from_slice(&tmp[9..17]);
                    0
                }
            }
            TIOCGWINSZ => {
                let w = pty_state.lock().unwrap().winsize;
                let mut ws = [0u8; 8];
                ws[0..2].copy_from_slice(&w[0].to_le_bytes());
                ws[2..4].copy_from_slice(&w[1].to_le_bytes());
                ws[4..6].copy_from_slice(&w[2].to_le_bytes());
                ws[6..8].copy_from_slice(&w[3].to_le_bytes());
                if arg == 0 || mem.write_bytes(arg, &ws).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            TIOCSWINSZ => {
                let mut tmp = [0u8; 8];
                if arg == 0 || mem.read_bytes(arg, &mut tmp).is_err() {
                    errno::neg(EFAULT)
                } else {
                    let new_ws = [
                        u16::from_le_bytes(tmp[0..2].try_into().unwrap()),
                        u16::from_le_bytes(tmp[2..4].try_into().unwrap()),
                        u16::from_le_bytes(tmp[4..6].try_into().unwrap()),
                        u16::from_le_bytes(tmp[6..8].try_into().unwrap()),
                    ];
                    let (changed, fg_pgrp) = {
                        let mut st = pty_state.lock().unwrap();
                        let ch = st.winsize != new_ws;
                        st.winsize = new_ws;
                        (ch, st.fg_pgrp)
                    };
                    if changed {
                        let own_pgid = kernel
                            .process_hooks
                            .as_ref()
                            .and_then(|h| h.effective_pgid())
                            .unwrap_or(kernel.config.pgid);
                        let target_pgrp = if fg_pgrp != 0 { fg_pgrp } else { own_pgid };
                        if target_pgrp == own_pgid {
                            let _ = kernel.signals.queue_to_process(crate::sync::PendingSignal {
                                signum: hypercage_abi::syscall::SIGWINCH,
                                si_code: 0,
                                si_pid: kernel.config.pid as i32,
                                si_uid: kernel.config.uid,
                                si_value: None,
                                si_sigsys: None,
                            });
                        }
                        if let Some(ref hooks) = kernel.process_hooks {
                            let _ = hooks.send_signal_to_pgid(
                                target_pgrp,
                                hypercage_abi::syscall::SIGWINCH,
                            );
                        }
                    }
                    0
                }
            }
            TIOCGPGRP => {
                let stored = pty_state.lock().unwrap().fg_pgrp;
                let pgid = if stored != 0 {
                    stored
                } else {
                    kernel
                        .process_hooks
                        .as_ref()
                        .and_then(|h| h.effective_pgid())
                        .unwrap_or(kernel.config.pgid)
                };
                if arg == 0 || mem.write_u32(arg, pgid).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            TIOCSPGRP => {
                let Ok(pgid) = (if arg == 0 { Err(()) } else { mem.read_u32(arg).map_err(|_| ()) })
                else {
                    return errno::neg(EFAULT);
                };
                if (pgid as i32) <= 0 {
                    return errno::neg(EINVAL);
                }
                pty_state.lock().unwrap().fg_pgrp = pgid;
                0
            }
            TIOCGSID => {
                let sid = kernel.config.sid;
                if arg == 0 || mem.write_u32(arg, sid).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            TIOCSCTTY => {
                let own_pgid = kernel
                    .process_hooks
                    .as_ref()
                    .and_then(|h| h.effective_pgid())
                    .unwrap_or(kernel.config.pgid);
                let mut st = pty_state.lock().unwrap();
                if st.fg_pgrp == 0 {
                    st.fg_pgrp = own_pgid;
                }
                0
            }
            TIOCNOTTY | TCFLSH | TCXONC | TCSBRK | TCSBRKP => 0,
            FIONREAD => match kernel.fs.fionread(fd) {
                Ok(n) => {
                    if arg == 0 || mem.write_u32(arg, n as u32).is_err() {
                        errno::neg(EFAULT)
                    } else {
                        0
                    }
                }
                Err(e) => errno::neg(e),
            },
            _ => errno::neg(ENOTTY),
        };
    }
    // Handle virtual `/dev/dri/card0` & `/dev/dri/renderD128` KMS/PRIME ioctls with direct GuestMemory access.
    if let Some(drm_arc) = kernel.fs.drm_device_session(fd) {
        return handle_drm_ioctl(kernel, mem, &drm_arc, req, arg);
    }
    if let Some(res) = kernel.fs.ioctl_char_dev(fd, req, arg) {
        return match res {
            Ok(v) => v,
            Err(e) => errno::neg(e),
        };
    }
    match req {
        TCGETS | 0x5405 /* TCGETA */ | TIOCGPGRP | TIOCSPGRP => errno::neg(ENOTTY),
        TIOCGWINSZ => {
            // struct winsize { ws_row: 24, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0 }
            let mut ws = [0u8; 8];
            ws[0..2].copy_from_slice(&24u16.to_le_bytes());
            ws[2..4].copy_from_slice(&80u16.to_le_bytes());
            if mem.write_bytes(arg, &ws).is_err() {
                errno::neg(EFAULT)
            } else {
                0
            }
        }
        FIONREAD => match kernel.fs.fionread(fd) {
            Ok(n) => {
                if mem.write_u32(arg, n as u32).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            }
            Err(e) => errno::neg(e),
        },
        FIONBIO => {
            let Ok(val) = mem.read_u32(arg) else {
                return errno::neg(EFAULT);
            };
            match kernel.fs.set_nonblocking(fd, val != 0) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        FIOASYNC => {
            let Ok(val) = mem.read_u32(arg) else {
                return errno::neg(EFAULT);
            };
            match kernel.fs.set_async_flag(fd, val != 0) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        0x4004_9409 /* FICLONE */ | 0x4020_940D /* FICLONERANGE */ => {
            if !kernel.fs.fd_exists(fd) {
                errno::neg(EBADF)
            } else {
                errno::neg(EOPNOTSUPP)
            }
        }
        SIOCGIFINDEX => {
            if !kernel.fs.is_socket_fd(fd) {
                return errno::neg(ENOTTY);
            }
            if arg == 0 {
                return errno::neg(EFAULT);
            }
            let mut ifr = [0u8; 40];
            if mem.read_bytes(arg, &mut ifr).is_err() {
                return errno::neg(EFAULT);
            }
            let nul = ifr[..16].iter().position(|&b| b == 0).unwrap_or(16);
            let name = std::str::from_utf8(&ifr[..nul]).unwrap_or("");
            if name == "lo" {
                ifr[16..20].copy_from_slice(&1i32.to_le_bytes());
                if mem.write_bytes(arg, &ifr).is_err() {
                    errno::neg(EFAULT)
                } else {
                    0
                }
            } else {
                errno::neg(ENODEV)
            }
        }
        0x8913 /* SIOCGIFFLAGS */
        | 0x8914 /* SIOCSIFFLAGS */
        | 0x8921 /* SIOCGIFMTU */
        | 0x8922 /* SIOCSIFMTU */ => {
            if !kernel.fs.is_socket_fd(fd) {
                return errno::neg(ENOTTY);
            }
            if arg == 0 {
                return errno::neg(EFAULT);
            }
            let mut ifr = [0u8; 40];
            if mem.read_bytes(arg, &mut ifr).is_err() {
                return errno::neg(EFAULT);
            }
            let nul = ifr[..16].iter().position(|&b| b == 0).unwrap_or(16);
            let name = std::str::from_utf8(&ifr[..nul]).unwrap_or("");
            if name != "lo" {
                return errno::neg(ENODEV);
            }
            match req {
                0x8913 /* SIOCGIFFLAGS */ => {
                    // IFF_UP (0x1) | IFF_LOOPBACK (0x8) | IFF_RUNNING (0x40)
                    ifr[16..18].copy_from_slice(&(0x49u16).to_le_bytes());
                    if mem.write_bytes(arg, &ifr).is_err() {
                        errno::neg(EFAULT)
                    } else {
                        0
                    }
                }
                0x8921 /* SIOCGIFMTU */ => {
                    ifr[16..20].copy_from_slice(&65536i32.to_le_bytes());
                    if mem.write_bytes(arg, &ifr).is_err() {
                        errno::neg(EFAULT)
                    } else {
                        0
                    }
                }
                0x8914 /* SIOCSIFFLAGS */ | 0x8922 /* SIOCSIFMTU */ => 0,
                _ => errno::neg(ENOTTY),
            }
        }
        FIOCLEX => match kernel.fs.set_cloexec(fd, true) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        },
        FIONCLEX => match kernel.fs.set_cloexec(fd, false) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        },
        _ => errno::neg(ENOTTY),
    }
}

/// Pure-safe Linux DRM/KMS/PRIME ioctl dispatcher for virtual `/dev/dri/card0`
/// and `/dev/dri/renderD128`, enforcing `WC_HL_MEMFD` sealed `SVDMABF1` tokens
/// and optional `WC_HL_PRIME` socket registration.
fn handle_drm_ioctl<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    drm_arc: &std::sync::Arc<std::sync::Mutex<hypercage_android::DrmNodeSession>>,
    req: u64,
    arg: u64,
) -> i64 {
    use hypercage_android::{
        register_prime_payload_with_wc_hl_prime, DRM_IOCTL_DROP_MASTER, DRM_IOCTL_GEM_CLOSE,
        DRM_IOCTL_GET_CAP, DRM_IOCTL_MODE_ADDFB2, DRM_IOCTL_MODE_CREATE_DUMB,
        DRM_IOCTL_MODE_DESTROY_DUMB, DRM_IOCTL_MODE_GETPLANERESOURCES,
        DRM_IOCTL_MODE_GETRESOURCES, DRM_IOCTL_MODE_MAP_DUMB, DRM_IOCTL_MODE_RMFB,
        DRM_IOCTL_PRIME_FD_TO_HANDLE, DRM_IOCTL_PRIME_HANDLE_TO_FD, DRM_IOCTL_SET_CLIENT_CAP,
        DRM_IOCTL_SET_MASTER, DRM_IOCTL_VERSION, REQUIRED_MEMFD_TOKEN_SEALS,
    };

    let read_u32_at = |m: &M, addr: u64| -> Result<u32, i64> {
        m.read_u32(addr).map_err(|_| errno::neg(EFAULT))
    };
    let read_u64_at = |m: &M, addr: u64| -> Result<u64, i64> {
        let mut b = [0u8; 8];
        m.read_bytes(addr, &mut b).map_err(|_| errno::neg(EFAULT))?;
        Ok(u64::from_le_bytes(b))
    };
    let write_u64_at = |m: &mut M, addr: u64, v: u64| -> Result<(), i64> {
        m.write_bytes(addr, &v.to_le_bytes())
            .map_err(|_| errno::neg(EFAULT))
    };

    match req {
        DRM_IOCTL_SET_MASTER | DRM_IOCTL_DROP_MASTER => {
            match drm_arc.lock().unwrap().ioctl_scalar(req) {
                Ok(v) => v,
                Err(e) => errno::neg(e),
            }
        }
        DRM_IOCTL_VERSION => {
            // struct drm_version (64 bytes on x86_64/aarch64):
            // 0: version_major(i32), 4: minor(i32), 8: patchlevel(i32), 12: pad
            // 16: name_len(u64), 24: name(ptr), 32: date_len(u64), 40: date(ptr),
            // 48: desc_len(u64), 56: desc(ptr)
            let v = drm_arc.lock().unwrap().version();
            let Ok(name_cap) = read_u64_at(mem, arg + 16) else { return errno::neg(EFAULT); };
            let Ok(name_ptr) = read_u64_at(mem, arg + 24) else { return errno::neg(EFAULT); };
            let Ok(date_cap) = read_u64_at(mem, arg + 32) else { return errno::neg(EFAULT); };
            let Ok(date_ptr) = read_u64_at(mem, arg + 40) else { return errno::neg(EFAULT); };
            let Ok(desc_cap) = read_u64_at(mem, arg + 48) else { return errno::neg(EFAULT); };
            let Ok(desc_ptr) = read_u64_at(mem, arg + 56) else { return errno::neg(EFAULT); };
            if mem.write_u32(arg, v.major as u32).is_err()
                || mem.write_u32(arg + 4, v.minor as u32).is_err()
                || mem.write_u32(arg + 8, v.patchlevel as u32).is_err()
                || write_u64_at(mem, arg + 16, v.name.len() as u64).is_err()
                || write_u64_at(mem, arg + 32, v.date.len() as u64).is_err()
                || write_u64_at(mem, arg + 48, v.desc.len() as u64).is_err()
            {
                return errno::neg(EFAULT);
            }
            for (ptr, cap, s) in [
                (name_ptr, name_cap, v.name.as_bytes()),
                (date_ptr, date_cap, v.date.as_bytes()),
                (desc_ptr, desc_cap, v.desc.as_bytes()),
            ] {
                if ptr != 0 && cap > 0 {
                    let n = (cap as usize).min(s.len());
                    if mem.write_bytes(ptr, &s[..n]).is_err() {
                        return errno::neg(EFAULT);
                    }
                }
            }
            0
        }
        DRM_IOCTL_GET_CAP => {
            let Ok(cap) = read_u64_at(mem, arg) else { return errno::neg(EFAULT); };
            match drm_arc.lock().unwrap().get_cap(cap) {
                Ok(res) => match write_u64_at(mem, arg + 8, res.value) {
                    Ok(()) => 0,
                    Err(e) => e,
                },
                Err(e) => errno::neg(e),
            }
        }
        DRM_IOCTL_SET_CLIENT_CAP => {
            let Ok(cap) = read_u64_at(mem, arg) else { return errno::neg(EFAULT); };
            let Ok(val) = read_u64_at(mem, arg + 8) else { return errno::neg(EFAULT); };
            match drm_arc.lock().unwrap().set_client_cap(cap, val) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        DRM_IOCTL_MODE_GETRESOURCES => {
            // struct drm_mode_card_res (64 bytes):
            // 0..32: fb/crtc/connector/encoder ptrs (4x u64)
            // 32..48: count_fbs/crtcs/connectors/encoders (4x u32)
            // 48..64: min_w/max_w/min_h/max_h (4x u32)
            let res = match drm_arc.lock().unwrap().mode_get_resources() {
                Ok(r) => r,
                Err(e) => return errno::neg(e),
            };
            let ptrs_and_counts = [
                (0u64, 32u64, res.fb_ids.as_slice()),
                (8, 36, res.crtc_ids.as_slice()),
                (16, 40, res.connector_ids.as_slice()),
                (24, 44, res.encoder_ids.as_slice()),
            ];
            for (ptr_off, cnt_off, ids) in ptrs_and_counts {
                let Ok(dst_ptr) = read_u64_at(mem, arg + ptr_off) else {
                    return errno::neg(EFAULT);
                };
                let Ok(dst_cnt) = read_u32_at(mem, arg + cnt_off) else {
                    return errno::neg(EFAULT);
                };
                if dst_ptr != 0 && dst_cnt as usize >= ids.len() {
                    for (i, &id) in ids.iter().enumerate() {
                        if mem.write_u32(dst_ptr + (i as u64) * 4, id).is_err() {
                            return errno::neg(EFAULT);
                        }
                    }
                }
                if mem.write_u32(arg + cnt_off, ids.len() as u32).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            if mem.write_u32(arg + 48, res.min_width).is_err()
                || mem.write_u32(arg + 52, res.max_width).is_err()
                || mem.write_u32(arg + 56, res.min_height).is_err()
                || mem.write_u32(arg + 60, res.max_height).is_err()
            {
                return errno::neg(EFAULT);
            }
            0
        }
        DRM_IOCTL_MODE_GETPLANERESOURCES => {
            let planes = drm_arc.lock().unwrap().mode_get_plane_resources();
            let Ok(dst_ptr) = read_u64_at(mem, arg) else { return errno::neg(EFAULT); };
            let Ok(dst_cnt) = read_u32_at(mem, arg + 8) else { return errno::neg(EFAULT); };
            if dst_ptr != 0 && dst_cnt as usize >= planes.len() {
                for (i, &id) in planes.iter().enumerate() {
                    if mem.write_u32(dst_ptr + (i as u64) * 4, id).is_err() {
                        return errno::neg(EFAULT);
                    }
                }
            }
            if mem.write_u32(arg + 8, planes.len() as u32).is_err() {
                return errno::neg(EFAULT);
            }
            0
        }
        DRM_IOCTL_MODE_CREATE_DUMB => {
            // struct drm_mode_create_dumb (32 bytes):
            // 0: height, 4: width, 8: bpp, 12: flags, 16: handle, 20: pitch, 24: size(u64)
            let Ok(height) = read_u32_at(mem, arg) else { return errno::neg(EFAULT); };
            let Ok(width) = read_u32_at(mem, arg + 4) else { return errno::neg(EFAULT); };
            let Ok(bpp) = read_u32_at(mem, arg + 8) else { return errno::neg(EFAULT); };
            match drm_arc.lock().unwrap().mode_create_dumb(width, height, bpp) {
                Ok((handle, dumb)) => {
                    if mem.write_u32(arg + 16, handle).is_err()
                        || mem.write_u32(arg + 20, dumb.pitch).is_err()
                        || write_u64_at(mem, arg + 24, dumb.size).is_err()
                    {
                        return errno::neg(EFAULT);
                    }
                    0
                }
                Err(e) => errno::neg(e),
            }
        }
        DRM_IOCTL_MODE_MAP_DUMB => {
            let Ok(handle) = read_u32_at(mem, arg) else { return errno::neg(EFAULT); };
            match drm_arc.lock().unwrap().mode_map_dumb(handle) {
                Ok(off) => match write_u64_at(mem, arg + 8, off) {
                    Ok(()) => 0,
                    Err(e) => e,
                },
                Err(e) => errno::neg(e),
            }
        }
        DRM_IOCTL_MODE_DESTROY_DUMB => {
            let Ok(handle) = read_u32_at(mem, arg) else { return errno::neg(EFAULT); };
            match drm_arc.lock().unwrap().gem_close(handle) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        DRM_IOCTL_MODE_ADDFB2 => {
            // struct drm_mode_fb_cmd2 (104 bytes):
            // 0: fb_id, 4: width, 8: height, 12: pixel_format, 16: flags,
            // 20: handles[0], 36: pitches[0], 72: modifier[0](u64)
            let Ok(width) = read_u32_at(mem, arg + 4) else { return errno::neg(EFAULT); };
            let Ok(height) = read_u32_at(mem, arg + 8) else { return errno::neg(EFAULT); };
            let Ok(fourcc) = read_u32_at(mem, arg + 12) else { return errno::neg(EFAULT); };
            let Ok(handle) = read_u32_at(mem, arg + 20) else { return errno::neg(EFAULT); };
            let Ok(pitch) = read_u32_at(mem, arg + 36) else { return errno::neg(EFAULT); };
            let Ok(modifier) = read_u64_at(mem, arg + 72) else { return errno::neg(EFAULT); };
            match drm_arc
                .lock()
                .unwrap()
                .mode_add_fb2(handle, width, height, pitch, fourcc, modifier)
            {
                Ok(fb_id) => {
                    if mem.write_u32(arg, fb_id).is_err() {
                        errno::neg(EFAULT)
                    } else {
                        0
                    }
                }
                Err(e) => errno::neg(e),
            }
        }
        DRM_IOCTL_MODE_RMFB => {
            let Ok(fb_id) = read_u32_at(mem, arg) else { return errno::neg(EFAULT); };
            match drm_arc.lock().unwrap().mode_rm_fb(fb_id) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        DRM_IOCTL_GEM_CLOSE => {
            let Ok(handle) = read_u32_at(mem, arg) else { return errno::neg(EFAULT); };
            match drm_arc.lock().unwrap().gem_close(handle) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        DRM_IOCTL_PRIME_HANDLE_TO_FD => {
            // struct drm_prime_handle (12 bytes): 0: handle(u32), 4: flags(u32), 8: fd(i32)
            let Ok(handle) = read_u32_at(mem, arg) else { return errno::neg(EFAULT); };
            let Ok(flags) = read_u32_at(mem, arg + 4) else { return errno::neg(EFAULT); };
            let (img, _tok) = match drm_arc.lock().unwrap().prime_handle_to_token_image(handle) {
                Ok(pair) => pair,
                Err(e) => return errno::neg(e),
            };
            let cloexec = (flags & (O_CLOEXEC as u32)) != 0;
            let new_fd = match kernel.fs.create_sealed_memfd_bytes(
                "wc-hl-prime",
                &img,
                REQUIRED_MEMFD_TOKEN_SEALS,
                cloexec,
            ) {
                Ok(fd) => fd,
                Err(e) => return errno::neg(e),
            };
            if mem.write_u32(arg + 8, new_fd as u32).is_err() {
                let _ = kernel.fs.close(new_fd);
                return errno::neg(EFAULT);
            }
            0
        }
        DRM_IOCTL_PRIME_FD_TO_HANDLE => {
            // struct drm_prime_handle (12 bytes): 0: handle(u32), 4: flags(u32), 8: fd(i32)
            let Ok(prime_fd_u32) = read_u32_at(mem, arg + 8) else {
                return errno::neg(EFAULT);
            };
            let prime_fd = prime_fd_u32 as i32;
            let seals = kernel.fs.fd_memfd_seals(prime_fd).unwrap_or(0);
            let Ok(bytes) = kernel.fs.read_fd_bytes(prime_fd) else {
                return errno::neg(EBADF);
            };
            let (handle, tok) = match drm_arc
                .lock()
                .unwrap()
                .prime_import_sealed_token(seals, &bytes)
            {
                Ok(pair) => pair,
                Err(e) => return errno::neg(e),
            };
            if let Some(ref sock_path) = kernel.config.wc_hl_prime_socket {
                let Ok(encoded) = tok.encode() else {
                    return errno::neg(EINVAL);
                };
                if let Err(e) =
                    register_prime_payload_with_wc_hl_prime(sock_path, &encoded, &bytes)
                {
                    let _ = drm_arc.lock().unwrap().gem_close(handle);
                    return errno::neg(e);
                }
            }
            if mem.write_u32(arg, handle).is_err() {
                return errno::neg(EFAULT);
            }
            0
        }
        _ => errno::neg(ENOTTY),
    }
}

fn sys_rt_sigaction<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    signum: u32,
    act_addr: u64,
    oldact_addr: u64,
    sigsetsize: u64,
) -> i64 {
    if sigsetsize != 8 || signum == 0 || signum > 64 {
        return errno::neg(EINVAL);
    }
    if oldact_addr != 0 {
        let old = kernel.signals.get_action(signum).to_bytes();
        if mem.write_bytes(oldact_addr, &old).is_err() {
            return errno::neg(EFAULT);
        }
    }
    if act_addr != 0 {
        if signum == SIGKILL || signum == SIGSTOP {
            return errno::neg(EINVAL); // SIGKILL / SIGSTOP cannot be caught
        }
        let mut new_act = [0u8; LinuxSigAction::SIZE];
        if mem.read_bytes(act_addr, &mut new_act).is_err() {
            return errno::neg(EFAULT);
        }
        kernel
            .signals
            .set_action(signum, LinuxSigAction::from_bytes(&new_act));
    }
    0
}

fn sys_rt_sigprocmask<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    how: u32,
    set_addr: u64,
    oldset_addr: u64,
    sigsetsize: u64,
) -> i64 {
    if sigsetsize != 8 {
        return errno::neg(EINVAL);
    }
    if oldset_addr != 0 && mem.write_u64(oldset_addr, kernel.sigmask).is_err() {
        return errno::neg(EFAULT);
    }
    if set_addr != 0 {
        let Ok(mask) = mem.read_u64(set_addr) else {
            return errno::neg(EFAULT);
        };
        let next = match how {
            SIG_BLOCK => kernel.sigmask | mask,
            SIG_UNBLOCK => kernel.sigmask & !mask,
            SIG_SETMASK => mask,
            _ => return errno::neg(EINVAL),
        };
        kernel.sigmask = SignalState::sanitize_mask(next);
    }
    0
}

fn sys_sigaltstack<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    ss_addr: u64,
    old_ss_addr: u64,
) -> i64 {
    // Linux x86_64 `stack_t` (24 bytes): { void *ss_sp (0..8), int ss_flags (8..12), pad (12..16), size_t ss_size (16..24) }.
    if old_ss_addr != 0 {
        let (sp, size, flags) = kernel.sigaltstack;
        let mut out = [0u8; 24];
        out[0..8].copy_from_slice(&sp.to_le_bytes());
        out[8..12].copy_from_slice(&flags.to_le_bytes());
        out[16..24].copy_from_slice(&size.to_le_bytes());
        if mem.write_bytes(old_ss_addr, &out).is_err() {
            return errno::neg(EFAULT);
        }
    }
    if ss_addr != 0 {
        let mut raw = [0u8; 24];
        if mem.read_bytes(ss_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let sp = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let flags = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let size = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        if (flags & !(SS_DISABLE | SS_ONSTACK)) != 0 {
            return errno::neg(EINVAL);
        }
        if (flags & SS_DISABLE) != 0 {
            kernel.sigaltstack = (0, 0, SS_DISABLE);
        } else {
            if size < 2048 {
                return errno::neg(ENOMEM);
            }
            kernel.sigaltstack = (sp, size, flags & !SS_ONSTACK);
        }
    }
    0
}

fn sys_rt_sigreturn<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    regs: &GuestRegs,
) -> SyscallOutcome {
    if kernel.config.guest_arch == hypercage_abi::hypervisor::Arch::Aarch64 {
        match SignalState::restore_from_aarch64_sigreturn(mem, regs.rsp, mem.fs_base()) {
            Ok((restored_regs, restored_mask)) => {
                kernel.sigmask = restored_mask;
                return SyscallOutcome::SigReturnAarch64(restored_regs);
            }
            Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
        }
    }
    match SignalState::restore_from_sigreturn(mem, regs.rsp) {
        Ok((restored_regs, restored_mask)) => {
            kernel.sigmask = restored_mask;
            SyscallOutcome::SigReturn(restored_regs)
        }
        Err(e) => SyscallOutcome::Continue(errno::neg(e)),
    }
}

fn sys_rt_sigpending<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    set_addr: u64,
    sigsetsize: u64,
) -> i64 {
    if sigsetsize != 8 {
        return errno::neg(EINVAL);
    }
    if set_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mask = kernel.signals.pending_mask(kernel.tid);
    if mem.write_u64(set_addr, mask).is_err() {
        errno::neg(EFAULT)
    } else {
        0
    }
}

fn sys_rt_sigtimedwait<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    uthese_addr: u64,
    uinfo_addr: u64,
    uts_addr: u64,
    sigsetsize: u64,
) -> i64 {
    if sigsetsize != 8 {
        return errno::neg(EINVAL);
    }
    let Ok(raw_mask) = mem.read_u64(uthese_addr) else {
        return errno::neg(EFAULT);
    };
    let watch_mask = SignalState::sanitize_mask(raw_mask);
    let deadline = if uts_addr != 0 {
        let mut raw_ts = [0u8; LinuxTimespec::SIZE];
        if mem.read_bytes(uts_addr, &mut raw_ts).is_err() {
            return errno::neg(EFAULT);
        }
        let ts = LinuxTimespec::from_bytes(&raw_ts);
        let dur = match timespec_to_duration(&ts) {
            Ok(d) => d,
            Err(e) => return errno::neg(e),
        };
        Some(Instant::now() + dur)
    } else {
        None
    };

    let _sleep_guard = SleepStateGuard::enter(&kernel.process_hooks);
    let bus = kernel.fs.event_bus();
    loop {
        let gen = bus.snapshot();
        if let Some(sig) = kernel
            .signals
            .pop_matching_for_signalfd(kernel.tid, watch_mask)
        {
            if uinfo_addr != 0 {
                let si = LinuxSigInfo {
                    si_signo: sig.signum as i32,
                    si_errno: sig.si_sigsys.map_or(0, |(e, _, _, _)| e),
                    si_code: sig.si_code,
                    si_pid: sig.si_pid,
                    si_uid: sig.si_uid,
                    si_status: 0,
                    si_addr: None,
                    si_value: sig.si_value,
                    si_sigsys: sig.si_sigsys.map(|(_, addr, nr, arch)| (addr, nr, arch)),
                };
                if mem.write_bytes(uinfo_addr, &si.to_bytes()).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            return i64::from(sig.signum);
        }
        if kernel.futex.is_exiting()
            || kernel
                .signals
                .has_unblocked_pending(kernel.tid, kernel.sigmask)
        {
            return errno::neg(EINTR);
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return errno::neg(EAGAIN);
            }
        }
        let poll_cap = Instant::now() + Duration::from_millis(2);
        let wait_dl = deadline.map_or(Some(poll_cap), |dl| Some(dl.min(poll_cap)));
        bus.wait_until(gen, wait_dl);
    }
}

fn sys_rt_sigsuspend<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    unewset_addr: u64,
    sigsetsize: u64,
) -> i64 {
    if sigsetsize != 8 {
        return errno::neg(EINVAL);
    }
    let Ok(raw_mask) = mem.read_u64(unewset_addr) else {
        return errno::neg(EFAULT);
    };
    let effective = SignalState::sanitize_mask(raw_mask);
    let bus = kernel.fs.event_bus();
    loop {
        let gen = bus.snapshot();
        if kernel.futex.is_exiting() {
            return errno::neg(EINTR);
        }
        if kernel.signals.has_unblocked_pending(kernel.tid, effective) {
            kernel.temp_sigmask_override = Some(effective);
            return errno::neg(EINTR);
        }
        bus.wait_until(gen, Some(Instant::now() + Duration::from_millis(5)));
    }
}

fn sys_kill<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    pid: i32,
    signum: u32,
) -> SyscallOutcome {
    if signum > 64 {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    let self_pid = kernel.config.pid as i32;
    let self_pgid = kernel
        .process_hooks
        .as_ref()
        .and_then(|h| h.effective_pgid())
        .unwrap_or(kernel.config.pgid) as i32;
    if pid == self_pid || pid == -1 {
        if signum == 0 {
            return SyscallOutcome::Continue(0);
        }
        kernel.signals.queue_to_process(PendingSignal {
            signum,
            si_code: SI_USER,
            si_pid: self_pid,
            si_uid: kernel.config.uid,
            si_value: None,
            si_sigsys: None,
        });
        kernel.futex.notify_signals();
        kernel.fs.event_bus().notify();
        return SyscallOutcome::Continue(0);
    }
    if pid == 0 || pid == -self_pgid {
        if signum > 0 {
            kernel.signals.queue_to_process(PendingSignal {
                signum,
                si_code: SI_USER,
                si_pid: self_pid,
                si_uid: kernel.config.uid,
                si_value: None,
                si_sigsys: None,
            });
            kernel.futex.notify_signals();
            kernel.fs.event_bus().notify();
        }
        if kernel.config.ppid > 1 || !kernel.known_children.lock().unwrap().is_empty() {
            return SyscallOutcome::Kill(KillRequest {
                pid,
                signum,
                si_code: SI_USER,
                si_value: None,
            });
        }
        return SyscallOutcome::Continue(0);
    }
    if pid > 0 {
        if let Err(e) = kernel.fs.check_landlock_signal(pid) {
            return SyscallOutcome::Continue(errno::neg(e));
        }
        if !can_kill_target(kernel, pid) {
            return SyscallOutcome::Continue(errno::neg(EPERM));
        }
    }
    SyscallOutcome::Kill(KillRequest {
        pid,
        signum,
        si_code: SI_USER,
        si_value: None,
    })
}

fn sys_tkill<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>, tid: i32, signum: u32) -> i64 {
    if tid <= 0 || signum > 64 {
        return errno::neg(EINVAL);
    }
    if signum == 0 {
        return if kernel.signals.has_thread(tid as u32) {
            0
        } else {
            errno::neg(ESRCH)
        };
    }
    if signum >= 32 {
        let lim = kernel.rlimits.lock().unwrap()[RLIMIT_SIGPENDING as usize].rlim_cur;
        if kernel.signals.count_pending_rt(tid as u32) >= lim {
            return errno::neg(EAGAIN);
        }
    }
    match kernel.signals.queue_to_thread(
        tid as u32,
        PendingSignal {
            signum,
            si_code: SI_TKILL,
            si_pid: kernel.config.pid as i32,
            si_uid: kernel.config.uid,
            si_value: None,
            si_sigsys: None,
        },
    ) {
        Ok(()) => {
            kernel.futex.notify_signals();
            kernel.fs.event_bus().notify();
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_tgkill<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    tgid: i32,
    tid: i32,
    signum: u32,
) -> i64 {
    if tgid <= 0 || tid <= 0 || signum > 64 {
        return errno::neg(EINVAL);
    }
    if tgid != kernel.config.pid as i32 {
        return errno::neg(ESRCH);
    }
    sys_tkill(kernel, tid, signum)
}

fn parse_futex_timeout<M: GuestMemory>(
    mem: &M,
    timeout_ptr: u64,
    absolute: bool,
    realtime: bool,
    mono_now: Duration,
) -> Result<Option<Duration>, i32> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let mut raw = [0u8; LinuxTimespec::SIZE];
    mem.read_bytes(timeout_ptr, &mut raw).map_err(|_| EFAULT)?;
    let ts = LinuxTimespec::from_bytes(&raw);
    let dur = timespec_to_duration(&ts)?;
    if !absolute {
        return Ok(Some(dur));
    }
    let now_dur = if realtime {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
    } else {
        mono_now
    };
    Ok(Some(dur.saturating_sub(now_dur)))
}

fn sys_futex_waitv<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    args: [u64; 6],
) -> i64 {
    let waiters_ptr = args[0];
    let nr_futexes = args[1];
    let flags = args[2];
    let timeout_ptr = args[3];
    let clockid = args[4] as i32;

    if waiters_ptr == 0 || nr_futexes == 0 || nr_futexes > 128 || flags != 0 {
        return errno::neg(EINVAL);
    }
    let use_realtime = match clockid {
        0 => true,  // CLOCK_REALTIME
        1 => false, // CLOCK_MONOTONIC
        _ => return errno::neg(EINVAL),
    };
    let timeout = match parse_futex_timeout(
        mem,
        timeout_ptr,
        true,
        use_realtime,
        kernel.monotonic_now(),
    ) {
        Ok(t) => t,
        Err(e) => return errno::neg(e),
    };

    let mut entries = Vec::with_capacity(nr_futexes as usize);
    let mut any_shared = false;
    for i in 0..nr_futexes {
        let mut raw = [0u8; 24];
        if mem.read_bytes(waiters_ptr + i * 24, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let val = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let uaddr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let wflags = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let reserved = u32::from_le_bytes(raw[20..24].try_into().unwrap());
        const FUTEX_32: u32 = 2;
        if reserved != 0 || (wflags & 0x3) != FUTEX_32 || (wflags & !(FUTEX_32 | FUTEX_PRIVATE_FLAG)) != 0 {
            return errno::neg(EINVAL);
        }
        if (uaddr & 3) != 0 {
            return errno::neg(EINVAL);
        }
        if uaddr == 0
            || kernel.vma.is_shared_file_past_eof(uaddr, 4)
            || mem.read_u32(uaddr).is_err()
        {
            return errno::neg(EFAULT);
        }
        if (wflags & FUTEX_PRIVATE_FLAG) == 0 {
            any_shared = true;
        }
        entries.push((uaddr, val as u32));
    }

    let _sleep_guard = SleepStateGuard::enter(&kernel.process_hooks);
    let shared = mem.shared_memory();
    let read_word = |addr: u64| -> Result<u32, ()> {
        if let Some(ref s) = shared {
            s.atomic_load_u32(addr, Ordering::Acquire).map_err(|_| ())
        } else {
            mem.read_u32(addr).map_err(|_| ())
        }
    };
    kernel.futex.waitv(
        read_word,
        &entries,
        timeout,
        &kernel.signals,
        kernel.tid,
        kernel.sigmask,
        any_shared && shared.is_some(),
    )
}

fn sys_futex<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    args: [u64; 6],
) -> i64 {
    let uaddr = args[0];
    let op = args[1] as u32;
    let val = args[2] as u32;
    let val2_or_timeout = args[3];
    let uaddr2 = args[4];
    let val3 = args[5] as u32;

    let cmd = op & FUTEX_CMD_MASK;
    let is_private = (op & FUTEX_PRIVATE_FLAG) != 0;
    let use_realtime = (op & FUTEX_CLOCK_REALTIME) != 0;
    if (uaddr & 3) != 0 {
        return errno::neg(EINVAL);
    }
    // Validate guest page-table mapping of `uaddr` (returns -EFAULT on unmapped / PROT_NONE
    // or a host-direct `MAP_SHARED` file page past EOF so host never takes SIGBUS).
    if kernel.vma.is_shared_file_past_eof(uaddr, 4) || mem.read_u32(uaddr).is_err() {
        return errno::neg(EFAULT);
    }
    let shared = mem.shared_memory();
    let read_u32_word = || -> Result<u32, ()> {
        if let Some(ref s) = shared {
            s.atomic_load_u32(uaddr, Ordering::Acquire).map_err(|_| ())
        } else {
            mem.read_u32(uaddr).map_err(|_| ())
        }
    };

    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let _sleep_guard = SleepStateGuard::enter(&kernel.process_hooks);
            let bitset = if cmd == FUTEX_WAIT {
                FUTEX_BITSET_MATCH_ANY
            } else {
                val3
            };
            if bitset == 0 {
                return errno::neg(EINVAL);
            }
            let timeout = match parse_futex_timeout(
                mem,
                val2_or_timeout,
                cmd == FUTEX_WAIT_BITSET,
                use_realtime,
                kernel.monotonic_now(),
            ) {
                Ok(t) => t,
                Err(e) => return errno::neg(e),
            };
            if !is_private {
                if let Some(ref s) = shared {
                    let user_deadline = timeout.map(|d| Instant::now() + d);
                    loop {
                        let kick_seq = s.host_shared_futex_kick_seq();
                        if kernel.futex.is_exiting()
                            || kernel.is_timed_out()
                            || kernel
                                .signals
                                .has_unblocked_pending(kernel.tid, kernel.sigmask)
                        {
                            return errno::neg(EINTR);
                        }
                        let effective_deadline = match (user_deadline, kernel.execution_deadline) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (Some(a), None) => Some(a),
                            (None, Some(b)) => Some(b),
                            (None, None) => None,
                        };
                        let wait_ns = match effective_deadline {
                            Some(dl) => {
                                let now = Instant::now();
                                if now >= dl {
                                    if user_deadline.is_some_and(|udl| now >= udl) {
                                        return errno::neg(ETIMEDOUT);
                                    }
                                    return errno::neg(EINTR);
                                }
                                Some((dl - now).as_nanos().min(u64::MAX as u128) as u64)
                            }
                            None => None,
                        };
                        match s.host_shared_futex_wait(uaddr, val, bitset, wait_ns, kick_seq) {
                            Some(Ok(())) => return 0,
                            Some(Err(e)) if e == ETIMEDOUT => {
                                let now = Instant::now();
                                if user_deadline.is_some_and(|udl| now >= udl) {
                                    return errno::neg(ETIMEDOUT);
                                }
                                if kernel.is_timed_out() {
                                    return errno::neg(EINTR);
                                }
                                continue;
                            }
                            Some(Err(e)) if e == EINTR => continue,
                            Some(Err(e)) => return errno::neg(e),
                            None => break,
                        }
                    }
                }
            }
            kernel.futex.wait_ex(
                read_u32_word,
                uaddr,
                val,
                bitset,
                timeout,
                &kernel.signals,
                kernel.tid,
                kernel.sigmask,
                !is_private && shared.is_none(),
            )
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bitset = if cmd == FUTEX_WAKE {
                FUTEX_BITSET_MATCH_ANY
            } else {
                val3
            };
            if bitset == 0 {
                return errno::neg(EINVAL);
            }
            let mut host_woken: u32 = 0;
            if !is_private {
                if let Some(ref s) = shared {
                    if let Some(res) = s.host_shared_futex_wake(uaddr, val, bitset) {
                        match res {
                            Ok(n) => {
                                host_woken = n;
                                if host_woken >= val {
                                    return i64::from(host_woken);
                                }
                            }
                            Err(e) => return errno::neg(e),
                        }
                    }
                }
            }
            let rem = val.saturating_sub(host_woken);
            let local = if rem > 0 {
                kernel.futex.wake(uaddr, rem, bitset)
            } else {
                0
            };
            if local < 0 {
                return local;
            }
            let total_so_far = host_woken.saturating_add(local as u32);
            if !is_private && total_so_far < val {
                if let Some(ref hooks) = kernel.process_hooks {
                    let remote = hooks.on_shared_futex_wake(uaddr, val - total_so_far, bitset);
                    return i64::from(total_so_far) + i64::from(remote);
                }
            }
            i64::from(total_so_far)
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            if (val as i32) < 0 || (val2_or_timeout as i32) < 0 || (uaddr2 & 3) != 0 {
                return errno::neg(EINVAL);
            }
            if mem.read_u32(uaddr2).is_err() {
                return errno::neg(EFAULT);
            }
            let cmp = if cmd == FUTEX_CMP_REQUEUE {
                Some(val3)
            } else {
                None
            };
            if !is_private {
                if let Some(ref s) = shared {
                    if let Some(res) = s.host_shared_futex_requeue(
                        uaddr,
                        uaddr2,
                        val,
                        val2_or_timeout as u32,
                        cmp,
                    ) {
                        return match res {
                            Ok(n) => i64::from(n),
                            Err(e) => errno::neg(e),
                        };
                    }
                }
            }
            let local_res = if cmd == FUTEX_CMP_REQUEUE {
                kernel.futex.requeue(
                    Some(read_u32_word),
                    uaddr,
                    uaddr2,
                    val,
                    val2_or_timeout as u32,
                    Some(val3),
                )
            } else {
                kernel.futex.requeue::<fn() -> Result<u32, ()>>(
                    None,
                    uaddr,
                    uaddr2,
                    val,
                    val2_or_timeout as u32,
                    None,
                )
            };
            if local_res < 0 || is_private {
                return local_res;
            }
            if let Some(ref hooks) = kernel.process_hooks {
                let local_u32 = local_res as u32;
                let wake_rem = val.saturating_sub(local_u32);
                let req_rem = (val2_or_timeout as u32).saturating_sub(local_u32.saturating_sub(val));
                if wake_rem > 0 || req_rem > 0 {
                    let (rw, rr) = hooks.on_shared_futex_requeue(uaddr, uaddr2, wake_rem, req_rem);
                    return if cmd == FUTEX_CMP_REQUEUE {
                        local_res + i64::from(rw) + i64::from(rr)
                    } else {
                        local_res + i64::from(rw)
                    };
                }
            }
            local_res
        }
        FUTEX_LOCK_PI | FUTEX_LOCK_PI2 => {
            let timeout = if val2_or_timeout != 0 {
                let mut raw = [0u8; LinuxTimespec::SIZE];
                if mem.read_bytes(val2_or_timeout, &mut raw).is_err() {
                    return errno::neg(EFAULT);
                }
                let ts = LinuxTimespec::from_bytes(&raw);
                let target = match timespec_to_duration(&ts) {
                    Ok(d) => d,
                    Err(e) => return errno::neg(e),
                };
                let now = if cmd == FUTEX_LOCK_PI2 && (op & FUTEX_CLOCK_REALTIME) == 0 {
                    kernel.monotonic_now()
                } else {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                };
                Some(target.saturating_sub(now))
            } else {
                None
            };
            kernel.futex.lock_pi(
                mem,
                shared.as_ref(),
                uaddr,
                kernel.tid,
                timeout,
                &kernel.signals,
                kernel.sigmask,
            )
        }
        FUTEX_TRYLOCK_PI => kernel.futex.trylock_pi(mem, shared.as_ref(), uaddr, kernel.tid),
        FUTEX_UNLOCK_PI => kernel.futex.unlock_pi(mem, shared.as_ref(), uaddr, kernel.tid),
        _ => errno::neg(ENOSYS),
    }
}

// ---------------------------------------------------------------------------
// Event & IPC syscalls (pipe2, eventfd2, timerfd, signalfd4, poll, epoll, inotify, socketpair)
// ---------------------------------------------------------------------------

fn sys_pipe2<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    pipefd_addr: u64,
    flags: i32,
) -> i64 {
    if pipefd_addr == 0 {
        return errno::neg(EFAULT);
    }
    let euid = kernel.user_ns.lock().unwrap().euid;
    let (rfd, wfd) = match kernel.fs.pipe2(flags, euid, kernel.cap_effective) {
        Ok(pair) => pair,
        Err(e) => return errno::neg(e),
    };
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&rfd.to_le_bytes());
    out[4..8].copy_from_slice(&wfd.to_le_bytes());
    if mem.write_bytes(pipefd_addr, &out).is_err() {
        let _ = kernel.fs.close(rfd);
        let _ = kernel.fs.close(wfd);
        return errno::neg(EFAULT);
    }
    0
}

fn sys_eventfd2<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    initval: u32,
    flags: i32,
) -> i64 {
    match kernel.fs.eventfd2(initval, flags) {
        Ok(fd) => i64::from(fd),
        Err(e) => errno::neg(e),
    }
}

fn sys_timerfd_create<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    clock_id: i32,
    flags: i32,
) -> i64 {
    match kernel.fs.timerfd_create(clock_id, flags) {
        Ok(fd) => i64::from(fd),
        Err(e) => errno::neg(e),
    }
}

fn sys_timerfd_settime<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    flags: i32,
    new_val_addr: u64,
    old_val_addr: u64,
) -> i64 {
    const TFD_TIMER_CANCEL_ON_SET: i32 = 2;
    if (flags & !(TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) != 0 {
        return errno::neg(EINVAL);
    }
    if new_val_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mut raw = [0u8; LinuxItimerspec::SIZE];
    if mem.read_bytes(new_val_addr, &mut raw).is_err() {
        return errno::neg(EFAULT);
    }
    let new_spec = LinuxItimerspec::from_bytes(&raw);
    let val_dur = match timespec_to_duration(&new_spec.it_value) {
        Ok(d) => d,
        Err(e) => return errno::neg(e),
    };
    if timespec_to_duration(&new_spec.it_interval).is_err() {
        return errno::neg(EINVAL);
    }
    let clock_now = if !val_dur.is_zero() && (flags & TIMER_ABSTIME) != 0 {
        let clk_id = match kernel.fs.timerfd_clock_id(fd) {
            Ok(c) => c,
            Err(e) => return errno::neg(e),
        };
        let vt = kernel.vtime.lock().unwrap();
        match clk_id {
            CLOCK_REALTIME => vt.realtime_now_dur(),
            CLOCK_BOOTTIME => {
                let (s, ns) = vt.apply_boottime(kernel.monotonic_now());
                Duration::new(s.max(0) as u64, ns.clamp(0, 999_999_999) as u32)
            }
            _ => {
                let (s, ns) = vt.apply_mono(kernel.monotonic_now());
                Duration::new(s.max(0) as u64, ns.clamp(0, 999_999_999) as u32)
            }
        }
    } else {
        Duration::ZERO
    };
    match kernel.fs.timerfd_settime(fd, flags, &new_spec, clock_now) {
        Ok(old_spec) => {
            if old_val_addr != 0 && mem.write_bytes(old_val_addr, &old_spec.to_bytes()).is_err() {
                return errno::neg(EFAULT);
            }
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_timerfd_gettime<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    curr_val_addr: u64,
) -> i64 {
    match kernel.fs.timerfd_gettime(fd) {
        Ok(spec) => {
            if curr_val_addr == 0 || mem.write_bytes(curr_val_addr, &spec.to_bytes()).is_err() {
                errno::neg(EFAULT)
            } else {
                0
            }
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_signalfd4<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    fd: i32,
    mask_addr: u64,
    sizemask: u64,
    flags: i32,
) -> i64 {
    if sizemask != 8 {
        return errno::neg(EINVAL);
    }
    let Ok(mask) = mem.read_u64(mask_addr) else {
        return errno::neg(EFAULT);
    };
    let signals = Arc::clone(&kernel.signals);
    match kernel.fs.signalfd4(fd, mask, flags, signals) {
        Ok(sfd) => i64::from(sfd),
        Err(e) => errno::neg(e),
    }
}

#[allow(clippy::too_many_arguments)]
fn sys_pselect6<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    nfds: i32,
    readfds: u64,
    writefds: u64,
    exceptfds: u64,
    timeout_addr: u64,
    sigmask_struct_addr: u64,
) -> i64 {
    let sigmask_addr = if sigmask_struct_addr != 0 {
        match mem.read_u64(sigmask_struct_addr) {
            Ok(p) => p,
            Err(_) => return errno::neg(EFAULT),
        }
    } else {
        0
    };
    sys_select(
        kernel,
        mem,
        nfds,
        readfds,
        writefds,
        exceptfds,
        timeout_addr,
        true,
        sigmask_addr,
    )
}

#[allow(clippy::too_many_arguments)]
fn sys_select<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    nfds: i32,
    readfds_addr: u64,
    writefds_addr: u64,
    exceptfds_addr: u64,
    timeout_addr: u64,
    is_timespec: bool,
    sigmask_addr: u64,
) -> i64 {
    if !(0..=1024).contains(&nfds) {
        return errno::neg(EINVAL);
    }
    let effective_sigmask = if sigmask_addr != 0 {
        match mem.read_u64(sigmask_addr) {
            Ok(m) => SignalState::sanitize_mask(m),
            Err(_) => return errno::neg(EFAULT),
        }
    } else {
        kernel.sigmask
    };
    let deadline = if timeout_addr == 0 {
        None
    } else {
        let mut raw = [0u8; 16];
        if mem.read_bytes(timeout_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
        let sub = i64::from_le_bytes(raw[8..16].try_into().unwrap());
        if sec < 0 || sub < 0 {
            return errno::neg(EINVAL);
        }
        let nsec = if is_timespec {
            if sub >= 1_000_000_000 {
                return errno::neg(EINVAL);
            }
            sub as u32
        } else {
            if sub >= 1_000_000 {
                return errno::neg(EINVAL);
            }
            (sub as u32) * 1000
        };
        Some(Instant::now() + Duration::new(sec as u64, nsec))
    };

    let nbytes = (nfds as usize).div_ceil(8);
    let mut rbits = vec![0u8; nbytes];
    let mut wbits = vec![0u8; nbytes];
    let mut ebits = vec![0u8; nbytes];
    if nbytes > 0 {
        if readfds_addr != 0 && mem.read_bytes(readfds_addr, &mut rbits).is_err() {
            return errno::neg(EFAULT);
        }
        if writefds_addr != 0 && mem.read_bytes(writefds_addr, &mut wbits).is_err() {
            return errno::neg(EFAULT);
        }
        if exceptfds_addr != 0 && mem.read_bytes(exceptfds_addr, &mut ebits).is_err() {
            return errno::neg(EFAULT);
        }
    }

    let bit_set = |bits: &[u8], fd: usize| (bits[fd / 8] & (1u8 << (fd % 8))) != 0;
    let set_bit = |bits: &mut [u8], fd: usize| bits[fd / 8] |= 1u8 << (fd % 8);

    // Validate all watched FDs exist before sleeping.
    for fd in 0..(nfds as usize) {
        let watched = (readfds_addr != 0 && bit_set(&rbits, fd))
            || (writefds_addr != 0 && bit_set(&wbits, fd))
            || (exceptfds_addr != 0 && bit_set(&ebits, fd));
        if watched && !kernel.fs.is_valid_fd(fd as i32) {
            return errno::neg(EBADF);
        }
    }

    let _sleep_guard = SleepStateGuard::enter(&kernel.process_hooks);
    let bus = kernel.fs.event_bus();
    loop {
        let gen = bus.snapshot();
        let mut rout = vec![0u8; nbytes];
        let mut wout = vec![0u8; nbytes];
        let mut eout = vec![0u8; nbytes];
        let mut total_ready = 0i64;
        let mut earliest_timer: Option<Instant> = None;

        for fd in 0..(nfds as usize) {
            let want_r = readfds_addr != 0 && bit_set(&rbits, fd);
            let want_w = writefds_addr != 0 && bit_set(&wbits, fd);
            let want_e = exceptfds_addr != 0 && bit_set(&ebits, fd);
            if !want_r && !want_w && !want_e {
                continue;
            }
            let Some((mask, dl)) = kernel.fs.poll_fd_readiness(fd as i32, kernel.tid) else {
                return errno::neg(EBADF);
            };
            if let Some(tdl) = dl {
                earliest_timer = Some(earliest_timer.map_or(tdl, |cur| cur.min(tdl)));
            }
            if want_r && (mask & (POLLIN | POLLHUP | POLLERR)) != 0 {
                set_bit(&mut rout, fd);
                total_ready += 1;
            }
            if want_w && (mask & (POLLOUT | POLLERR)) != 0 {
                set_bit(&mut wout, fd);
                total_ready += 1;
            }
            if want_e && (mask & POLLERR) != 0 {
                set_bit(&mut eout, fd);
                total_ready += 1;
            }
        }

        if total_ready > 0 {
            if nbytes > 0 {
                if readfds_addr != 0 && mem.write_bytes(readfds_addr, &rout).is_err() {
                    return errno::neg(EFAULT);
                }
                if writefds_addr != 0 && mem.write_bytes(writefds_addr, &wout).is_err() {
                    return errno::neg(EFAULT);
                }
                if exceptfds_addr != 0 && mem.write_bytes(exceptfds_addr, &eout).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            return total_ready;
        }
        if kernel.futex.is_exiting() {
            return errno::neg(EINTR);
        }
        if kernel
            .signals
            .has_unblocked_pending(kernel.tid, effective_sigmask)
        {
            if sigmask_addr != 0 {
                kernel.temp_sigmask_override = Some(effective_sigmask);
            }
            return errno::neg(EINTR);
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                if nbytes > 0 {
                    if readfds_addr != 0 && mem.write_bytes(readfds_addr, &rout).is_err() {
                        return errno::neg(EFAULT);
                    }
                    if writefds_addr != 0 && mem.write_bytes(writefds_addr, &wout).is_err() {
                        return errno::neg(EFAULT);
                    }
                    if exceptfds_addr != 0 && mem.write_bytes(exceptfds_addr, &eout).is_err() {
                        return errno::neg(EFAULT);
                    }
                }
                return 0;
            }
        }
        let now = Instant::now();
        let poll_cap = now + Duration::from_millis(2);
        #[cfg(target_os = "macos")]
        let guard = Duration::from_millis(12);
        #[cfg(not(target_os = "macos"))]
        let guard = Duration::from_millis(8);
        let target_dl = match (deadline, earliest_timer) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(dl) = target_dl {
            if dl <= now + guard {
                bus.wait_until_precise(gen, dl);
            } else {
                let safe_cap = (dl - guard).min(poll_cap);
                bus.wait_until(gen, Some(safe_cap));
            }
        } else {
            bus.wait_until(gen, Some(poll_cap));
        }
    }
}

fn sys_poll<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fds_addr: u64,
    nfds: u64,
    timeout_ms: i32,
    sigmask_addr: u64,
) -> i64 {
    let deadline = if timeout_ms < 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
    };
    sys_poll_inner(kernel, mem, fds_addr, nfds, deadline, sigmask_addr)
}

fn sys_ppoll<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fds_addr: u64,
    nfds: u64,
    tmo_addr: u64,
    sigmask_addr: u64,
) -> i64 {
    let deadline = if tmo_addr == 0 {
        None
    } else {
        let mut raw = [0u8; LinuxTimespec::SIZE];
        if mem.read_bytes(tmo_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        match timespec_to_duration(&LinuxTimespec::from_bytes(&raw)) {
            Ok(d) => Some(Instant::now() + d),
            Err(e) => return errno::neg(e),
        }
    };
    sys_poll_inner(kernel, mem, fds_addr, nfds, deadline, sigmask_addr)
}

fn sys_poll_inner<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fds_addr: u64,
    nfds: u64,
    deadline: Option<Instant>,
    sigmask_addr: u64,
) -> i64 {
    if nfds > 1024 {
        return errno::neg(EINVAL);
    }
    let effective_sigmask = if sigmask_addr != 0 {
        match mem.read_u64(sigmask_addr) {
            Ok(m) => SignalState::sanitize_mask(m),
            Err(_) => return errno::neg(EFAULT),
        }
    } else {
        kernel.sigmask
    };

    let mut pfds = Vec::with_capacity(nfds as usize);
    for i in 0..nfds {
        let Some(addr) = fds_addr.checked_add(i * LinuxPollFd::SIZE as u64) else {
            return errno::neg(EFAULT);
        };
        let mut raw = [0u8; LinuxPollFd::SIZE];
        if mem.read_bytes(addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let mut p = LinuxPollFd::from_bytes(&raw);
        p.revents = 0;
        pfds.push(p);
    }

    let _sleep_guard = SleepStateGuard::enter(&kernel.process_hooks);
    let bus = kernel.fs.event_bus();
    loop {
        let gen = bus.snapshot();
        let mut ready_count = 0i64;
        let mut earliest_timer: Option<Instant> = None;

        for p in &mut pfds {
            if p.fd < 0 {
                p.revents = 0;
                continue;
            }
            match kernel.fs.poll_fd_readiness(p.fd, kernel.tid) {
                Some((mask, timer_dl)) => {
                    if let Some(tdl) = timer_dl {
                        earliest_timer = Some(earliest_timer.map_or(tdl, |cur| cur.min(tdl)));
                    }
                    let wanted = (p.events as u16 as u32) | POLLERR | POLLHUP;
                    let rev = (mask & wanted) as i16;
                    p.revents = rev;
                    if rev != 0 {
                        ready_count += 1;
                    }
                }
                None => {
                    p.revents = POLLNVAL as i16;
                    ready_count += 1;
                }
            }
        }

        if ready_count > 0 {
            for (i, p) in pfds.iter().enumerate() {
                let addr = fds_addr + (i as u64) * (LinuxPollFd::SIZE as u64);
                if mem.write_bytes(addr, &p.to_bytes()).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            return ready_count;
        }
        if kernel.futex.is_exiting() || kernel.is_timed_out() {
            return errno::neg(EINTR);
        }
        if kernel
            .signals
            .has_unblocked_pending(kernel.tid, effective_sigmask)
        {
            if sigmask_addr != 0 {
                kernel.temp_sigmask_override = Some(effective_sigmask);
            }
            return errno::neg(EINTR);
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                for (i, p) in pfds.iter().enumerate() {
                    let addr = fds_addr + (i as u64) * (LinuxPollFd::SIZE as u64);
                    if mem.write_bytes(addr, &p.to_bytes()).is_err() {
                        return errno::neg(EFAULT);
                    }
                }
                return 0;
            }
        }
        let now = Instant::now();
        let poll_cap = now + Duration::from_millis(2);
        #[cfg(target_os = "macos")]
        let guard = Duration::from_millis(12);
        #[cfg(not(target_os = "macos"))]
        let guard = Duration::from_millis(8);
        let target_dl = match (deadline, earliest_timer) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(dl) = target_dl {
            if dl <= now + guard {
                bus.wait_until_precise(gen, dl);
            } else {
                let safe_cap = (dl - guard).min(poll_cap);
                bus.wait_until(gen, Some(safe_cap));
            }
        } else {
            bus.wait_until(gen, Some(poll_cap));
        }
    }
}

fn sys_epoll_create1<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>, flags: i32) -> i64 {
    match kernel.fs.epoll_create1(flags) {
        Ok(fd) => i64::from(fd),
        Err(e) => errno::neg(e),
    }
}

fn sys_epoll_ctl<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    epfd: i32,
    op: i32,
    target_fd: i32,
    event_addr: u64,
) -> i64 {
    let (events, data) = if event_addr != 0 {
        let ev_sz = LinuxEpollEvent::size_for_arch(kernel.config.guest_arch);
        let mut raw = [0u8; 16];
        if mem.read_bytes(event_addr, &mut raw[..ev_sz]).is_err() {
            return errno::neg(EFAULT);
        }
        let Some(ev) = LinuxEpollEvent::from_slice_for_arch(kernel.config.guest_arch, &raw[..ev_sz])
        else {
            return errno::neg(EINVAL);
        };
        (ev.events, ev.data)
    } else if op == hypercage_abi::syscall::EPOLL_CTL_DEL {
        (0, 0)
    } else {
        return errno::neg(EFAULT);
    };
    match kernel.fs.epoll_ctl(epfd, op, target_fd, events, data) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_epoll_pwait<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    epfd: i32,
    events_addr: u64,
    maxevents: i32,
    timeout_ms: i32,
    sigmask_addr: u64,
) -> i64 {
    let deadline = if timeout_ms < 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
    };
    epoll_pwait_with_deadline(kernel, mem, epfd, events_addr, maxevents, deadline, sigmask_addr)
}

#[allow(clippy::too_many_arguments)]
fn sys_epoll_pwait2<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    epfd: i32,
    events_addr: u64,
    maxevents: i32,
    timeout_addr: u64,
    sigmask_addr: u64,
    sigsetsize: u64,
) -> i64 {
    if sigmask_addr != 0 && sigsetsize != 8 {
        return errno::neg(EINVAL);
    }
    let deadline = if timeout_addr != 0 {
        let mut raw_ts = [0u8; LinuxTimespec::SIZE];
        if mem.read_bytes(timeout_addr, &mut raw_ts).is_err() {
            return errno::neg(EFAULT);
        }
        let ts = LinuxTimespec::from_bytes(&raw_ts);
        let dur = match timespec_to_duration(&ts) {
            Ok(d) => d,
            Err(e) => return errno::neg(e),
        };
        Some(Instant::now() + dur)
    } else {
        None
    };
    epoll_pwait_with_deadline(kernel, mem, epfd, events_addr, maxevents, deadline, sigmask_addr)
}

fn epoll_pwait_with_deadline<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    epfd: i32,
    events_addr: u64,
    maxevents: i32,
    deadline: Option<Instant>,
    sigmask_addr: u64,
) -> i64 {
    if maxevents <= 0 || maxevents > 4096 {
        return errno::neg(EINVAL);
    }
    if events_addr == 0 {
        return errno::neg(EFAULT);
    }
    let ep = match kernel.fs.epoll_get(epfd) {
        Ok(e) => e,
        Err(e) => return errno::neg(e),
    };
    let effective_sigmask = if sigmask_addr != 0 {
        match mem.read_u64(sigmask_addr) {
            Ok(m) => SignalState::sanitize_mask(m),
            Err(_) => return errno::neg(EFAULT),
        }
    } else {
        kernel.sigmask
    };

    let _sleep_guard = SleepStateGuard::enter(&kernel.process_hooks);
    let bus = kernel.fs.event_bus();
    let max_ev = maxevents as usize;
    let mut stack_events = [(0u32, 0u64); 64];
    loop {
        let gen = bus.snapshot();
        let (ready_len, heap_ready, earliest_timer) = if max_ev <= stack_events.len() {
            let (n, et) = ep.scan_ready_into_with_exclusive(
                &mut stack_events[..max_ev],
                |fd| {
                    kernel
                        .fs
                        .poll_fd_readiness_with_seq(fd, kernel.tid)
                        .map(|(m, seq, dl)| (poll_to_epoll(m), seq, dl))
                },
                |fd, seq| {
                    if let Some(ino) = kernel.fs.pipe_ino(fd) {
                        if let Some(ref hooks) = kernel.process_hooks {
                            if let Some(won) = hooks.try_claim_epoll_exclusive(ino) {
                                return won;
                            }
                        }
                    }
                    kernel.fs.claim_epoll_exclusive(fd, seq)
                },
            );
            (n, None, et)
        } else {
            let (vec, et) = ep.scan_ready_with_exclusive(
                max_ev,
                |fd| {
                    kernel
                        .fs
                        .poll_fd_readiness_with_seq(fd, kernel.tid)
                        .map(|(m, seq, dl)| (poll_to_epoll(m), seq, dl))
                },
                |fd, seq| {
                    if let Some(ino) = kernel.fs.pipe_ino(fd) {
                        if let Some(ref hooks) = kernel.process_hooks {
                            if let Some(won) = hooks.try_claim_epoll_exclusive(ino) {
                                return won;
                            }
                        }
                    }
                    kernel.fs.claim_epoll_exclusive(fd, seq)
                },
            );
            (vec.len(), Some(vec), et)
        };

        if ready_len > 0 {
            let ready_slice: &[(u32, u64)] = match &heap_ready {
                Some(v) => v.as_slice(),
                None => &stack_events[..ready_len],
            };
            let ev_sz = LinuxEpollEvent::size_for_arch(kernel.config.guest_arch);
            for (i, (ev_mask, data)) in ready_slice.iter().enumerate() {
                let ev = LinuxEpollEvent {
                    events: *ev_mask,
                    data: *data,
                };
                let Some(addr) = events_addr.checked_add((i as u64) * (ev_sz as u64)) else {
                    return errno::neg(EFAULT);
                };
                let mut raw = [0u8; 16];
                let n = ev.encode_for_arch(kernel.config.guest_arch, &mut raw);
                if mem.write_bytes(addr, &raw[..n]).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            return ready_len as i64;
        }
        if kernel.futex.is_exiting() || kernel.is_timed_out() {
            return errno::neg(EINTR);
        }
        if kernel
            .signals
            .has_unblocked_pending(kernel.tid, effective_sigmask)
        {
            if sigmask_addr != 0 {
                kernel.temp_sigmask_override = Some(effective_sigmask);
            }
            return errno::neg(EINTR);
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return 0;
            }
        }
        let now = Instant::now();
        let poll_cap = now + Duration::from_millis(2);
        #[cfg(target_os = "macos")]
        let guard = Duration::from_millis(12);
        #[cfg(not(target_os = "macos"))]
        let guard = Duration::from_millis(8);
        let target_dl = match (deadline, earliest_timer) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(dl) = target_dl {
            if dl <= now + guard {
                bus.wait_until_precise(gen, dl);
            } else {
                let safe_cap = (dl - guard).min(poll_cap);
                bus.wait_until(gen, Some(safe_cap));
            }
        } else {
            bus.wait_until(gen, Some(poll_cap));
        }
    }
}

fn sys_inotify_init1<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>, flags: i32) -> i64 {
    match kernel.fs.inotify_init1(flags) {
        Ok(fd) => i64::from(fd),
        Err(e) => errno::neg(e),
    }
}

fn sys_inotify_add_watch<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    fd: i32,
    path_addr: u64,
    mask: u32,
) -> i64 {
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let snap = kernel.proc_snapshot_for_path(AT_FDCWD, &path);
    match kernel.fs.inotify_add_watch(fd, &path, mask, &snap) {
        Ok(wd) => i64::from(wd),
        Err(e) => errno::neg(e),
    }
}

fn sys_inotify_rm_watch<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    fd: i32,
    wd: i32,
) -> i64 {
    match kernel.fs.inotify_rm_watch(fd, wd) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_socketpair<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    domain: i32,
    ty: i32,
    protocol: i32,
    sv_addr: u64,
) -> i64 {
    let base_ty = ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
    let is_inet = domain == i32::from(hypercage_abi::syscall::AF_INET)
        || domain == i32::from(hypercage_abi::syscall::AF_INET6);
    if domain != i32::from(AF_UNIX) && !is_inet {
        return errno::neg(EAFNOSUPPORT);
    }
    if is_inet {
        // Linux AF_INET/AF_INET6 never implements socketpair(); validate type/proto
        // compatibility first (matching Linux inet_create errno order).
        return match base_ty {
            SOCK_STREAM => {
                if protocol == 0 || protocol == 6 /* IPPROTO_TCP */ {
                    errno::neg(hypercage_abi::errno::EOPNOTSUPP)
                } else {
                    errno::neg(hypercage_abi::errno::EPROTONOSUPPORT)
                }
            }
            SOCK_DGRAM => {
                if protocol == 0 || protocol == 17 /* IPPROTO_UDP */ {
                    errno::neg(hypercage_abi::errno::EOPNOTSUPP)
                } else {
                    errno::neg(hypercage_abi::errno::EPROTONOSUPPORT)
                }
            }
            3 /* SOCK_RAW */ => errno::neg(hypercage_abi::errno::EPROTONOSUPPORT),
            _ => errno::neg(EINVAL),
        };
    }
    let (is_dgram, is_seqpacket) = match base_ty {
        SOCK_STREAM => (false, false),
        SOCK_DGRAM => (true, false),
        SOCK_SEQPACKET => (false, true),
        _ => return errno::neg(EINVAL),
    };
    if protocol != 0 {
        return errno::neg(hypercage_abi::errno::EPROTONOSUPPORT);
    }
    if sv_addr == 0 {
        return errno::neg(EFAULT);
    }
    let nonblocking = (ty & SOCK_NONBLOCK) != 0;
    let cloexec = (ty & SOCK_CLOEXEC) != 0;
    let (fd0, fd1) = match kernel
        .fs
        .unix_socketpair_typed(is_dgram, is_seqpacket, nonblocking, cloexec)
    {
        Ok(pair) => pair,
        Err(e) => return errno::neg(e),
    };
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&fd0.to_le_bytes());
    out[4..8].copy_from_slice(&fd1.to_le_bytes());
    if mem.write_bytes(sv_addr, &out).is_err() {
        let _ = kernel.fs.close(fd0);
        let _ = kernel.fs.close(fd1);
        return errno::neg(EFAULT);
    }
    0
}

fn sys_prctl<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    args: [u64; 6],
) -> i64 {
    match args[0] {
        PR_SET_PDEATHSIG => {
            let sig = args[1];
            if sig > 64 {
                return errno::neg(EINVAL);
            }
            kernel.pdeathsig = sig as u32;
            0
        }
        PR_GET_PDEATHSIG => {
            if args[1] == 0 {
                return errno::neg(EFAULT);
            }
            if mem.write_u32(args[1], kernel.pdeathsig).is_err() {
                errno::neg(EFAULT)
            } else {
                0
            }
        }
        PR_GET_DUMPABLE => i64::from(kernel.dumpable),
        PR_SET_DUMPABLE => {
            if args[1] > 1 {
                return errno::neg(EINVAL);
            }
            kernel.dumpable = args[1] as u8;
            0
        }
        PR_SET_NAME => {
            if args[1] == 0 {
                return errno::neg(EFAULT);
            }
            let mut raw = [0u8; 16];
            let mut len = 0usize;
            while len < 15 {
                let mut b = [0u8; 1];
                if mem.read_bytes(args[1] + len as u64, &mut b).is_err() {
                    return errno::neg(EFAULT);
                }
                if b[0] == 0 {
                    break;
                }
                raw[len] = b[0];
                len += 1;
            }
            kernel.comm = String::from_utf8_lossy(&raw[..len]).into_owned();
            0
        }
        PR_GET_NAME => {
            if args[1] == 0 {
                return errno::neg(EFAULT);
            }
            let mut out = [0u8; 16];
            let bytes = kernel.comm.as_bytes();
            let n = bytes.len().min(15);
            out[..n].copy_from_slice(&bytes[..n]);
            if mem.write_bytes(args[1], &out).is_err() {
                errno::neg(EFAULT)
            } else {
                0
            }
        }
        PR_SET_NO_NEW_PRIVS => {
            if args[1] != 1 || args[2] != 0 || args[3] != 0 || args[4] != 0 {
                return errno::neg(EINVAL);
            }
            if let Err(e) = kernel.ratchet.set_no_new_privs() {
                return errno::neg(e);
            }
            kernel.guest_no_new_privs = true;
            0
        }
        PR_GET_NO_NEW_PRIVS => {
            if args[1] != 0 || args[2] != 0 || args[3] != 0 || args[4] != 0 {
                return errno::neg(EINVAL);
            }
            let synced_seccomp = kernel.seccomp.mode_for(kernel.tid) != 0;
            i64::from(kernel.guest_no_new_privs || synced_seccomp)
        }
        PR_SET_CHILD_SUBREAPER => {
            kernel
                .child_subreaper
                .store(args[1] != 0, Ordering::Release);
            0
        }
        PR_GET_CHILD_SUBREAPER => {
            if args[1] == 0 {
                return errno::neg(EFAULT);
            }
            let val = u32::from(kernel.child_subreaper.load(Ordering::Acquire));
            if mem.write_u32(args[1], val).is_err() {
                errno::neg(EFAULT)
            } else {
                0
            }
        }
        PR_CAPBSET_READ => {
            let cap = args[1];
            if cap > u64::from(CAP_LAST_CAP) {
                errno::neg(EINVAL)
            } else {
                i64::from((kernel.cap_bounding & (1u64 << cap)) != 0)
            }
        }
        PR_CAPBSET_DROP => {
            let cap = args[1];
            if cap > u64::from(CAP_LAST_CAP) {
                return errno::neg(EINVAL);
            }
            // Linux requires CAP_SETPCAP (bit 8) to drop bounding capabilities.
            if (kernel.cap_effective & (1u64 << CAP_SETPCAP)) == 0 {
                return errno::neg(EPERM);
            }
            if let Err(e) = kernel.ratchet.drop_capabilities(
                kernel.cap_effective,
                kernel.cap_permitted,
                kernel.cap_inheritable,
                &[cap as u32],
            ) {
                return errno::neg(e);
            }
            kernel.cap_bounding &= !(1u64 << cap);
            0
        }
        PR_SET_TIMERSLACK => {
            let slack = if args[1] == 0 {
                kernel.default_timer_slack_ns.load(Ordering::Acquire)
            } else {
                args[1]
            };
            kernel.timer_slack_ns.store(slack, Ordering::Release);
            0
        }
        PR_GET_TIMERSLACK => kernel.timer_slack_ns.load(Ordering::Acquire) as i64,
        PR_SET_TSC => {
            if args[1] != 1 && args[1] != 2 {
                return errno::neg(EINVAL);
            }
            kernel.tsc_mode.store(args[1] as u32, Ordering::Release);
            0
        }
        PR_GET_TSC => {
            if args[1] == 0 {
                return errno::neg(EFAULT);
            }
            if mem
                .write_u32(args[1], kernel.tsc_mode.load(Ordering::Acquire))
                .is_err()
            {
                errno::neg(EFAULT)
            } else {
                0
            }
        }
        PR_GET_SECUREBITS => i64::from(kernel.securebits),
        PR_SET_SECUREBITS => {
            if (kernel.cap_effective & (1u64 << CAP_SETPCAP)) == 0 {
                return errno::neg(EPERM);
            }
            kernel.securebits = args[1] as u32;
            0
        }
        PR_CAP_AMBIENT => {
            let sub = args[1];
            let cap = args[2];
            if args[3] != 0 || args[4] != 0 {
                return errno::neg(EINVAL);
            }
            match sub {
                PR_CAP_AMBIENT_IS_SET => {
                    if cap > u64::from(CAP_LAST_CAP) {
                        errno::neg(EINVAL)
                    } else {
                        i64::from((kernel.cap_ambient & (1u64 << cap)) != 0)
                    }
                }
                PR_CAP_AMBIENT_RAISE => {
                    if cap > u64::from(CAP_LAST_CAP) {
                        return errno::neg(EINVAL);
                    }
                    const SECBIT_NO_CAP_AMBIENT_RAISE: u32 = 1 << 4;
                    let bit = 1u64 << cap;
                    if (kernel.securebits & SECBIT_NO_CAP_AMBIENT_RAISE) != 0
                        || (kernel.cap_permitted & bit) == 0
                        || (kernel.cap_inheritable & bit) == 0
                    {
                        errno::neg(EPERM)
                    } else {
                        kernel.cap_ambient |= bit;
                        0
                    }
                }
                PR_CAP_AMBIENT_LOWER => {
                    if cap > u64::from(CAP_LAST_CAP) {
                        errno::neg(EINVAL)
                    } else {
                        kernel.cap_ambient &= !(1u64 << cap);
                        0
                    }
                }
                PR_CAP_AMBIENT_CLEAR_ALL => {
                    if cap != 0 {
                        errno::neg(EINVAL)
                    } else {
                        kernel.cap_ambient = 0;
                        0
                    }
                }
                _ => errno::neg(EINVAL),
            }
        }
        PR_GET_SECCOMP => i64::from(
            kernel
                .seccomp
                .mode_for(kernel.tid)
                .max(kernel.guest_seccomp_mode),
        ),
        PR_SET_SECCOMP => {
            if args[1] == SECCOMP_MODE_STRICT {
                sys_seccomp(kernel, mem, SECCOMP_SET_MODE_STRICT, 0, 0)
            } else if args[1] == SECCOMP_MODE_FILTER {
                sys_seccomp(kernel, mem, SECCOMP_SET_MODE_FILTER, 0, args[2])
            } else {
                errno::neg(EINVAL)
            }
        }
        PR_SET_VMA => {
            if args[1] != PR_SET_VMA_ANON_NAME {
                return errno::neg(EINVAL);
            }
            let addr = args[2];
            let len = args[3];
            let name_ptr = args[4];
            if (addr & 0xFFF) != 0 {
                return errno::neg(EINVAL);
            }
            if len == 0 {
                return 0;
            }
            if addr.checked_add(len).is_none() {
                return errno::neg(ENOMEM);
            }
            if name_ptr != 0 {
                match mem.read_cstr(name_ptr, 256) {
                    Ok(name) => {
                        // Linux rejects VMA names containing control characters or `\`, `` ` ``, `$`, `[`, `]`.
                        if name.len() > 80
                            || name.bytes().any(|b| {
                                !(0x20..0x7F).contains(&b)
                                    || matches!(b, b'\\' | b'`' | b'$' | b'[' | b']')
                            })
                        {
                            return errno::neg(EINVAL);
                        }
                    }
                    Err(MemoryError::StringTooLong) => return errno::neg(EINVAL),
                    Err(_) => return errno::neg(EFAULT),
                }
            }
            0
        }
        0x5961_6d61 /* PR_SET_PTRACER */ => 0,
        _ => errno::neg(EINVAL),
    }
}

fn sys_capget<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    hdr_addr: u64,
    data_addr: u64,
) -> i64 {
    if hdr_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mut raw_hdr = [0u8; CapUserHeader::SIZE];
    if mem.read_bytes(hdr_addr, &mut raw_hdr).is_err() {
        return errno::neg(EFAULT);
    }
    let mut hdr = CapUserHeader::from_bytes(&raw_hdr);
    let words = match hdr.version {
        LINUX_CAPABILITY_VERSION_1 => 1usize,
        LINUX_CAPABILITY_VERSION_2 | LINUX_CAPABILITY_VERSION_3 => 2usize,
        _ => {
            hdr.version = LINUX_CAPABILITY_VERSION_3;
            if mem.write_bytes(hdr_addr, &hdr.to_bytes()).is_err() {
                return errno::neg(EFAULT);
            }
            return if data_addr == 0 { 0 } else { errno::neg(EINVAL) };
        }
    };
    if data_addr == 0 {
        return 0;
    }
    if hdr.pid < 0 {
        return errno::neg(EINVAL);
    }
    if hdr.pid != 0
        && hdr.pid != kernel.config.pid as i32
        && hdr.pid != kernel.tid as i32
        && !kernel.known_children.lock().unwrap().contains_key(&hdr.pid)
        && !kernel.signals.has_thread(hdr.pid as u32)
    {
        return errno::neg(ESRCH);
    }
    let d0 = CapUserData {
        effective: kernel.cap_effective as u32,
        permitted: kernel.cap_permitted as u32,
        inheritable: kernel.cap_inheritable as u32,
    };
    if mem.write_bytes(data_addr, &d0.to_bytes()).is_err() {
        return errno::neg(EFAULT);
    }
    if words == 2 {
        let d1 = CapUserData {
            effective: (kernel.cap_effective >> 32) as u32,
            permitted: (kernel.cap_permitted >> 32) as u32,
            inheritable: (kernel.cap_inheritable >> 32) as u32,
        };
        if mem
            .write_bytes(data_addr + CapUserData::SIZE as u64, &d1.to_bytes())
            .is_err()
        {
            return errno::neg(EFAULT);
        }
    }
    0
}

fn sys_capset<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    hdr_addr: u64,
    data_addr: u64,
) -> i64 {
    if hdr_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mut raw_hdr = [0u8; CapUserHeader::SIZE];
    if mem.read_bytes(hdr_addr, &mut raw_hdr).is_err() {
        return errno::neg(EFAULT);
    }
    let mut hdr = CapUserHeader::from_bytes(&raw_hdr);
    let words = match hdr.version {
        LINUX_CAPABILITY_VERSION_1 => 1usize,
        LINUX_CAPABILITY_VERSION_2 | LINUX_CAPABILITY_VERSION_3 => 2usize,
        _ => {
            hdr.version = LINUX_CAPABILITY_VERSION_3;
            let _ = mem.write_bytes(hdr_addr, &hdr.to_bytes());
            return errno::neg(EINVAL);
        }
    };
    if hdr.pid != 0 && hdr.pid != kernel.tid as i32 && hdr.pid != kernel.config.pid as i32 {
        return errno::neg(EPERM);
    }
    if data_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mut raw0 = [0u8; CapUserData::SIZE];
    if mem.read_bytes(data_addr, &mut raw0).is_err() {
        return errno::neg(EFAULT);
    }
    let d0 = CapUserData::from_bytes(&raw0);
    let d1 = if words == 2 {
        let mut raw1 = [0u8; CapUserData::SIZE];
        if mem
            .read_bytes(data_addr + CapUserData::SIZE as u64, &mut raw1)
            .is_err()
        {
            return errno::neg(EFAULT);
        }
        CapUserData::from_bytes(&raw1)
    } else {
        CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }
    };
    let req_eff = u64::from(d0.effective) | (u64::from(d1.effective) << 32);
    let req_prm = u64::from(d0.permitted) | (u64::from(d1.permitted) << 32);
    let req_inh = u64::from(d0.inheritable) | (u64::from(d1.inheritable) << 32);

    // Reject attempts to raise privileges beyond current permitted/inheritable masks.
    if (req_prm & !kernel.cap_permitted) != 0 || (req_eff & !req_prm) != 0 {
        return errno::neg(EPERM);
    }
    let allowed_inh = if (kernel.cap_effective & (1u64 << CAP_SETPCAP)) != 0 {
        kernel.cap_inheritable | kernel.cap_permitted | kernel.cap_bounding
    } else {
        kernel.cap_inheritable | kernel.cap_permitted
    };
    if (req_inh & !allowed_inh) != 0 {
        return errno::neg(EPERM);
    }

    let new_prm = kernel.cap_permitted & req_prm;
    let new_eff = req_eff & new_prm;
    let new_inh = req_inh & (kernel.cap_inheritable | kernel.cap_permitted);

    if let Err(e) = kernel
        .ratchet
        .drop_capabilities(new_eff, new_prm, new_inh, &[])
    {
        return errno::neg(e);
    }
    kernel.cap_effective = new_eff;
    kernel.cap_permitted = new_prm;
    kernel.cap_inheritable = new_inh;
    kernel.cap_ambient &= new_prm & new_inh;
    kernel.fs.sync_cap_effective(new_eff);
    0
}

fn sys_landlock_create_ruleset<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    attr_addr: u64,
    size: usize,
    flags: u32,
) -> i64 {
    let valid_flags = LANDLOCK_CREATE_RULESET_VERSION | LANDLOCK_CREATE_RULESET_ERRATA;
    if (flags & !valid_flags) != 0 {
        return errno::neg(EINVAL);
    }
    if (flags & LANDLOCK_CREATE_RULESET_VERSION) != 0 {
        if flags != LANDLOCK_CREATE_RULESET_VERSION || attr_addr != 0 || size != 0 {
            return errno::neg(EINVAL);
        }
        return 6; // Report Landlock ABI v6 support (FS + Net + Scope).
    }
    if (flags & LANDLOCK_CREATE_RULESET_ERRATA) != 0 {
        if flags != LANDLOCK_CREATE_RULESET_ERRATA || attr_addr != 0 || size != 0 {
            return errno::neg(EINVAL);
        }
        return 0;
    }
    if size < LandlockRulesetAttr::MIN_SIZE {
        return errno::neg(EINVAL);
    }
    if size > 4096 {
        return errno::neg(E2BIG);
    }
    if attr_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mut buf = vec![0u8; size];
    if mem.read_bytes(attr_addr, &mut buf).is_err() {
        return errno::neg(EFAULT);
    }
    let attr = match LandlockRulesetAttr::from_user_slice_abi_v6(&buf) {
        Ok(a) => a,
        Err(e) => return errno::neg(e),
    };
    match kernel.fs.create_landlock_ruleset_v6(
        attr.handled_access_fs,
        attr.handled_access_net,
        attr.scoped,
    ) {
        Ok(fd) => i64::from(fd),
        Err(e) => errno::neg(e),
    }
}

fn sys_landlock_add_rule<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    ruleset_fd: i32,
    rule_type: u32,
    rule_attr_addr: u64,
    flags: u32,
) -> i64 {
    if flags != 0 {
        return errno::neg(EINVAL);
    }
    // Match Linux `sys_landlock_add_rule` validation order: validate `ruleset_fd`
    // (`EBADF`/`EBADFD`) before checking `rule_type` (`EINVAL`) (`landlock02`).
    if let Err(e) = kernel.fs.check_landlock_ruleset_fd(ruleset_fd) {
        return errno::neg(e);
    }
    match rule_type {
        LANDLOCK_RULE_PATH_BENEATH => {
            if rule_attr_addr == 0 {
                return errno::neg(EFAULT);
            }
            let mut raw = [0u8; LandlockPathBeneathAttr::SIZE];
            if mem.read_bytes(rule_attr_addr, &mut raw).is_err() {
                return errno::neg(EFAULT);
            }
            let attr = LandlockPathBeneathAttr::from_bytes(&raw);
            match kernel
                .fs
                .add_landlock_path_rule(ruleset_fd, attr.parent_fd, attr.allowed_access)
            {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        LANDLOCK_RULE_NET_PORT => {
            if rule_attr_addr == 0 {
                return errno::neg(EFAULT);
            }
            let mut raw = [0u8; LandlockNetPortAttr::SIZE];
            if mem.read_bytes(rule_attr_addr, &mut raw).is_err() {
                return errno::neg(EFAULT);
            }
            let attr = LandlockNetPortAttr::from_bytes(&raw);
            match kernel
                .fs
                .add_landlock_net_port_rule(ruleset_fd, attr.port, attr.allowed_access)
            {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        _ => errno::neg(EINVAL),
    }
}

fn sys_landlock_restrict_self<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    ruleset_fd: i32,
    flags: u32,
) -> i64 {
    if flags != 0 {
        return errno::neg(EINVAL);
    }
    if !kernel.guest_no_new_privs
        && kernel.seccomp.mode_for(kernel.tid) == 0
        && (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0
    {
        return errno::neg(EPERM);
    }
    let (handled_fs, handled_net, _scoped, has_net_rules, host_rules) =
        match kernel.fs.enforce_landlock_ruleset_v6(ruleset_fd) {
            Ok(v) => v,
            Err(e) => return errno::neg(e),
        };
    // Co-permission dropping: mirror Landlock filesystem restriction onto outer host VMM.
    if handled_fs != 0 {
        if let Err(e) = kernel.ratchet.restrict_filesystem(&host_rules, handled_fs) {
            return errno::neg(e);
        }
    }
    // Monotonically tighten virtual network firewall when guest restricts network via Landlock
    // with zero port allow-rules (complete network denial). When explicit port rules are present,
    // `EnforcedLandlockDomain::permits_net` enforces the exact TCP port allowlist in-VMM.
    if handled_net != 0 && !has_net_rules {
        if let Some(net) = kernel.fs.virt_net() {
            net.tighten_deny_all_host_egress();
        }
        if let Err(e) = kernel
            .ratchet
            .tighten_seccomp(OuterSeccompTightening::DenyNetwork)
        {
            return errno::neg(e);
        }
    }
    0
}

fn sys_userfaultfd<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>, flags: u32) -> i64 {
    let valid_flags = (O_CLOEXEC as u32) | (hypercage_abi::syscall::O_NONBLOCK as u32) | UFFD_USER_MODE_ONLY;
    if (flags & !valid_flags) != 0 {
        return errno::neg(EINVAL);
    }
    let cloexec = (flags & (O_CLOEXEC as u32)) != 0;
    let nonblock = (flags & (hypercage_abi::syscall::O_NONBLOCK as u32)) != 0;
    match kernel.fs.create_userfaultfd(cloexec, nonblock) {
        Ok(fd) => i64::from(fd),
        Err(e) => errno::neg(e),
    }
}

fn try_userfaultfd_ioctl<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    req: u64,
    arg: u64,
) -> Option<i64> {
    let uffd = kernel.fs.userfaultfd_get(fd)?;
    let req32 = req as u32;
    if arg == 0 {
        return Some(errno::neg(EFAULT));
    }
    match req32 {
        UFFDIO_API => {
            let mut raw = [0u8; 24];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let api = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let features = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            match uffd.ioctl_api(api, features) {
                Ok((out_features, out_ioctls)) => {
                    raw[8..16].copy_from_slice(&out_features.to_le_bytes());
                    raw[16..24].copy_from_slice(&out_ioctls.to_le_bytes());
                    if mem.write_bytes(arg, &raw).is_err() {
                        return Some(errno::neg(EFAULT));
                    }
                    Some(0)
                }
                Err(e) => Some(errno::neg(e)),
            }
        }
        UFFDIO_REGISTER => {
            if !uffd.is_api_initialized() {
                return Some(errno::neg(EINVAL));
            }
            let mut raw = [0u8; 32];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let start = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let mode = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            match kernel.vma.uffd_register(mem, uffd, start, len, mode) {
                Ok(ioctls) => {
                    raw[24..32].copy_from_slice(&ioctls.to_le_bytes());
                    if mem.write_bytes(arg, &raw).is_err() {
                        return Some(errno::neg(EFAULT));
                    }
                    Some(0)
                }
                Err(e) => Some(errno::neg(e)),
            }
        }
        UFFDIO_UNREGISTER => {
            if !uffd.is_api_initialized() {
                return Some(errno::neg(EINVAL));
            }
            let mut raw = [0u8; 16];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let start = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            match kernel.vma.uffd_unregister(mem, &uffd, start, len) {
                Ok(()) => Some(0),
                Err(e) => Some(errno::neg(e)),
            }
        }
        UFFDIO_WAKE => {
            if !uffd.is_api_initialized() {
                return Some(errno::neg(EINVAL));
            }
            let mut raw = [0u8; 16];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let start = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            if (start & 0xFFF) != 0 || len == 0 || (len & 0xFFF) != 0 {
                return Some(errno::neg(EINVAL));
            }
            let Some(end) = start.checked_add(len) else {
                return Some(errno::neg(EINVAL));
            };
            uffd.wake_range(start, end, false);
            Some(0)
        }
        UFFDIO_COPY => {
            if !uffd.is_api_initialized() {
                return Some(errno::neg(EINVAL));
            }
            let mut raw = [0u8; 40];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let dst = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let src = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let len = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            let mode = u64::from_le_bytes(raw[24..32].try_into().unwrap());
            match kernel.vma.uffd_copy(mem, &uffd, dst, src, len, mode) {
                Ok(copied) => {
                    raw[32..40].copy_from_slice(&copied.to_le_bytes());
                    if mem.write_bytes(arg, &raw).is_err() {
                        return Some(errno::neg(EFAULT));
                    }
                    Some(0)
                }
                Err(e) => {
                    let neg_e = -(e as i64);
                    raw[32..40].copy_from_slice(&neg_e.to_le_bytes());
                    let _ = mem.write_bytes(arg, &raw);
                    Some(errno::neg(e))
                }
            }
        }
        UFFDIO_ZEROPAGE => {
            if !uffd.is_api_initialized() {
                return Some(errno::neg(EINVAL));
            }
            let mut raw = [0u8; 32];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let start = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let mode = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            match kernel.vma.uffd_zeropage(mem, &uffd, start, len, mode) {
                Ok(zeroed) => {
                    raw[24..32].copy_from_slice(&zeroed.to_le_bytes());
                    if mem.write_bytes(arg, &raw).is_err() {
                        return Some(errno::neg(EFAULT));
                    }
                    Some(0)
                }
                Err(e) => {
                    let neg_e = -(e as i64);
                    raw[24..32].copy_from_slice(&neg_e.to_le_bytes());
                    let _ = mem.write_bytes(arg, &raw);
                    Some(errno::neg(e))
                }
            }
        }
        UFFDIO_MOVE => {
            if !uffd.is_api_initialized() {
                return Some(errno::neg(EINVAL));
            }
            let mut raw = [0u8; 40];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let dst = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let src = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let len = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            let mode = u64::from_le_bytes(raw[24..32].try_into().unwrap());
            match kernel.vma.uffd_move(mem, &uffd, dst, src, len, mode) {
                Ok(moved) => {
                    raw[32..40].copy_from_slice(&moved.to_le_bytes());
                    if mem.write_bytes(arg, &raw).is_err() {
                        return Some(errno::neg(EFAULT));
                    }
                    Some(0)
                }
                Err(e) => {
                    let neg_e = -(e as i64);
                    raw[32..40].copy_from_slice(&neg_e.to_le_bytes());
                    let _ = mem.write_bytes(arg, &raw);
                    Some(errno::neg(e))
                }
            }
        }
        UFFDIO_WRITEPROTECT => {
            if !uffd.is_api_initialized() {
                return Some(errno::neg(EINVAL));
            }
            let mut raw = [0u8; 24];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let start = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let mode = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            match kernel.vma.uffd_writeprotect(mem, &uffd, start, len, mode) {
                Ok(()) => Some(0),
                Err(e) => Some(errno::neg(e)),
            }
        }
        UFFDIO_CONTINUE => {
            if !uffd.is_api_initialized() {
                return Some(errno::neg(EINVAL));
            }
            let mut raw = [0u8; 32];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let start = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let mode = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            match kernel.vma.uffd_continue(mem, &uffd, start, len, mode) {
                Ok(mapped) => {
                    raw[24..32].copy_from_slice(&mapped.to_le_bytes());
                    if mem.write_bytes(arg, &raw).is_err() {
                        return Some(errno::neg(EFAULT));
                    }
                    Some(0)
                }
                Err(e) => {
                    let neg_e = -(e as i64);
                    raw[24..32].copy_from_slice(&neg_e.to_le_bytes());
                    let _ = mem.write_bytes(arg, &raw);
                    Some(errno::neg(e))
                }
            }
        }
        UFFDIO_POISON => {
            if !uffd.is_api_initialized() {
                return Some(errno::neg(EINVAL));
            }
            let mut raw = [0u8; 32];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let start = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let mode = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            match kernel.vma.uffd_poison(mem, &uffd, start, len, mode) {
                Ok(updated) => {
                    raw[24..32].copy_from_slice(&updated.to_le_bytes());
                    if mem.write_bytes(arg, &raw).is_err() {
                        return Some(errno::neg(EFAULT));
                    }
                    Some(0)
                }
                Err(e) => {
                    let neg_e = -(e as i64);
                    raw[24..32].copy_from_slice(&neg_e.to_le_bytes());
                    let _ = mem.write_bytes(arg, &raw);
                    Some(errno::neg(e))
                }
            }
        }
        _ => Some(errno::neg(ENOTTY)),
    }
}

fn sys_seccomp<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    op: u64,
    flags: u64,
    args_ptr: u64,
) -> i64 {
    match op {
        SECCOMP_GET_ACTION_AVAIL => {
            if flags != 0 {
                return errno::neg(EINVAL);
            }
            let Ok(action) = mem.read_u32(args_ptr) else {
                return errno::neg(EFAULT);
            };
            if crate::seccomp::is_action_available(action) {
                0
            } else {
                errno::neg(hypercage_abi::errno::EOPNOTSUPP)
            }
        }
        SECCOMP_SET_MODE_STRICT => {
            if flags != 0 || args_ptr != 0 {
                return errno::neg(EINVAL);
            }
            if let Err(e) = kernel
                .ratchet
                .tighten_seccomp(OuterSeccompTightening::StrictComputeOnly)
            {
                return errno::neg(e);
            }
            if let Some(net) = kernel.fs.virt_net() {
                net.tighten_deny_all();
            }
            kernel.guest_no_new_privs = true;
            kernel.guest_seccomp_mode = SECCOMP_MODE_STRICT as u32;
            kernel.guest_seccomp_filters += 1;
            kernel.seccomp.set_strict(kernel.tid);
            0
        }
        SECCOMP_SET_MODE_FILTER => {
            let allowed_flags = SECCOMP_FILTER_FLAG_TSYNC
                | SECCOMP_FILTER_FLAG_LOG
                | SECCOMP_FILTER_FLAG_SPEC_ALLOW
                | SECCOMP_FILTER_FLAG_TSYNC_ESRCH;
            if (flags & !allowed_flags) != 0 {
                return errno::neg(EINVAL);
            }
            if args_ptr == 0 {
                return errno::neg(EFAULT);
            }
            // Validate guest `struct sock_fprog` readability and classic-BPF program
            // before checking `no_new_privs` (matches Linux / LTP `prctl02` and Chromium
            // `SupportsSeccompSandbox()` / `SupportsSeccompThreadSync()` NULL probes).
            let parsed_prog = match crate::seccomp::GuestSeccompProgram::read_from_guest(mem, args_ptr)
            {
                Ok(p) => Some(Arc::new(p)),
                Err(e) => return errno::neg(e),
            };
            let has_nnp =
                kernel.guest_no_new_privs || kernel.seccomp.mode_for(kernel.tid) != 0;
            if !has_nnp
                && (kernel.cap_effective & (1u64 << hypercage_abi::syscall::CAP_SYS_ADMIN)) == 0
            {
                return errno::neg(EACCES);
            }
            let tsync = (flags & SECCOMP_FILTER_FLAG_TSYNC) != 0;
            let tsync_esrch = (flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH) != 0;
            if let Err(divergent_tid) = kernel.seccomp.push_filter(kernel.tid, parsed_prog, tsync) {
                if divergent_tid == 0 {
                    return errno::neg(ENOMEM);
                }
                return if tsync_esrch {
                    errno::neg(ESRCH)
                } else {
                    i64::from(divergent_tid)
                };
            }
            // Mirror privilege reduction onto outer host VMM by blocking network and exec.
            if let Err(e) = kernel
                .ratchet
                .tighten_seccomp(OuterSeccompTightening::DenyNetwork)
            {
                return errno::neg(e);
            }
            if let Err(e) = kernel
                .ratchet
                .tighten_seccomp(OuterSeccompTightening::DenyExec)
            {
                return errno::neg(e);
            }
            // Irrevocably tighten virtual network firewall to deny external host egress!
            if let Some(net) = kernel.fs.virt_net() {
                net.tighten_deny_all_host_egress();
            }
            kernel.guest_seccomp_mode = SECCOMP_MODE_FILTER as u32;
            kernel.guest_seccomp_filters = kernel
                .seccomp
                .filter_count_for(kernel.tid)
                .max(kernel.guest_seccomp_filters + 1);
            0
        }
        _ => errno::neg(EINVAL),
    }
}

fn sys_set_uts_field<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    name_addr: u64,
    len: u64,
    is_hostname: bool,
) -> i64 {
    let allowed = (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) != 0
        || kernel.in_user_ns.load(Ordering::Acquire);
    if !allowed {
        return errno::neg(EPERM);
    }
    if len > 64 {
        return errno::neg(EINVAL);
    }
    let mut buf = vec![0u8; len as usize];
    if len > 0 && mem.read_bytes(name_addr, &mut buf).is_err() {
        return errno::neg(EFAULT);
    }
    let s = String::from_utf8_lossy(&buf).into_owned();
    if is_hostname {
        *kernel.uts_nodename.lock().unwrap() = s;
    } else {
        kernel.fs.set_virtual_domainname(&s);
        *kernel.uts_domainname.lock().unwrap() = s;
    }
    0
}

fn sys_unshare<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>, flags: u64) -> i64 {
    let valid = CLONE_NEWTIME
        | CLONE_FS
        | CLONE_FILES
        | CLONE_NEWNS
        | CLONE_SYSVSEM
        | CLONE_NEWCGROUP
        | CLONE_NEWUTS
        | CLONE_NEWIPC
        | CLONE_NEWUSER
        | CLONE_NEWPID
        | CLONE_NEWNET;
    if (flags & !valid) != 0 {
        return errno::neg(EINVAL);
    }
    if flags == 0 {
        return 0;
    }
    let creates_user_ns = (flags & CLONE_NEWUSER) != 0;
    let needs_cap = (flags
        & (CLONE_NEWNS
            | CLONE_NEWUTS
            | CLONE_NEWIPC
            | CLONE_NEWPID
            | CLONE_NEWNET
            | CLONE_NEWCGROUP
            | CLONE_NEWTIME))
        != 0;
    if needs_cap
        && !creates_user_ns
        && !kernel.in_user_ns.load(Ordering::Acquire)
        && (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0
    {
        return errno::neg(EPERM);
    }
    if (flags & CLONE_FILES) != 0 {
        let nr_open = kernel.fs.sysctl_nr_open();
        let max_fd = kernel.fs.max_open_fd();
        if (max_fd >= 0 && (max_fd as u64) >= nr_open)
            || kernel.fs.open_fd_count() as u64 >= nr_open
        {
            return errno::neg(hypercage_abi::errno::EMFILE);
        }
        if let Some(ref hooks) = kernel.process_hooks {
            hooks.on_clone_files_unshare();
        }
    }
    if (flags & CLONE_NEWTIME) != 0 {
        kernel.vtime.lock().unwrap().unshare_newtime();
    }
    if creates_user_ns {
        // Creating a user namespace grants virtual container namespace capabilities inside
        // the guest sandbox while keeping outer host VMM capabilities/Landlock/seccomp strictly dropped!
        kernel.in_user_ns.store(true, Ordering::Release);
        kernel
            .user_ns
            .lock()
            .unwrap()
            .enter_user_ns_with_parent_caps(kernel.cap_effective);
        let full_caps = (1u64 << (CAP_LAST_CAP + 1)) - 1;
        kernel.cap_effective = full_caps;
        kernel.cap_permitted = full_caps;
        kernel.cap_bounding = full_caps;
        kernel.cap_inheritable = 0;
        kernel.cap_ambient = 0;
    }
    if (flags & CLONE_NEWPID) != 0 {
        kernel.pid_ns_for_children.store(true, Ordering::Release);
    }
    if (flags & CLONE_NEWIPC) != 0 {
        kernel.sysvipc = Arc::new(crate::sysvipc::SysvIpcState::new());
        kernel.fs.set_sysvipc(Arc::clone(&kernel.sysvipc));
    }
    if (flags & CLONE_NEWNET) != 0 {
        kernel.fs.reset_netns_sysctls();
        if kernel.fs.virt_net().is_some() {
            kernel.fs.set_virt_net(crate::VirtNetContext::default_isolated());
        }
    }
    0
}

fn sys_pivot_root<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    new_root_addr: u64,
    put_old_addr: u64,
) -> i64 {
    if (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0 {
        return errno::neg(EPERM);
    }
    let Ok(new_root) = mem.read_cstr(new_root_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let Ok(put_old) = mem.read_cstr(put_old_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    match kernel.fs.pivot_root(&new_root, &put_old) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn has_mount_api_priv<R: PrivilegeRatchet>(kernel: &GuestKernel<R>) -> bool {
    let container_root =
        kernel.config.allow_container_bpf_keyring && kernel.user_ns.lock().unwrap().euid == 0;
    (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) != 0 || container_root
}

fn sys_fsopen<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    fsname_addr: u64,
    flags: u32,
) -> i64 {
    if !has_mount_api_priv(kernel) {
        return errno::neg(EPERM);
    }
    if fsname_addr == 0 {
        return errno::neg(EFAULT);
    }
    let Ok(fsname) = mem.read_cstr(fsname_addr, 256) else {
        return errno::neg(EFAULT);
    };
    match kernel.fs.fsopen(&fsname, flags) {
        Ok(fd) => i64::from(fd),
        Err(e) => errno::neg(e),
    }
}

fn sys_fspick<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    dfd: i32,
    path_addr: u64,
    flags: u32,
) -> i64 {
    if !has_mount_api_priv(kernel) {
        return errno::neg(EPERM);
    }
    if path_addr == 0 {
        return errno::neg(EFAULT);
    }
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let snap = kernel.proc_snapshot();
    match kernel.fs.fspick(dfd, &path, flags, &snap) {
        Ok(fd) => i64::from(fd),
        Err(e) => errno::neg(e),
    }
}

fn sys_fsconfig<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    fs_fd: i32,
    cmd: u32,
    key_addr: u64,
    value_addr: u64,
    aux: i32,
) -> i64 {
    if !has_mount_api_priv(kernel) {
        return errno::neg(EPERM);
    }
    let key = if key_addr == 0 {
        None
    } else {
        match mem.read_cstr(key_addr, 4096) {
            Ok(s) => Some(s),
            Err(_) => return errno::neg(EFAULT),
        }
    };
    let value: Option<Vec<u8>> = if value_addr == 0 {
        None
    } else if cmd == hypercage_abi::syscall::FSCONFIG_SET_BINARY {
        if aux <= 0 || aux > 1024 * 1024 {
            return errno::neg(EINVAL);
        }
        let mut buf = vec![0u8; aux as usize];
        if mem.read_bytes(value_addr, &mut buf).is_err() {
            return errno::neg(EFAULT);
        }
        Some(buf)
    } else {
        match mem.read_cstr(value_addr, 8192) {
            Ok(s) => Some(s.into_bytes()),
            Err(_) => return errno::neg(EFAULT),
        }
    };
    match kernel
        .fs
        .fsconfig(fs_fd, cmd, key.as_deref(), value.as_deref(), aux)
    {
        Ok(()) => {
            if cmd == hypercage_abi::syscall::FSCONFIG_CMD_RECONFIGURE {
                if let Some(ref hooks) = kernel.process_hooks {
                    hooks.on_mount_change();
                }
            }
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_fsmount<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    fs_fd: i32,
    flags: u32,
    attr_flags: u64,
) -> i64 {
    if !has_mount_api_priv(kernel) {
        return errno::neg(EPERM);
    }
    match kernel.fs.fsmount(fs_fd, flags, attr_flags) {
        Ok(fd) => i64::from(fd),
        Err(e) => errno::neg(e),
    }
}

fn sys_open_tree<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    dfd: i32,
    path_addr: u64,
    flags: u32,
) -> i64 {
    if (flags & hypercage_abi::syscall::OPEN_TREE_CLONE) != 0 && !has_mount_api_priv(kernel) {
        return errno::neg(EPERM);
    }
    if path_addr == 0 {
        return errno::neg(EFAULT);
    }
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let snap = kernel.proc_snapshot();
    match kernel.fs.open_tree(dfd, &path, flags, &snap) {
        Ok(fd) => i64::from(fd),
        Err(e) => errno::neg(e),
    }
}

fn sys_move_mount<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    from_dfd: i32,
    from_path_addr: u64,
    to_dfd: i32,
    to_path_addr: u64,
    flags: u32,
) -> i64 {
    if !has_mount_api_priv(kernel) {
        return errno::neg(EPERM);
    }
    if from_path_addr == 0 || to_path_addr == 0 {
        return errno::neg(EFAULT);
    }
    let Ok(from_path) = mem.read_cstr(from_path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let Ok(to_path) = mem.read_cstr(to_path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let snap = kernel.proc_snapshot();
    match kernel
        .fs
        .move_mount(from_dfd, &from_path, to_dfd, &to_path, flags, &snap)
    {
        Ok(()) => {
            if let Some(ref hooks) = kernel.process_hooks {
                hooks.on_mount_change();
            }
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_mount_setattr<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    dfd: i32,
    path_addr: u64,
    flags: u32,
    uattr_addr: u64,
    size: u64,
) -> i64 {
    if !has_mount_api_priv(kernel) {
        return errno::neg(EPERM);
    }
    const MOUNT_ATTR_SIZE_VER0: u64 = 32;
    if size < MOUNT_ATTR_SIZE_VER0 || size > 4096 {
        return errno::neg(EINVAL);
    }
    if path_addr == 0 || uattr_addr == 0 {
        return errno::neg(EFAULT);
    }
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let mut raw = [0u8; 32];
    if mem.read_bytes(uattr_addr, &mut raw).is_err() {
        return errno::neg(EFAULT);
    }
    if size > MOUNT_ATTR_SIZE_VER0 {
        let mut tail = vec![0u8; (size - MOUNT_ATTR_SIZE_VER0) as usize];
        if mem
            .read_bytes(uattr_addr + MOUNT_ATTR_SIZE_VER0, &mut tail)
            .is_err()
        {
            return errno::neg(EFAULT);
        }
        if tail.iter().any(|&b| b != 0) {
            return errno::neg(E2BIG);
        }
    }
    let attr_set = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let attr_clr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let propagation = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    let userns_fd = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    let snap = kernel.proc_snapshot();
    match kernel.fs.mount_setattr(
        dfd,
        &path,
        flags,
        attr_set,
        attr_clr,
        propagation,
        userns_fd,
        &snap,
    ) {
        Ok(()) => {
            if let Some(ref hooks) = kernel.process_hooks {
                hooks.on_mount_change();
            }
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_setns<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    nstype: i32,
) -> i64 {
    if !kernel.fs.is_valid_fd(fd) {
        return errno::neg(EBADF);
    }
    let Some((_other_pid, ns_name)) = kernel.fs.proc_ns_info(fd, kernel.config.pid) else {
        return errno::neg(EINVAL);
    };
    let fd_nstype: u64 = match ns_name.as_str() {
        "pid" => CLONE_NEWPID,
        "user" => CLONE_NEWUSER,
        "uts" => CLONE_NEWUTS,
        "mnt" => CLONE_NEWNS,
        "net" => CLONE_NEWNET,
        "ipc" => CLONE_NEWIPC,
        "cgroup" => CLONE_NEWCGROUP,
        "time" | "time_for_children" => CLONE_NEWTIME,
        _ => return errno::neg(EINVAL),
    };
    if nstype != 0 && (nstype as u64) != fd_nstype {
        return errno::neg(EINVAL);
    }
    if fd_nstype != CLONE_NEWUSER
        && !kernel.in_user_ns.load(Ordering::Acquire)
        && (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0
    {
        return errno::neg(EPERM);
    }
    if fd_nstype == CLONE_NEWUTS {
        if let Some((node, domain)) = kernel.fs.proc_ns_uts_snapshot(fd) {
            *kernel.uts_nodename.lock().unwrap() = node;
            *kernel.uts_domainname.lock().unwrap() = domain;
        }
    }
    if fd_nstype == CLONE_NEWIPC {
        if let Some(parent_ipc) = kernel.parent_sysvipc.clone() {
            kernel.sysvipc = parent_ipc;
            kernel.fs.set_sysvipc(Arc::clone(&kernel.sysvipc));
        }
        if let Some(ref hooks) = kernel.process_hooks {
            let _ = hooks.on_setns_ipc(&kernel.sysvipc);
        }
    }
    if fd_nstype == CLONE_NEWTIME {
        let snap_offsets = kernel.fs.proc_ns_time_offsets(fd);
        let mut vt = kernel.vtime.lock().unwrap();
        if let Some((m_off, b_off)) = snap_offsets {
            vt.mono_offset_ns = m_off;
            vt.boottime_offset_ns = b_off;
            vt.child_mono_offset_ns = m_off;
            vt.child_boottime_offset_ns = b_off;
        } else if ns_name == "time_for_children" {
            vt.enter_time_for_children();
        }
        let has_off = vt.has_any_offset();
        drop(vt);
        if has_off {
            clear_vvar_tsc_valid(kernel, mem);
        }
    }
    0
}

fn sys_iopl<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>, level: u64) -> i64 {
    const CAP_SYS_RAWIO: u32 = 17;
    if level > 3 {
        return errno::neg(EINVAL);
    }
    let lvl = level as u8;
    if lvl > kernel.guest_iopl && (kernel.cap_effective & (1u64 << CAP_SYS_RAWIO)) == 0 {
        return errno::neg(EPERM);
    }
    kernel.guest_iopl = lvl;
    0
}

fn sys_ioperm<R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    from: u64,
    num: u64,
    turn_on: u64,
) -> i64 {
    const CAP_SYS_RAWIO: u32 = 17;
    const IO_BITMAP_BITS: u64 = 65536;
    if num == 0 || from.checked_add(num).is_none_or(|end| end > IO_BITMAP_BITS) {
        return errno::neg(EINVAL);
    }
    if turn_on != 0 && (kernel.cap_effective & (1u64 << CAP_SYS_RAWIO)) == 0 {
        return errno::neg(EPERM);
    }
    0
}

fn sys_acct<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    path_addr: u64,
) -> i64 {
    const CAP_SYS_PACCT: u32 = 20;
    if (kernel.cap_effective & (1u64 << CAP_SYS_PACCT)) == 0 {
        return errno::neg(EPERM);
    }
    if path_addr == 0 {
        *kernel.acct_path.lock().unwrap() = None;
        return 0;
    }
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    if path.is_empty() {
        return errno::neg(ENOENT);
    }
    let (_vpath, host_path, writable) = match kernel.fs.resolve(AT_FDCWD, &path) {
        Ok(r) => r,
        Err(e) => return errno::neg(e),
    };
    let meta = match std::fs::metadata(&host_path) {
        Ok(m) => m,
        Err(e) => return errno::neg(errno::from_io_error(&e)),
    };
    if path.ends_with('/') && !meta.is_dir() {
        return errno::neg(hypercage_abi::errno::ENOTDIR);
    }
    if meta.is_dir() {
        return errno::neg(hypercage_abi::errno::EISDIR);
    }
    if !meta.is_file() {
        return errno::neg(EACCES);
    }
    if !writable {
        return errno::neg(hypercage_abi::errno::EROFS);
    }
    if (kernel.fs.inode_flags_for_target(AT_FDCWD, &path, 0) & crate::vfs::FS_IMMUTABLE_FL) != 0 {
        return errno::neg(EPERM);
    }
    if let Err(e) = std::fs::OpenOptions::new().append(true).open(&host_path) {
        return errno::neg(errno::from_io_error(&e));
    }
    *kernel.acct_path.lock().unwrap() = Some(host_path);
    0
}

fn sys_chroot<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    path_addr: u64,
) -> i64 {
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let euid = kernel.user_ns.lock().unwrap().euid;
    let rules = match kernel.fs.chroot(&path, euid, kernel.cap_effective) {
        Ok(r) => r,
        Err(e) => return errno::neg(e),
    };
    let handled = LANDLOCK_ACCESS_FS_ALL_READ
        | LANDLOCK_ACCESS_FS_ALL_WRITE
        | LANDLOCK_ACCESS_FS_EXECUTE;
    if let Err(e) = kernel.ratchet.restrict_filesystem(&rules, handled) {
        return errno::neg(e);
    }
    0
}

// ---------------------------------------------------------------------------
// Namespace mutation, FUSE mount/umount, and FUSE_OVER_IO_URING syscalls
// ---------------------------------------------------------------------------

fn sys_mkdirat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    dirfd: i32,
    path_addr: u64,
    mode: u32,
) -> i64 {
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let umask = kernel.umask.load(Ordering::Acquire);
    let euid = kernel.user_ns.lock().unwrap().euid;
    let can_bypass_dac = euid == 0 || (kernel.cap_effective & (1u64 << 1)) != 0;
    match kernel.fs.mkdirat_as(dirfd, &path, mode, umask, can_bypass_dac) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_unlinkat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    dirfd: i32,
    path_addr: u64,
    flags: i32,
) -> i64 {
    let path = match read_path(mem, path_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    match kernel.fs.unlinkat(dirfd, &path, flags) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_renameat2<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    olddirfd: i32,
    old_addr: u64,
    newdirfd: i32,
    new_addr: u64,
    flags: u32,
) -> i64 {
    let old_path = match read_path(mem, old_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let new_path = match read_path(mem, new_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    match kernel
        .fs
        .renameat2(olddirfd, &old_path, newdirfd, &new_path, flags)
    {
        Ok(()) => {
            deliver_pending_dnotify(kernel);
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_symlinkat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    target_addr: u64,
    newdirfd: i32,
    link_addr: u64,
) -> i64 {
    let target = match read_path(mem, target_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let link = match read_path(mem, link_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    match kernel.fs.symlinkat(&target, newdirfd, &link) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_mount<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    source_addr: u64,
    target_addr: u64,
    fstype_addr: u64,
    flags: u64,
    data_addr: u64,
) -> i64 {
    let has_fuse = kernel.fs.fuse_broker().is_some();
    let container_root =
        kernel.config.allow_container_bpf_keyring && kernel.user_ns.lock().unwrap().euid == 0;
    let has_ns_priv = (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) != 0
        || kernel.in_user_ns.load(Ordering::Acquire)
        || container_root;
    if !has_fuse && !has_ns_priv {
        if kernel.config.allow_container_bpf_keyring {
            // Check unsupported filesystem types before returning `-EPERM` so Linux
            // probes (e.g. `mount("/dev/zero", dir, "ext2", ...)`) accurately see
            // `-ENODEV` for block filesystems HyperCage does not implement.
            if fstype_addr != 0 {
                if let Ok(ft) = mem.read_cstr(fstype_addr, 256) {
                    let supported = ft.is_empty()
                        || matches!(
                            ft.as_str(),
                            "none"
                                | "tmpfs"
                                | "ramfs"
                                | "shm"
                                | "proc"
                                | "sysfs"
                                | "devtmpfs"
                                | "devpts"
                                | "overlay"
                                | "fuse"
                                | "cgroup"
                                | "cgroup2"
                                | "bpf"
                                | "mqueue"
                        )
                        || ft.starts_with("fuse.");
                    if !supported {
                        return errno::neg(ENODEV);
                    }
                }
            }
            return errno::neg(EPERM);
        }
        kernel.stats.record_denied(SYS_MOUNT);
        return errno::neg(ENOSYS);
    }
    let Ok(target) = mem.read_cstr(target_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let source = if source_addr == 0 {
        None
    } else {
        match mem.read_cstr(source_addr, MAX_PATH_LEN) {
            Ok(s) => Some(s),
            Err(_) => return errno::neg(EFAULT),
        }
    };
    let fstype = if fstype_addr == 0 {
        None
    } else {
        match mem.read_cstr(fstype_addr, 256) {
            Ok(s) => Some(s),
            Err(_) => return errno::neg(EFAULT),
        }
    };
    let opts = if data_addr == 0 {
        String::new()
    } else {
        match mem.read_cstr(data_addr, MAX_PATH_LEN) {
            Ok(s) => s,
            Err(_) => return errno::neg(EFAULT),
        }
    };

    let is_fuse = fstype
        .as_deref()
        .is_some_and(|ft| ft == "fuse" || ft.starts_with("fuse."));
    if is_fuse {
        if !has_fuse {
            kernel.stats.record_denied(SYS_MOUNT);
            return errno::neg(ENOSYS);
        }
        return match kernel.fs.mount_fuse(&target, &opts) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        };
    }

    if !has_ns_priv {
        if kernel.config.allow_container_bpf_keyring {
            if let Some(ref ft) = fstype {
                let supported = ft.is_empty()
                    || matches!(
                        ft.as_str(),
                        "none"
                            | "tmpfs"
                            | "ramfs"
                            | "shm"
                            | "proc"
                            | "sysfs"
                            | "devtmpfs"
                            | "devpts"
                            | "overlay"
                            | "fuse"
                            | "cgroup"
                            | "cgroup2"
                            | "bpf"
                            | "mqueue"
                    )
                    || ft.starts_with("fuse.");
                if !supported {
                    return errno::neg(ENODEV);
                }
            }
            return errno::neg(EPERM);
        }
        kernel.stats.record_denied(SYS_MOUNT);
        return errno::neg(ENOSYS);
    }

    let snap = kernel.proc_snapshot();
    match kernel.fs.mount_container(
        source.as_deref(),
        &target,
        fstype.as_deref(),
        flags,
        &opts,
        &snap,
    ) {
        Ok(()) => {
            if let Some(ref hooks) = kernel.process_hooks {
                hooks.on_mount_change();
            }
            0
        }
        Err(e) => {
            if e == ENOSYS {
                kernel.stats.record_denied(SYS_MOUNT);
            }
            errno::neg(e)
        }
    }
}

fn sys_umount2<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    target_addr: u64,
    flags: i32,
) -> i64 {
    let has_fuse = kernel.fs.fuse_broker().is_some();
    let container_root =
        kernel.config.allow_container_bpf_keyring && kernel.user_ns.lock().unwrap().euid == 0;
    let has_ns_priv = (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) != 0
        || kernel.in_user_ns.load(Ordering::Acquire)
        || container_root;
    if !has_fuse && !has_ns_priv {
        if kernel.config.allow_container_bpf_keyring {
            return errno::neg(EPERM);
        }
        kernel.stats.record_denied(SYS_UMOUNT2);
        return errno::neg(ENOSYS);
    }
    let valid_flags = MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW;
    if (flags & !valid_flags) != 0 {
        return errno::neg(EINVAL);
    }
    let Ok(target) = mem.read_cstr(target_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    match kernel.fs.umount_container(&target) {
        Ok(Some(narrowed_rules)) => {
            // Unmounting a `pivot_root` old-root mount irrevocably tightens outer host Landlock!
            let handled = LANDLOCK_ACCESS_FS_ALL_READ
                | LANDLOCK_ACCESS_FS_ALL_WRITE
                | LANDLOCK_ACCESS_FS_EXECUTE;
            let _ = kernel.ratchet.restrict_filesystem(&narrowed_rules, handled);
            if let Some(ref hooks) = kernel.process_hooks {
                hooks.on_mount_change();
            }
            0
        }
        Ok(None) => {
            if let Some(ref hooks) = kernel.process_hooks {
                hooks.on_mount_change();
            }
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn io_uring_allowed<R: PrivilegeRatchet>(kernel: &GuestKernel<R>) -> bool {
    kernel.config.allow_io_uring || kernel.fs.fuse_broker().is_some()
}

fn sys_io_uring_setup<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    entries: u32,
    params_addr: u64,
) -> i64 {
    if !io_uring_allowed(kernel) {
        kernel.stats.record_denied(SYS_IO_URING_SETUP);
        return errno::neg(ENOSYS);
    }
    if params_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mut raw_params = [0u8; IoUringParams::SIZE];
    if mem.read_bytes(params_addr, &mut raw_params).is_err() {
        return errno::neg(EFAULT);
    }
    let Ok(params_in) = IoUringParams::decode(&raw_params) else {
        return errno::neg(EINVAL);
    };
    let snap = kernel.proc_snapshot();
    let backend = Arc::new(KernelUringBackend::new(
        kernel.fs.downgrade_core(),
        snap,
        kernel.umask.load(Ordering::Acquire),
        kernel.cap_effective,
        kernel.config.no_net,
    ));
    match kernel.fs.io_uring_setup(entries, &params_in, backend) {
        Ok((fd, out_params)) => {
            if mem.write_bytes(params_addr, &out_params).is_err() {
                let _ = kernel.fs.close(fd);
                errno::neg(EFAULT)
            } else {
                i64::from(fd)
            }
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_io_uring_enter<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    _mem: &mut M,
    ring_fd: i32,
    to_submit: u32,
    min_complete: u32,
    flags: u32,
) -> i64 {
    if !io_uring_allowed(kernel) {
        kernel.stats.record_denied(SYS_IO_URING_ENTER);
        return errno::neg(ENOSYS);
    }
    let Some(ring) = kernel.fs.io_uring_get(ring_fd) else {
        return errno::neg(EBADF);
    };
    match ring.enter(to_submit, min_complete, flags) {
        Ok(n) => i64::from(n),
        Err(e) => errno::neg(e),
    }
}

fn sys_io_uring_register<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    ring_fd: i32,
    opcode: u32,
    arg: u64,
    nr_args: u32,
) -> i64 {
    if !io_uring_allowed(kernel) {
        kernel.stats.record_denied(SYS_IO_URING_REGISTER);
        return errno::neg(ENOSYS);
    }
    let Some(ring) = kernel.fs.io_uring_get(ring_fd) else {
        return errno::neg(EBADF);
    };
    let Some(shared) = mem.shared_memory() else {
        return errno::neg(ENOSYS);
    };
    let ring_mem = SharedGuestRingMemory::new(shared);
    match ring.register(opcode, arg, nr_args, &ring_mem) {
        Ok(ret) => i64::from(ret),
        Err(e) => errno::neg(e),
    }
}

// ---------------------------------------------------------------------------
// Virtual Socket Router (`hypercage-net`) syscalls
// ---------------------------------------------------------------------------

fn deny_net_fallback<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>, nr: u64) -> i64 {
    kernel.stats.record_denied(nr);
    if kernel.config.no_net {
        errno::neg(EPERM)
    } else {
        errno::neg(ENOSYS)
    }
}

fn sys_socket<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    domain: i32,
    ty: i32,
    protocol: i32,
) -> i64 {
    if domain == i32::from(AF_UNIX) {
        let base_type = ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
        let valid_type = matches!(base_type, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET);
        if !valid_type {
            return errno::neg(EINVAL);
        }
        if protocol != 0 {
            return errno::neg(hypercage_abi::errno::EPROTONOSUPPORT);
        }
        let nonblocking = (ty & SOCK_NONBLOCK) != 0;
        let cloexec = (ty & SOCK_CLOEXEC) != 0;
        return match kernel
            .fs
            .alloc_unix_client_socket(base_type == SOCK_DGRAM, nonblocking, cloexec)
        {
            Ok(fd) => i64::from(fd),
            Err(e) => errno::neg(e),
        };
    }
    if domain == i32::from(AF_NETLINK) {
        if kernel.fs.virt_net().is_none() {
            return deny_net_fallback(kernel, SYS_SOCKET);
        }
        let base_type = ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
        if !matches!(base_type, SOCK_RAW | SOCK_DGRAM) {
            return errno::neg(hypercage_abi::errno::ESOCKTNOSUPPORT);
        }
        if !(0..=31).contains(&protocol) {
            return errno::neg(hypercage_abi::errno::EPROTONOSUPPORT);
        }
        let mut status_flags = hypercage_abi::syscall::O_RDWR;
        if (ty & SOCK_NONBLOCK) != 0 {
            status_flags |= hypercage_abi::syscall::O_NONBLOCK;
        }
        if (ty & SOCK_CLOEXEC) != 0 {
            status_flags |= O_CLOEXEC;
        }
        return match kernel.fs.alloc_netlink_fd(protocol, status_flags) {
            Ok(fd) => i64::from(fd),
            Err(e) => errno::neg(e),
        };
    }
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_SOCKET);
    };
    let sock_domain = match SockDomain::from_linux(domain) {
        Ok(d) => d,
        Err(e) => return errno::neg(e),
    };
    let sock_type = match SockType::from_linux(ty) {
        Ok(t) => t,
        Err(e) => return errno::neg(e),
    };
    let nonblocking = (ty & SOCK_NONBLOCK) != 0;
    let cloexec = (ty & SOCK_CLOEXEC) != 0;
    let sock_id = match net
        .router
        .lock()
        .unwrap()
        .socket(net.ns_id, sock_domain, sock_type, protocol)
    {
        Ok(id) => id,
        Err(e) => return errno::neg(e),
    };
    match kernel.fs.alloc_virt_socket_fd(sock_id, nonblocking, cloexec) {
        Ok(fd) => i64::from(fd),
        Err(e) => {
            let _ = net.router.lock().unwrap().close(sock_id);
            errno::neg(e)
        }
    }
}

fn check_non_socket_fd<R: PrivilegeRatchet>(kernel: &GuestKernel<R>, fd: i32) -> Option<i64> {
    if !kernel.fs.is_valid_fd(fd) || kernel.fs.is_path_only_fd(fd) {
        return Some(errno::neg(EBADF));
    }
    if !kernel.fs.is_socket_fd(fd) {
        return Some(errno::neg(ENOTSOCK));
    }
    None
}

fn sys_bind<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    sockfd: i32,
    addr_ptr: u64,
    addrlen: u32,
) -> i64 {
    if let Some(err) = check_non_socket_fd(kernel, sockfd) {
        return err;
    }
    if kernel.fs.is_netlink_socket(sockfd) {
        if addr_ptr == 0 {
            return errno::neg(EFAULT);
        }
        if addrlen < 12 {
            return errno::neg(EINVAL);
        }
        let mut raw = [0u8; 12];
        if mem.read_bytes(addr_ptr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let family = u16::from_le_bytes([raw[0], raw[1]]);
        if family != AF_NETLINK {
            return errno::neg(EINVAL);
        }
        let nl_pid = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let nl_groups = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        return match kernel
            .fs
            .netlink_bind(sockfd, nl_pid, nl_groups, kernel.config.pid)
        {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        };
    }
    if kernel.fs.is_unix_socket(sockfd) {
        if addr_ptr == 0 {
            return errno::neg(EFAULT);
        }
        if (addrlen as i32) < 2 {
            return errno::neg(EINVAL);
        }
        let len = (addrlen as usize).min(110);
        let mut raw = vec![0u8; len];
        if mem.read_bytes(addr_ptr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let family = u16::from_le_bytes([raw[0], raw[1]]);
        if family != AF_UNIX {
            return errno::neg(EINVAL);
        }
        let path_bytes = &raw[2..];
        let nul_pos = path_bytes.iter().position(|&b| b == 0).unwrap_or(path_bytes.len());
        if nul_pos == 0 {
            if len == 2 {
                return 0;
            }
            return match kernel.fs.unix_socket_bind_abstract(sockfd, &path_bytes[1..]) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            };
        }
        let Ok(raw_path) = std::str::from_utf8(&path_bytes[..nul_pos]) else {
            return errno::neg(EINVAL);
        };
        return match kernel.fs.unix_socket_bind_host(sockfd, raw_path) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        };
    }
    if kernel.fs.is_valid_fd(sockfd)
        && !kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.virt_socket_info(sockfd).is_none()
    {
        return errno::neg(ENOTSOCK);
    }
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_BIND);
    };
    let Some((sock_id, _)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let addr = match read_guest_sockaddr(mem, addr_ptr, addrlen) {
        Ok(a) => a,
        Err(e) => return errno::neg(e),
    };
    if addr.port() > 0 && addr.port() < 1024 && (kernel.cap_effective & (1u64 << 10)) == 0 {
        return errno::neg(EACCES);
    }
    let is_tcp = net.router.lock().unwrap().is_stream_socket(sock_id);
    if is_tcp {
        if let Err(e) = kernel
            .fs
            .check_landlock_net(addr.port(), LANDLOCK_ACCESS_NET_BIND_TCP)
        {
            return errno::neg(e);
        }
    }
    let res = net.router.lock().unwrap().bind(sock_id, addr);
    match res {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_listen<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>, sockfd: i32, backlog: i32) -> i64 {
    if let Some(err) = check_non_socket_fd(kernel, sockfd) {
        return err;
    }
    if kernel.fs.is_unix_socket(sockfd) {
        return match kernel.fs.unix_socket_listen(sockfd) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        };
    }
    if kernel.fs.is_valid_fd(sockfd)
        && !kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.virt_socket_info(sockfd).is_none()
    {
        return errno::neg(ENOTSOCK);
    }
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_LISTEN);
    };
    let Some((sock_id, _)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let res = net
        .router
        .lock()
        .unwrap()
        .listen(sock_id, backlog.max(1) as usize);
    match res {
        Ok(()) => {
            if net.fork_bridge_dir_path().is_some() {
                if let Some(addr) = net.router.lock().unwrap().listening_local_addr(sock_id) {
                    let _ = net.attach_bridge_listener(sock_id, addr);
                }
            }
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_accept4<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    sockfd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
    flags: i32,
) -> i64 {
    if let Some(err) = check_non_socket_fd(kernel, sockfd) {
        return err;
    }
    if (flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0 {
        return errno::neg(EINVAL);
    }
    if kernel.fs.is_unix_socket(sockfd) {
        let child_nb = (flags & SOCK_NONBLOCK) != 0;
        let child_cloexec = (flags & SOCK_CLOEXEC) != 0;
        let new_fd = match kernel.fs.unix_socket_accept(sockfd, child_nb, child_cloexec, || {
            kernel.futex.is_exiting()
                || kernel.is_timed_out()
                || kernel
                    .signals
                    .has_unblocked_pending(kernel.tid, kernel.sigmask)
        }) {
            Ok(fd) => fd,
            Err(e) => return errno::neg(e),
        };
        if addr_ptr != 0 && addrlen_ptr != 0 {
            if let Ok(avail) = mem.read_u32(addrlen_ptr) {
                let copy = (avail as usize).min(2);
                if copy > 0 && mem.write_bytes(addr_ptr, &AF_UNIX.to_le_bytes()[..copy]).is_err() {
                    let _ = kernel.fs.close(new_fd);
                    return errno::neg(EFAULT);
                }
                if mem.write_u32(addrlen_ptr, 2).is_err() {
                    let _ = kernel.fs.close(new_fd);
                    return errno::neg(EFAULT);
                }
            }
        }
        return i64::from(new_fd);
    }
    if kernel.fs.is_valid_fd(sockfd)
        && !kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.virt_socket_info(sockfd).is_none()
    {
        return errno::neg(ENOTSOCK);
    }
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_ACCEPT4);
    };
    let Some((sock_id, nonblocking)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let child_nb = (flags & SOCK_NONBLOCK) != 0;
    let child_cloexec = (flags & SOCK_CLOEXEC) != 0;
    match net.accept_wait_interruptible_ex(sock_id, nonblocking, || {
        kernel.futex.is_exiting()
            || kernel.is_timed_out()
            || kernel
                .signals
                .has_unblocked_pending(kernel.tid, kernel.sigmask)
    }) {
        Ok(crate::net::VirtAcceptOutcome::Virtual(child_id, peer_addr)) => {
            if let Err(e) = write_guest_sockaddr(mem, peer_addr, addr_ptr, addrlen_ptr) {
                let _ = net.router.lock().unwrap().close(child_id);
                return errno::neg(e);
            }
            match kernel
                .fs
                .alloc_virt_socket_fd(child_id, child_nb, child_cloexec)
            {
                Ok(fd) => i64::from(fd),
                Err(e) => {
                    let _ = net.router.lock().unwrap().close(child_id);
                    errno::neg(e)
                }
            }
        }
        Ok(crate::net::VirtAcceptOutcome::Bridged {
            stream,
            local_addr,
            peer_addr,
        }) => {
            if let Err(e) = write_guest_sockaddr(mem, peer_addr, addr_ptr, addrlen_ptr) {
                return errno::neg(e);
            }
            match kernel.fs.alloc_bridged_tcp_fd(
                stream,
                local_addr,
                peer_addr,
                child_nb,
                child_cloexec,
            ) {
                Ok(fd) => i64::from(fd),
                Err(e) => errno::neg(e),
            }
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_connect<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    sockfd: i32,
    addr_ptr: u64,
    addrlen: u32,
) -> i64 {
    if kernel.fs.is_unix_socket(sockfd) {
        if addr_ptr == 0 || addrlen < 2 {
            return errno::neg(EINVAL);
        }
        let len = (addrlen as usize).min(110);
        let mut raw = vec![0u8; len];
        if mem.read_bytes(addr_ptr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let family = u16::from_le_bytes([raw[0], raw[1]]);
        if kernel.fs.unix_socket_inet_addrs(sockfd).is_some() {
            if family == 0 /* AF_UNSPEC */ {
                if let Some(net) = kernel.fs.virt_net() {
                    if let Ok(sid) = net.router.lock().unwrap().socket(
                        net.ns_id,
                        SockDomain::Inet,
                        SockType::Stream,
                        0,
                    ) {
                        let _ = kernel.fs.replace_fd_with_virt_socket(sockfd, sid, false);
                    }
                }
                return 0;
            }
            if family == hypercage_abi::syscall::AF_INET
                || family == hypercage_abi::syscall::AF_INET6
            {
                return errno::neg(hypercage_abi::errno::EISCONN);
            }
            return errno::neg(EAFNOSUPPORT);
        }
        if family != AF_UNIX {
            return errno::neg(EAFNOSUPPORT);
        }
        let path_bytes = &raw[2..];
        let nul_pos = path_bytes.iter().position(|&b| b == 0).unwrap_or(path_bytes.len());
        if nul_pos == 0 {
            if path_bytes.len() <= 1 {
                return errno::neg(EINVAL);
            }
            return match kernel.fs.unix_socket_connect_abstract(sockfd, &path_bytes[1..]) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            };
        }
        let Ok(raw_path) = std::str::from_utf8(&path_bytes[..nul_pos]) else {
            return errno::neg(EINVAL);
        };
        return match kernel.fs.unix_socket_connect_host(sockfd, raw_path) {
            Ok(()) => 0,
            Err(e) => {
                if e == EACCES || e == EPERM {
                    kernel.stats.record_denied(SYS_CONNECT);
                }
                errno::neg(e)
            }
        };
    }
    if kernel.fs.is_valid_fd(sockfd)
        && !kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.virt_socket_info(sockfd).is_none()
    {
        return errno::neg(ENOTSOCK);
    }
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_CONNECT);
    };
    let Some((sock_id, _)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    if addr_ptr != 0 && addrlen >= 2 {
        let mut fam_bytes = [0u8; 2];
        if mem.read_bytes(addr_ptr, &mut fam_bytes).is_ok()
            && u16::from_le_bytes(fam_bytes) == 0 /* AF_UNSPEC */
        {
            return match net.router.lock().unwrap().disconnect(sock_id) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            };
        }
    }
    let remote = match read_guest_sockaddr(mem, addr_ptr, addrlen) {
        Ok(a) => a,
        Err(e) => return errno::neg(e),
    };
    let is_tcp = net.router.lock().unwrap().is_stream_socket(sock_id);
    if is_tcp {
        if let Err(e) = kernel
            .fs
            .check_landlock_net(remote.port(), LANDLOCK_ACCESS_NET_CONNECT_TCP)
        {
            return errno::neg(e);
        }
    }
    let res = net.router.lock().unwrap().connect_with_wake(sock_id, remote);
    match res {
        Ok(wake) => {
            if let Some(listener_id) = wake {
                net.wake_sock(listener_id);
            } else {
                net.wake_all();
            }
            0
        }
        Err(e) if e == hypercage_abi::errno::ECONNREFUSED => {
            if let Some(stream) = net.try_connect_bridge(remote) {
                let local_addr = net
                    .router
                    .lock()
                    .unwrap()
                    .getsockname(sock_id)
                    .unwrap_or_else(|_| match remote {
                        std::net::SocketAddr::V4(_) => std::net::SocketAddr::V4(
                            std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 40000),
                        ),
                        std::net::SocketAddr::V6(_) => std::net::SocketAddr::V6(
                            std::net::SocketAddrV6::new(std::net::Ipv6Addr::LOCALHOST, 40000, 0, 0),
                        ),
                    });
                let _ = net.router.lock().unwrap().close(sock_id);
                if kernel
                    .fs
                    .replace_fd_with_bridged_tcp(sockfd, stream, local_addr, remote)
                    .is_ok()
                {
                    return 0;
                }
            }
            errno::neg(e)
        }
        Err(e) => {
            if e == EPERM {
                kernel.stats.record_denied(SYS_CONNECT);
            }
            errno::neg(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn sys_sendto<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    sockfd: i32,
    buf_addr: u64,
    len: u64,
    flags: u32,
    dest_addr_ptr: u64,
    addrlen: u32,
) -> i64 {
    let n = (len as usize).min(MAX_IO_CHUNK);
    let mut stack_buf = [0u8; 4096];
    let mut heap_buf;
    let tmp: &mut [u8] = if n <= stack_buf.len() {
        &mut stack_buf[..n]
    } else {
        heap_buf = vec![0u8; n];
        &mut heap_buf[..]
    };
    if n > 0 && mem.read_bytes(buf_addr, tmp).is_err() {
        return errno::neg(EFAULT);
    }
    const MSG_OOB: u32 = 1;
    if (flags & MSG_OOB) != 0 && kernel.fs.unix_socket_inet_addrs(sockfd).is_some() {
        return errno::neg(EOPNOTSUPP);
    }
    if kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.unix_socket_inet_addrs(sockfd).is_none()
        && dest_addr_ptr != 0
        && addrlen >= 2
    {
        let alen = (addrlen as usize).min(110);
        let mut raw = [0u8; 110];
        if mem.read_bytes(dest_addr_ptr, &mut raw[..alen]).is_err() {
            return errno::neg(EFAULT);
        }
        let family = u16::from_le_bytes([raw[0], raw[1]]);
        if family != AF_UNIX {
            return errno::neg(EAFNOSUPPORT);
        }
        let path_bytes = &raw[2..alen];
        let nul_pos = path_bytes.iter().position(|&b| b == 0).unwrap_or(path_bytes.len());
        let conn_res = if nul_pos == 0 {
            if path_bytes.len() <= 1 {
                Err(EINVAL)
            } else {
                kernel.fs.unix_socket_connect_abstract(sockfd, &path_bytes[1..])
            }
        } else if let Ok(raw_path) = std::str::from_utf8(&path_bytes[..nul_pos]) {
            kernel.fs.unix_socket_connect_host(sockfd, raw_path)
        } else {
            Err(EINVAL)
        };
        if let Err(e) = conn_res {
            return errno::neg(e);
        }
    }
    if let Some(res) = kernel
        .fs
        .unix_socket_send(sockfd, tmp, (flags & MSG_DONTWAIT) != 0)
    {
        return match res {
            Ok(sent) => {
                if sent > 0 {
                    if let Some(prog_id) = kernel.fs.unix_socket_peer_bpf_prog(sockfd) {
                        let _ = kernel
                            .bpf
                            .lock()
                            .unwrap()
                            .run_socket_filter(prog_id, &tmp[..sent]);
                    }
                }
                sent as i64
            }
            Err(e) => errno::neg(e),
        };
    }
    if kernel.fs.is_netlink_socket(sockfd) {
        return match kernel.fs.netlink_send(sockfd, tmp) {
            Ok(sent) => sent as i64,
            Err(e) => errno::neg(e),
        };
    }
    if kernel.fs.is_valid_fd(sockfd)
        && !kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.virt_socket_info(sockfd).is_none()
    {
        return errno::neg(ENOTSOCK);
    }
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_SENDTO);
    };
    let Some((sock_id, sock_nb)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let nonblocking = sock_nb || (flags & MSG_DONTWAIT) != 0;
    let sock_meta = net.router.lock().unwrap().socket_info(sock_id);
    let is_dgram = matches!(sock_meta, Some((_, SockType::Dgram)));
    let is_stream = matches!(sock_meta, Some((_, SockType::Stream)));
    const MSG_ERRQUEUE: u32 = 0x2000;
    if (flags & (MSG_OOB | MSG_ERRQUEUE)) != 0 {
        if is_dgram || (flags & MSG_ERRQUEUE) != 0 {
            return errno::neg(EOPNOTSUPP);
        }
    }
    if is_dgram && len > 65507 {
        return errno::neg(hypercage_abi::errno::EMSGSIZE);
    }
    if dest_addr_ptr != 0 {
        if (addrlen as i32) <= 0 || addrlen < 2 {
            return errno::neg(EINVAL);
        }
    }
    let dest = if dest_addr_ptr != 0 && addrlen > 0 {
        match read_guest_sockaddr(mem, dest_addr_ptr, addrlen) {
            Ok(a) => Some(a),
            Err(e) => return errno::neg(e),
        }
    } else {
        None
    };
    let res = net.sendto_wait_interruptible(
        sock_id,
        tmp,
        dest,
        (flags & MSG_MORE) != 0,
        nonblocking,
        || {
            kernel.futex.is_exiting()
                || kernel.is_timed_out()
                || kernel
                    .signals
                    .has_unblocked_pending(kernel.tid, kernel.sigmask)
        },
    );
    match res {
        Ok((sent, wake)) => {
            if let Some(peer) = wake {
                net.wake_sock(peer);
            } else {
                net.wake_all();
            }
            sent as i64
        }
        Err(e) => {
            if e == hypercage_abi::errno::ENOTCONN && is_stream {
                const MSG_NOSIGNAL: u32 = 0x4000;
                if (flags & MSG_NOSIGNAL) == 0 {
                    let _ = kernel.signals.queue_to_thread(
                        kernel.tid,
                        PendingSignal {
                            signum: SIGPIPE,
                            si_code: SI_USER,
                            si_pid: kernel.config.pid as i32,
                            si_uid: kernel.user_ns.lock().unwrap().euid,
                            si_value: None,
                            si_sigsys: None,
                        },
                    );
                }
                return errno::neg(EPIPE);
            }
            if e == EPERM {
                kernel.stats.record_denied(SYS_SENDTO);
            }
            errno::neg(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn sys_recvfrom<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    sockfd: i32,
    buf_addr: u64,
    len: u64,
    flags: u32,
    src_addr_ptr: u64,
    addrlen_ptr: u64,
) -> i64 {
    let max_len = (len as usize).min(MAX_IO_CHUNK);
    let peek = (flags & MSG_PEEK) != 0;
    let trunc = (flags & MSG_TRUNC) != 0;
    if kernel.fs.is_unix_socket(sockfd) {
        const MSG_OOB: u32 = 1;
        const MSG_ERRQUEUE: u32 = 0x2000;
        if (flags & MSG_OOB) != 0 {
            return errno::neg(EINVAL);
        }
        if (flags & MSG_ERRQUEUE) != 0 {
            return errno::neg(EAGAIN);
        }
        let mut stack_buf = [0u8; 4096];
        let mut heap_buf;
        let tmp: &mut [u8] = if max_len <= stack_buf.len() {
            &mut stack_buf[..max_len]
        } else {
            heap_buf = vec![0u8; max_len];
            &mut heap_buf[..]
        };
        if src_addr_ptr != 0 && addrlen_ptr != 0 && !peek && !trunc {
            if let Some(res) = kernel.fs.unix_socket_recv_from_dgram(
                sockfd,
                tmp,
                (flags & MSG_DONTWAIT) != 0,
            ) {
                return match res {
                    Ok((ret_len, peer_path)) => {
                        let copy_n = ret_len.min(max_len);
                        if copy_n > 0 && mem.write_bytes(buf_addr, &tmp[..copy_n]).is_err() {
                            return errno::neg(EFAULT);
                        }
                        if let Ok(avail) = mem.read_u32(addrlen_ptr) {
                            let mut sun = Vec::with_capacity(110);
                            sun.extend_from_slice(&AF_UNIX.to_le_bytes());
                            if let Some(p) = peer_path {
                                let take = p.len().min(108);
                                sun.extend_from_slice(&p[..take]);
                            }
                            let cpy = (avail as usize).min(sun.len());
                            if cpy > 0 && mem.write_bytes(src_addr_ptr, &sun[..cpy]).is_err() {
                                return errno::neg(EFAULT);
                            }
                            let _ = mem.write_u32(addrlen_ptr, sun.len() as u32);
                        }
                        ret_len as i64
                    }
                    Err(e) => errno::neg(e),
                };
            }
        }
        if let Some(res) = kernel.fs.unix_socket_recv_ex(
            sockfd,
            tmp,
            (flags & MSG_DONTWAIT) != 0,
            peek,
            trunc,
        ) {
            return match res {
                Ok((ret_len, _was_trunc)) => {
                    let mut copy_n = ret_len.min(max_len);
                    let mut out_len = ret_len;
                    if copy_n > 0 {
                        if let Some(id) = kernel.fs.unix_socket_rx_bpf_prog(sockfd) {
                            if id >= 0x8000_0000 {
                                let filter = kernel
                                    .cbpf_socket_filters
                                    .lock()
                                    .unwrap()
                                    .get(&id)
                                    .cloned();
                                if let Some(prog) = filter {
                                    let keep = prog.evaluate(&tmp[..copy_n]) as usize;
                                    if keep == 0 {
                                        return errno::neg(EAGAIN);
                                    }
                                    copy_n = copy_n.min(keep);
                                    out_len = out_len.min(keep);
                                }
                            }
                        }
                    }
                    if copy_n > 0 && mem.write_bytes(buf_addr, &tmp[..copy_n]).is_err() {
                        return errno::neg(EFAULT);
                    }
                    if kernel.fs.unix_socket_inet_addrs(sockfd).is_some()
                        && src_addr_ptr != 0
                        && addrlen_ptr != 0
                    {
                        match mem.read_u32(addrlen_ptr) {
                            Ok(v) if (v as i32) < 0 => return errno::neg(EINVAL),
                            Err(_) => return errno::neg(EFAULT),
                            Ok(_) => {}
                        }
                    }
                    out_len as i64
                }
                Err(e) => errno::neg(e),
            };
        }
    }
    if kernel.fs.is_netlink_socket(sockfd) {
        return match kernel.fs.netlink_recv_blocking(sockfd, flags, || {
            kernel.futex.is_exiting()
                || kernel.is_timed_out()
                || kernel
                    .signals
                    .has_unblocked_pending(kernel.tid, kernel.sigmask)
        }) {
            Ok(msg) => {
                let copy_n = msg.len().min(max_len);
                if copy_n > 0 && mem.write_bytes(buf_addr, &msg[..copy_n]).is_err() {
                    return errno::neg(EFAULT);
                }
                if src_addr_ptr != 0 && addrlen_ptr != 0 {
                    if let Ok(avail) = mem.read_u32(addrlen_ptr) {
                        let mut sa = [0u8; 12];
                        sa[0..2].copy_from_slice(&AF_NETLINK.to_le_bytes());
                        let cpy = (avail as usize).min(12);
                        let _ = mem.write_bytes(src_addr_ptr, &sa[..cpy]);
                        let _ = mem.write_u32(addrlen_ptr, 12);
                    }
                }
                if trunc {
                    msg.len() as i64
                } else {
                    copy_n as i64
                }
            }
            Err(e) => errno::neg(e),
        };
    }
    if kernel.fs.is_valid_fd(sockfd)
        && !kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.virt_socket_info(sockfd).is_none()
    {
        return errno::neg(ENOTSOCK);
    }
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_RECVFROM);
    };
    let Some((sock_id, sock_nb)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let nonblocking = sock_nb || (flags & MSG_DONTWAIT) != 0;
    let (data, peer) =
        match net.recvfrom_wait_interruptible(sock_id, max_len, nonblocking, peek, || {
            kernel.futex.is_exiting()
                || kernel.is_timed_out()
                || kernel
                    .signals
                    .has_unblocked_pending(kernel.tid, kernel.sigmask)
        }) {
            Ok(res) => res,
            Err(e) => return errno::neg(e),
        };
    if !data.is_empty() && mem.write_bytes(buf_addr, &data).is_err() {
        return errno::neg(EFAULT);
    }
    if let Some(peer_addr) = peer {
        if let Err(e) = write_guest_sockaddr(mem, peer_addr, src_addr_ptr, addrlen_ptr) {
            return errno::neg(e);
        }
    }
    data.len() as i64
}

fn sys_sendmsg<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    sockfd: i32,
    msg_addr: u64,
    flags: u32,
) -> i64 {
    if msg_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mut raw_hdr = [0u8; LinuxMsghdr::SIZE];
    if mem.read_bytes(msg_addr, &mut raw_hdr).is_err() {
        return errno::neg(EFAULT);
    }
    let hdr = LinuxMsghdr::from_bytes(&raw_hdr);
    if hdr.msg_iovlen > 1024 {
        return errno::neg(EINVAL);
    }
    let mut payload = Vec::new();
    for i in 0..hdr.msg_iovlen {
        let Some(entry_addr) = hdr.msg_iov.checked_add(i * LinuxIovec::SIZE as u64) else {
            return errno::neg(EFAULT);
        };
        let mut raw_iov = [0u8; LinuxIovec::SIZE];
        if mem.read_bytes(entry_addr, &mut raw_iov).is_err() {
            return errno::neg(EFAULT);
        }
        let iov = LinuxIovec::from_bytes(&raw_iov);
        if iov.iov_len == 0 {
            continue;
        }
        let remain = MAX_IO_CHUNK.saturating_sub(payload.len());
        let take = (iov.iov_len as usize).min(remain);
        if take == 0 {
            break;
        }
        let start = payload.len();
        payload.resize(start + take, 0);
        if mem.read_bytes(iov.iov_base, &mut payload[start..]).is_err() {
            return errno::neg(EFAULT);
        }
    }

    if kernel.fs.is_netlink_socket(sockfd) {
        return match kernel.fs.netlink_send(sockfd, &payload) {
            Ok(sent) => sent as i64,
            Err(e) => errno::neg(e),
        };
    }

    // Parse SCM_RIGHTS and optional SCM_CREDENTIALS ancillary control messages on AF_UNIX sockets.
    const MSG_OOB_LOCAL: u32 = 1;
    if (flags & MSG_OOB_LOCAL) != 0 {
        if kernel.fs.unix_socket_is_dgram(sockfd) == Some(true)
            || kernel.fs.virt_socket_info(sockfd).is_some()
        {
            return errno::neg(EOPNOTSUPP);
        }
    }
    if kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.unix_socket_inet_addrs(sockfd).is_none()
        && hdr.msg_name != 0
        && hdr.msg_namelen >= 2
    {
        let alen = (hdr.msg_namelen as usize).min(110);
        let mut raw = [0u8; 110];
        if mem.read_bytes(hdr.msg_name, &mut raw[..alen]).is_err() {
            return errno::neg(EFAULT);
        }
        let family = u16::from_le_bytes([raw[0], raw[1]]);
        if family != AF_UNIX {
            return errno::neg(EAFNOSUPPORT);
        }
        let path_bytes = &raw[2..alen];
        let nul_pos = path_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(path_bytes.len());
        let conn_res = if nul_pos == 0 {
            if path_bytes.len() <= 1 {
                Err(EINVAL)
            } else {
                kernel.fs.unix_socket_connect_abstract(sockfd, &path_bytes[1..])
            }
        } else if let Ok(raw_path) = std::str::from_utf8(&path_bytes[..nul_pos]) {
            kernel.fs.unix_socket_connect_host(sockfd, raw_path)
        } else {
            Err(EINVAL)
        };
        if let Err(e) = conn_res {
            return errno::neg(e);
        }
    }
    let mut rights_fds: Vec<i32> = Vec::new();
    let mut explicit_cred: Option<(i32, u32, u32)> = None;
    if kernel.fs.is_unix_socket(sockfd) && hdr.msg_controllen > 0 && hdr.msg_control == 0 {
        return errno::neg(EFAULT);
    }
    if kernel.fs.is_unix_socket(sockfd) && hdr.msg_control != 0 && hdr.msg_controllen > 0 && hdr.msg_controllen < 16 {
        return errno::neg(EINVAL);
    }
    if kernel.fs.is_unix_socket(sockfd) && hdr.msg_control != 0 && hdr.msg_controllen >= 16 {
        let ctl_len = (hdr.msg_controllen as usize).min(4096);
        let mut ctl = vec![0u8; ctl_len];
        if mem.read_bytes(hdr.msg_control, &mut ctl).is_err() {
            return errno::neg(EFAULT);
        }
        let mut pos = 0usize;
        while pos + 16 <= ctl.len() {
            let cmsg_len = u64::from_le_bytes(ctl[pos..pos + 8].try_into().unwrap()) as usize;
            let cmsg_level = i32::from_le_bytes(ctl[pos + 8..pos + 12].try_into().unwrap());
            let cmsg_type = i32::from_le_bytes(ctl[pos + 12..pos + 16].try_into().unwrap());
            if cmsg_len < 16 || pos + cmsg_len > ctl.len() {
                return errno::neg(EINVAL);
            }
            if cmsg_level == SOL_SOCKET && cmsg_type == SCM_RIGHTS {
                let data = &ctl[pos + 16..pos + cmsg_len];
                for chunk in data.chunks_exact(4) {
                    rights_fds.push(i32::from_le_bytes(chunk.try_into().unwrap()));
                }
            } else if cmsg_level == SOL_SOCKET && cmsg_type == SCM_CREDENTIALS {
                let data = &ctl[pos + 16..pos + cmsg_len];
                if data.len() < 12 {
                    return errno::neg(EINVAL);
                }
                let c_pid = i32::from_le_bytes(data[0..4].try_into().unwrap());
                let c_uid = u32::from_le_bytes(data[4..8].try_into().unwrap());
                let c_gid = u32::from_le_bytes(data[8..12].try_into().unwrap());
                explicit_cred = Some((c_pid, c_uid, c_gid));
            }
            let step = (cmsg_len + 7) & !7;
            if step == 0 {
                break;
            }
            pos = pos.saturating_add(step);
        }
        if !rights_fds.is_empty() && kernel.vma.has_buffered_shared_mappings() {
            for &rfd in &rights_fds {
                if let Some(hp) = kernel.fs.fd_host_path(rfd) {
                    kernel.vma.flush_shared_for_path(mem, &hp);
                }
            }
        }
        if let Some(res) = kernel
            .fs
            .unix_socket_sendmsg_host(sockfd, &payload, &rights_fds, flags)
        {
            return match res {
                Ok(sent) => {
                    if sent > 0 {
                        if let Some(prog_id) = kernel.fs.unix_socket_peer_bpf_prog(sockfd) {
                            let _ = kernel.bpf.lock().unwrap().run_socket_filter(
                                prog_id,
                                &payload[..sent.min(payload.len())],
                            );
                        }
                    }
                    sent as i64
                }
                Err(e) => errno::neg(e),
            };
        }
        if !rights_fds.is_empty() {
            if let Err(e) = kernel.fs.unix_socket_push_rights(sockfd, &rights_fds) {
                return errno::neg(e);
            }
        }
    } else if kernel.fs.is_unix_socket(sockfd) {
        if kernel.vma.has_buffered_shared_mappings() {
            kernel.vma.flush_all_shared(mem);
        }
        if let Some(res) = kernel
            .fs
            .unix_socket_sendmsg_host(sockfd, &payload, &[], flags)
        {
            return match res {
                Ok(sent) => {
                    if sent > 0 {
                        if let Some(prog_id) = kernel.fs.unix_socket_peer_bpf_prog(sockfd) {
                            let _ = kernel.bpf.lock().unwrap().run_socket_filter(
                                prog_id,
                                &payload[..sent.min(payload.len())],
                            );
                        }
                    }
                    sent as i64
                }
                Err(e) => errno::neg(e),
            };
        }
    }

    if kernel.fs.is_unix_socket(sockfd) {
        let sender_cred = explicit_cred.unwrap_or_else(|| {
            let uns = kernel.user_ns.lock().unwrap();
            (kernel.config.pid as i32, uns.euid, uns.egid)
        });
        kernel.fs.unix_socket_push_cred(sockfd, sender_cred);
    }

    if let Some(res) = kernel
        .fs
        .unix_socket_send(sockfd, &payload, (flags & MSG_DONTWAIT) != 0)
    {
        return match res {
            Ok(sent) => {
                if sent > 0 {
                    if let Some(prog_id) = kernel.fs.unix_socket_peer_bpf_prog(sockfd) {
                        let _ = kernel.bpf.lock().unwrap().run_socket_filter(
                            prog_id,
                            &payload[..sent.min(payload.len())],
                        );
                    }
                }
                sent as i64
            }
            Err(e) => errno::neg(e),
        };
    }

    if kernel.fs.is_valid_fd(sockfd)
        && !kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.virt_socket_info(sockfd).is_none()
    {
        return errno::neg(ENOTSOCK);
    }
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_SENDMSG);
    };
    let Some((sock_id, sock_nb)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let nonblocking = sock_nb || (flags & MSG_DONTWAIT) != 0;
    let dest = if hdr.msg_name != 0 && hdr.msg_namelen > 0 {
        match read_guest_sockaddr(mem, hdr.msg_name, hdr.msg_namelen) {
            Ok(a) => Some(a),
            Err(e) => return errno::neg(e),
        }
    } else {
        None
    };
    let res = net.sendto_wait_interruptible(
        sock_id,
        &payload,
        dest,
        (flags & MSG_MORE) != 0,
        nonblocking,
        || {
            kernel.futex.is_exiting()
                || kernel.is_timed_out()
                || kernel
                    .signals
                    .has_unblocked_pending(kernel.tid, kernel.sigmask)
        },
    );
    match res {
        Ok((sent, wake)) => {
            if let Some(peer) = wake {
                net.wake_sock(peer);
            } else {
                net.wake_all();
            }
            sent as i64
        }
        Err(e) => {
            const MSG_NOSIGNAL_LOCAL: u32 = 0x4000;
            if e == EPIPE && (flags & MSG_NOSIGNAL_LOCAL) == 0 {
                kernel.signals.queue_to_thread(
                    kernel.tid,
                    PendingSignal {
                        signum: hypercage_abi::syscall::SIGPIPE,
                        si_code: SI_USER,
                        si_pid: kernel.config.pid as i32,
                        si_uid: kernel.config.uid,
                        si_value: None,
                        si_sigsys: None,
                    },
                );
            }
            if e == EPERM {
                kernel.stats.record_denied(SYS_SENDMSG);
            }
            errno::neg(e)
        }
    }
}

fn sys_recvmsg<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    sockfd: i32,
    msg_addr: u64,
    flags: u32,
) -> i64 {
    if msg_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mut raw_hdr = [0u8; LinuxMsghdr::SIZE];
    if mem.read_bytes(msg_addr, &mut raw_hdr).is_err() {
        return errno::neg(EFAULT);
    }
    let mut hdr = LinuxMsghdr::from_bytes(&raw_hdr);
    if hdr.msg_iovlen > 1024 {
        return errno::neg(hypercage_abi::errno::EMSGSIZE);
    }
    let mut iovs = Vec::with_capacity(hdr.msg_iovlen as usize);
    let mut total_cap = 0usize;
    for i in 0..hdr.msg_iovlen {
        let Some(entry_addr) = hdr.msg_iov.checked_add(i * LinuxIovec::SIZE as u64) else {
            return errno::neg(EFAULT);
        };
        let mut raw_iov = [0u8; LinuxIovec::SIZE];
        if mem.read_bytes(entry_addr, &mut raw_iov).is_err() {
            return errno::neg(EFAULT);
        }
        let iov = LinuxIovec::from_bytes(&raw_iov);
        total_cap = total_cap.saturating_add(iov.iov_len as usize).min(MAX_IO_CHUNK);
        iovs.push(iov);
    }

    let peek = (flags & MSG_PEEK) != 0;
    let trunc = (flags & MSG_TRUNC) != 0;
    let (data, ret_len, was_trunc, peer, recv_rights, recv_cred) = if kernel.fs.is_unix_socket(sockfd) {
        const MSG_OOB: u32 = 1;
        const MSG_ERRQUEUE: u32 = 0x2000;
        if (flags & MSG_OOB) != 0 {
            return errno::neg(EINVAL);
        }
        if (flags & MSG_ERRQUEUE) != 0 {
            return errno::neg(EAGAIN);
        }
        let mut tmp = vec![0u8; total_cap];
        let cloexec = (flags & MSG_CMSG_CLOEXEC) != 0;
        if let Some(host_res) = kernel
            .fs
            .unix_socket_recvmsg_host(sockfd, &mut tmp, flags, cloexec)
        {
            match host_res {
                Ok((rlen, truncated, rfds, cred)) => {
                    let mut copy_n = rlen.min(total_cap);
                    let mut out_len = rlen;
                    if copy_n > 0 {
                        if let Some(id) = kernel.fs.unix_socket_rx_bpf_prog(sockfd) {
                            if id >= 0x8000_0000 {
                                let filter = kernel
                                    .cbpf_socket_filters
                                    .lock()
                                    .unwrap()
                                    .get(&id)
                                    .cloned();
                                if let Some(prog) = filter {
                                    let keep = prog.evaluate(&tmp[..copy_n]) as usize;
                                    if keep == 0 {
                                        for rfd in rfds {
                                            let _ = kernel.fs.close(rfd);
                                        }
                                        return errno::neg(EAGAIN);
                                    }
                                    copy_n = copy_n.min(keep);
                                    out_len = out_len.min(keep);
                                }
                            }
                        }
                    }
                    tmp.truncate(copy_n);
                    let mapped_cred = cred.map(|(pid, uid, gid)| {
                        if !kernel.config.transparent_root || cfg!(target_os = "macos") {
                            (pid, kernel.config.uid, kernel.config.gid)
                        } else {
                            (pid, uid, gid)
                        }
                    });
                    let bridged_peer = kernel.fs.unix_socket_inet_addrs(sockfd).map(|(_, p)| p);
                    (tmp, out_len, truncated, bridged_peer, rfds, mapped_cred)
                }
                Err(e) => return errno::neg(e),
            }
        } else {
            match kernel.fs.unix_socket_recv_ex(
                sockfd,
                &mut tmp,
                (flags & MSG_DONTWAIT) != 0,
                peek,
                trunc,
            ) {
                Some(Ok((rlen, truncated))) => {
                    let mut copy_n = rlen.min(total_cap);
                    let mut out_len = rlen;
                    if copy_n > 0 {
                        if let Some(id) = kernel.fs.unix_socket_rx_bpf_prog(sockfd) {
                            if id >= 0x8000_0000 {
                                let filter = kernel
                                    .cbpf_socket_filters
                                    .lock()
                                    .unwrap()
                                    .get(&id)
                                    .cloned();
                                if let Some(prog) = filter {
                                    let keep = prog.evaluate(&tmp[..copy_n]) as usize;
                                    if keep == 0 {
                                        let rfds = kernel.fs.unix_socket_pop_rights(sockfd, peek, cloexec);
                                        for rfd in rfds {
                                            let _ = kernel.fs.close(rfd);
                                        }
                                        return errno::neg(EAGAIN);
                                    }
                                    copy_n = copy_n.min(keep);
                                    out_len = out_len.min(keep);
                                }
                            }
                        }
                    }
                    tmp.truncate(copy_n);
                    let rfds = kernel.fs.unix_socket_pop_rights(sockfd, peek, cloexec);
                    let queued_cred = kernel.fs.unix_socket_pop_cred(sockfd, peek);
                    let want_passcred = kernel.fs.unix_socket_passcred(sockfd);
                    let cred = if want_passcred && out_len > 0 {
                        Some(queued_cred.unwrap_or_else(|| {
                            let uns = kernel.user_ns.lock().unwrap();
                            let peer_pid = kernel
                                .fs
                                .unix_socket_get_peercred(sockfd)
                                .map(|(p, _, _)| p)
                                .unwrap_or(kernel.config.pid as i32);
                            (peer_pid, uns.euid, uns.egid)
                        }))
                    } else {
                        None
                    };
                    (tmp, out_len, truncated, None, rfds, cred)
                }
                Some(Err(e)) => return errno::neg(e),
                None => return errno::neg(EBADF),
            }
        }
    } else if kernel.fs.is_netlink_socket(sockfd) {
        match kernel.fs.netlink_recv_blocking(sockfd, flags, || {
            kernel.futex.is_exiting()
                || kernel.is_timed_out()
                || kernel
                    .signals
                    .has_unblocked_pending(kernel.tid, kernel.sigmask)
        }) {
            Ok(d) => {
                let full_len = d.len();
                let was_t = full_len > total_cap;
                let mut out = d;
                out.truncate(total_cap);
                let ret_l = if trunc { full_len } else { out.len() };
                if hdr.msg_name != 0 && hdr.msg_namelen >= 12 {
                    let mut sa = [0u8; 12];
                    sa[0..2].copy_from_slice(&AF_NETLINK.to_le_bytes());
                    let _ = mem.write_bytes(hdr.msg_name, &sa);
                    hdr.msg_namelen = 12;
                    let _ = mem.write_u32(msg_addr + 8, 12);
                }
                (out, ret_l, was_t, None, Vec::new(), None)
            }
            Err(e) => return errno::neg(e),
        }
    } else {
        if kernel.fs.is_valid_fd(sockfd) && kernel.fs.virt_socket_info(sockfd).is_none() {
            return errno::neg(ENOTSOCK);
        }
        let Some(net) = kernel.fs.virt_net() else {
            return deny_net_fallback(kernel, SYS_RECVMSG);
        };
        let Some((sock_id, sock_nb)) = kernel.fs.virt_socket_info(sockfd) else {
            return errno::neg(EBADF);
        };
        let nonblocking = sock_nb || (flags & MSG_DONTWAIT) != 0;
        match net.recvfrom_wait_interruptible(sock_id, total_cap, nonblocking, peek, || {
            kernel.futex.is_exiting()
                || kernel.is_timed_out()
                || kernel
                    .signals
                    .has_unblocked_pending(kernel.tid, kernel.sigmask)
        }) {
            Ok((d, p)) => {
                let l = d.len();
                (d, l, false, p, Vec::new(), None)
            }
            Err(e) => return errno::neg(e),
        }
    };

    let mut off = 0usize;
    for iov in &iovs {
        if off >= data.len() {
            break;
        }
        let take = (iov.iov_len as usize).min(data.len() - off);
        if take > 0 && mem.write_bytes(iov.iov_base, &data[off..off + take]).is_err() {
            return errno::neg(EFAULT);
        }
        off += take;
    }

    if let Some(peer_addr) = peer {
        if hdr.msg_name != 0 && hdr.msg_namelen > 0 {
            let namelen_addr = msg_addr + 8;
            if let Err(e) = write_guest_sockaddr(mem, peer_addr, hdr.msg_name, namelen_addr) {
                return errno::neg(e);
            }
            if let Ok(updated_len) = mem.read_u32(namelen_addr) {
                hdr.msg_namelen = updated_len;
            }
        }
    }
    let mut out_flags: i32 = if was_trunc { MSG_TRUNC as i32 } else { 0 };
    if !recv_rights.is_empty() || recv_cred.is_some() {
        let mut ctl = Vec::new();
        let mut truncated_cmsg = false;
        let max_ctl = hdr.msg_controllen as usize;
        if let Some((pid, uid, gid)) = recv_cred {
            let cmsg_len = 16 + 12; // cmsghdr + struct ucred (pid, uid, gid)
            let cmsg_space = (cmsg_len + 7) & !7; // 32 bytes
            if hdr.msg_control != 0 && ctl.len() + cmsg_len <= max_ctl {
                let base = ctl.len();
                let write_sz = cmsg_space.min(max_ctl - base);
                ctl.resize(base + write_sz, 0);
                ctl[base..base + 8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
                ctl[base + 8..base + 12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
                ctl[base + 12..base + 16].copy_from_slice(&SCM_CREDENTIALS.to_le_bytes());
                ctl[base + 16..base + 20].copy_from_slice(&pid.to_le_bytes());
                ctl[base + 20..base + 24].copy_from_slice(&uid.to_le_bytes());
                ctl[base + 24..base + 28].copy_from_slice(&gid.to_le_bytes());
            } else {
                truncated_cmsg = true;
            }
        }
        if !recv_rights.is_empty() {
            let data_bytes = recv_rights.len() * 4;
            let cmsg_len = 16 + data_bytes;
            let cmsg_space = (cmsg_len + 7) & !7;
            if hdr.msg_control != 0 && ctl.len() + cmsg_len <= max_ctl {
                let base = ctl.len();
                let write_sz = cmsg_space.min(max_ctl - base);
                ctl.resize(base + write_sz, 0);
                ctl[base..base + 8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
                ctl[base + 8..base + 12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
                ctl[base + 12..base + 16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
                for (i, &rfd) in recv_rights.iter().enumerate() {
                    ctl[base + 16 + i * 4..base + 20 + i * 4].copy_from_slice(&rfd.to_le_bytes());
                }
            } else {
                for rfd in recv_rights {
                    let _ = kernel.fs.close(rfd);
                }
                truncated_cmsg = true;
            }
        }
        if !ctl.is_empty() {
            if mem.write_bytes(hdr.msg_control, &ctl).is_err() {
                return errno::neg(EFAULT);
            }
            hdr.msg_controllen = ctl.len() as u64;
        } else {
            hdr.msg_controllen = 0;
        }
        if truncated_cmsg {
            out_flags |= MSG_CTRUNC as i32;
        }
    } else {
        hdr.msg_controllen = 0;
    }
    hdr.msg_flags = out_flags;
    if mem.write_bytes(msg_addr, &hdr.to_bytes()).is_err() {
        return errno::neg(EFAULT);
    }
    ret_len as i64
}

fn sys_getsockname<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    sockfd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
) -> i64 {
    if let Some(err) = check_non_socket_fd(kernel, sockfd) {
        return err;
    }
    if addr_ptr == 0 || addrlen_ptr == 0 || !kernel.vma.is_range_writable(addrlen_ptr, 4) {
        return errno::neg(EFAULT);
    }
    let Ok(raw_len) = mem.read_u32(addrlen_ptr) else {
        return errno::neg(EFAULT);
    };
    if (raw_len as i32) < 0 {
        return errno::neg(EINVAL);
    }
    if raw_len > 0 && !kernel.vma.is_range_writable(addr_ptr, u64::from(raw_len).min(128)) {
        return errno::neg(EFAULT);
    }
    if kernel.fs.is_netlink_socket(sockfd) {
        if let Ok((nl_pid, nl_groups)) = kernel.fs.netlink_getsockname(sockfd) {
            let mut sa = [0u8; 12];
            sa[0..2].copy_from_slice(&AF_NETLINK.to_le_bytes());
            sa[4..8].copy_from_slice(&nl_pid.to_le_bytes());
            sa[8..12].copy_from_slice(&nl_groups.to_le_bytes());
            let copy = (raw_len as usize).min(12);
            if copy > 0 && mem.write_bytes(addr_ptr, &sa[..copy]).is_err() {
                return errno::neg(EFAULT);
            }
            if mem.write_u32(addrlen_ptr, 12).is_err() {
                return errno::neg(EFAULT);
            }
            return 0;
        }
        return errno::neg(ENOTSOCK);
    }
    if kernel.fs.is_unix_socket(sockfd) {
        if let Some((local_addr, _)) = kernel.fs.unix_socket_inet_addrs(sockfd) {
            return match write_guest_sockaddr(mem, local_addr, addr_ptr, addrlen_ptr) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            };
        }
        if addr_ptr != 0 && addrlen_ptr != 0 {
            let Ok(avail) = mem.read_u32(addrlen_ptr) else {
                return errno::neg(EFAULT);
            };
            let mut sun = Vec::with_capacity(110);
            sun.extend_from_slice(&AF_UNIX.to_le_bytes());
            if let Some(bp) = kernel.fs.unix_socket_bound_path(sockfd) {
                let take = bp.len().min(108);
                sun.extend_from_slice(&bp[..take]);
            }
            let copy = (avail as usize).min(sun.len());
            if copy > 0 && mem.write_bytes(addr_ptr, &sun[..copy]).is_err() {
                return errno::neg(EFAULT);
            }
            if mem.write_u32(addrlen_ptr, sun.len() as u32).is_err() {
                return errno::neg(EFAULT);
            }
        }
        return 0;
    }
    if kernel.fs.is_valid_fd(sockfd)
        && !kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.virt_socket_info(sockfd).is_none()
    {
        return errno::neg(ENOTSOCK);
    }
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_GETSOCKNAME);
    };
    let Some((sock_id, _)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let addr = match net.router.lock().unwrap().getsockname(sock_id) {
        Ok(a) => a,
        Err(e) => return errno::neg(e),
    };
    match write_guest_sockaddr(mem, addr, addr_ptr, addrlen_ptr) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_getpeername<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    sockfd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
) -> i64 {
    if let Some(err) = check_non_socket_fd(kernel, sockfd) {
        return err;
    }
    if addr_ptr == 0 || addrlen_ptr == 0 || !kernel.vma.is_range_writable(addrlen_ptr, 4) {
        return errno::neg(EFAULT);
    }
    let Ok(raw_len) = mem.read_u32(addrlen_ptr) else {
        return errno::neg(EFAULT);
    };
    if (raw_len as i32) < 0 {
        return errno::neg(EINVAL);
    }
    if raw_len > 0 && !kernel.vma.is_range_writable(addr_ptr, u64::from(raw_len).min(128)) {
        return errno::neg(EFAULT);
    }
    if kernel.fs.is_netlink_socket(sockfd) {
        if let Ok((nl_pid, nl_groups)) = kernel.fs.netlink_getsockname(sockfd) {
            let mut sa = [0u8; 12];
            sa[0..2].copy_from_slice(&AF_NETLINK.to_le_bytes());
            sa[4..8].copy_from_slice(&nl_pid.to_le_bytes());
            sa[8..12].copy_from_slice(&nl_groups.to_le_bytes());
            let copy = (raw_len as usize).min(12);
            if copy > 0 && mem.write_bytes(addr_ptr, &sa[..copy]).is_err() {
                return errno::neg(EFAULT);
            }
            if mem.write_u32(addrlen_ptr, 12).is_err() {
                return errno::neg(EFAULT);
            }
            return 0;
        }
        return errno::neg(ENOTSOCK);
    }
    if kernel.fs.is_unix_socket(sockfd) {
        if let Some((_, peer_addr)) = kernel.fs.unix_socket_inet_addrs(sockfd) {
            return match write_guest_sockaddr(mem, peer_addr, addr_ptr, addrlen_ptr) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            };
        }
        if addr_ptr != 0 && addrlen_ptr != 0 {
            let Ok(avail) = mem.read_u32(addrlen_ptr) else {
                return errno::neg(EFAULT);
            };
            let mut sun = Vec::with_capacity(110);
            sun.extend_from_slice(&AF_UNIX.to_le_bytes());
            if let Some(bp) = kernel.fs.unix_socket_bound_path(sockfd) {
                let take = bp.len().min(108);
                sun.extend_from_slice(&bp[..take]);
            }
            let copy = (avail as usize).min(sun.len());
            if copy > 0 && mem.write_bytes(addr_ptr, &sun[..copy]).is_err() {
                return errno::neg(EFAULT);
            }
            if mem.write_u32(addrlen_ptr, sun.len() as u32).is_err() {
                return errno::neg(EFAULT);
            }
        }
        return 0;
    }
    if kernel.fs.is_valid_fd(sockfd)
        && !kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.virt_socket_info(sockfd).is_none()
    {
        return errno::neg(ENOTSOCK);
    }
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_GETPEERNAME);
    };
    let Some((sock_id, _)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let addr = match net.router.lock().unwrap().getpeername(sock_id) {
        Ok(a) => a,
        Err(e) => return errno::neg(e),
    };
    match write_guest_sockaddr(mem, addr, addr_ptr, addrlen_ptr) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_shutdown<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>, sockfd: i32, how: i32) -> i64 {
    if let Some(err) = check_non_socket_fd(kernel, sockfd) {
        return err;
    }
    if let Some(res) = kernel.fs.unix_socket_shutdown(sockfd, how) {
        return match res {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        };
    }
    if kernel.fs.is_valid_fd(sockfd)
        && !kernel.fs.is_unix_socket(sockfd)
        && kernel.fs.virt_socket_info(sockfd).is_none()
    {
        return errno::neg(ENOTSOCK);
    }
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_SHUTDOWN);
    };
    let Some((sock_id, _)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let how_enum = match ShutdownHow::from_linux(how) {
        Ok(h) => h,
        Err(e) => return errno::neg(e),
    };
    let res = net.router.lock().unwrap().shutdown(sock_id, how_enum);
    match res {
        Ok(()) => {
            net.wake_all();
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn read_xattr_name<M: GuestMemory>(mem: &M, name_addr: u64) -> Result<String, i32> {
    if name_addr == 0 {
        return Err(EFAULT);
    }
    match mem.read_cstr(name_addr, 256) {
        Ok(s) => Ok(s),
        Err(MemoryError::StringTooLong) => Err(ERANGE),
        Err(_) => Err(EFAULT),
    }
}

fn sys_setxattr<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &M,
    target_arg: Result<(u64, bool), i32>,
    name_addr: u64,
    val_addr: u64,
    size: u64,
    flags: i32,
) -> i64 {
    let path_owned = match target_arg {
        Ok((path_addr, nofollow)) => match read_path(mem, path_addr) {
            Ok(p) => Ok((p, nofollow)),
            Err(e) => return errno::neg(e),
        },
        Err(fd) => Err(fd),
    };
    let name = match read_xattr_name(mem, name_addr) {
        Ok(n) => n,
        Err(e) => return errno::neg(e),
    };
    if size > 65536 {
        return errno::neg(E2BIG);
    }
    let mut val = vec![0u8; size as usize];
    if size > 0 {
        if val_addr == 0 || mem.read_bytes(val_addr, &mut val).is_err() {
            return errno::neg(EFAULT);
        }
    }
    let cap_sys_admin = (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) != 0
        || kernel.in_user_ns.load(Ordering::Acquire);
    let target = match &path_owned {
        Ok((p, nf)) => {
            if let Err(e) = kernel.fs.check_not_immutable_or_append_path(AT_FDCWD, p, false) {
                return errno::neg(e);
            }
            Ok((p.as_str(), *nf))
        }
        Err(fd) => {
            if let Err(e) = kernel.fs.check_not_immutable_or_append_fd(*fd, false) {
                return errno::neg(e);
            }
            Err(*fd)
        }
    };
    match kernel.fs.xattr_set(target, &name, &val, flags, cap_sys_admin) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_getxattr<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    target_arg: Result<(u64, bool), i32>,
    name_addr: u64,
    val_addr: u64,
    size: u64,
) -> i64 {
    let path_owned = match target_arg {
        Ok((path_addr, nofollow)) => match read_path(mem, path_addr) {
            Ok(p) => Ok((p, nofollow)),
            Err(e) => return errno::neg(e),
        },
        Err(fd) => Err(fd),
    };
    let name = match read_xattr_name(mem, name_addr) {
        Ok(n) => n,
        Err(e) => return errno::neg(e),
    };
    let cap_sys_admin = (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) != 0
        || kernel.in_user_ns.load(Ordering::Acquire);
    let target = match &path_owned {
        Ok((p, nf)) => Ok((p.as_str(), *nf)),
        Err(fd) => Err(*fd),
    };
    match kernel.fs.xattr_get(target, &name, cap_sys_admin) {
        Ok(data) => {
            if size == 0 {
                return data.len() as i64;
            }
            if (size as usize) < data.len() {
                return errno::neg(ERANGE);
            }
            if val_addr == 0 || mem.write_bytes(val_addr, &data).is_err() {
                return errno::neg(EFAULT);
            }
            data.len() as i64
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_listxattr<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    target_arg: Result<(u64, bool), i32>,
    list_addr: u64,
    size: u64,
) -> i64 {
    let path_owned = match target_arg {
        Ok((path_addr, nofollow)) => match read_path(mem, path_addr) {
            Ok(p) => Ok((p, nofollow)),
            Err(e) => return errno::neg(e),
        },
        Err(fd) => Err(fd),
    };
    let target = match &path_owned {
        Ok((p, nf)) => Ok((p.as_str(), *nf)),
        Err(fd) => Err(*fd),
    };
    match kernel.fs.xattr_list(target) {
        Ok(data) => {
            if size == 0 {
                return data.len() as i64;
            }
            if (size as usize) < data.len() {
                return errno::neg(ERANGE);
            }
            if !data.is_empty() && (list_addr == 0 || mem.write_bytes(list_addr, &data).is_err()) {
                return errno::neg(EFAULT);
            }
            data.len() as i64
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_removexattr<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &M,
    target_arg: Result<(u64, bool), i32>,
    name_addr: u64,
) -> i64 {
    let path_owned = match target_arg {
        Ok((path_addr, nofollow)) => match read_path(mem, path_addr) {
            Ok(p) => Ok((p, nofollow)),
            Err(e) => return errno::neg(e),
        },
        Err(fd) => Err(fd),
    };
    let name = match read_xattr_name(mem, name_addr) {
        Ok(n) => n,
        Err(e) => return errno::neg(e),
    };
    let cap_sys_admin = (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) != 0
        || kernel.in_user_ns.load(Ordering::Acquire);
    let target = match &path_owned {
        Ok((p, nf)) => {
            if let Err(e) = kernel.fs.check_not_immutable_or_append_path(AT_FDCWD, p, false) {
                return errno::neg(e);
            }
            Ok((p.as_str(), *nf))
        }
        Err(fd) => {
            if let Err(e) = kernel.fs.check_not_immutable_or_append_fd(*fd, false) {
                return errno::neg(e);
            }
            Err(*fd)
        }
    };
    match kernel.fs.xattr_remove(target, &name, cap_sys_admin) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_futimesat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    dirfd: i32,
    path_addr: u64,
    times_addr: u64,
) -> i64 {
    let path_opt = if path_addr == 0 {
        if dirfd == AT_FDCWD {
            return errno::neg(EFAULT);
        }
        None
    } else {
        match mem.read_cstr(path_addr, MAX_PATH_LEN) {
            Ok(p) => Some(p),
            Err(_) => return errno::neg(EFAULT),
        }
    };
    let times_is_now = times_addr == 0;
    let (atime, mtime) = if times_addr == 0 {
        let now = SystemTime::now();
        (Some(now), Some(now))
    } else {
        let mut raw = [0u8; 32];
        if mem.read_bytes(times_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let a_sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
        let a_usec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
        let m_sec = i64::from_le_bytes(raw[16..24].try_into().unwrap());
        let m_usec = i64::from_le_bytes(raw[24..32].try_into().unwrap());
        if !(0..1_000_000).contains(&a_usec) || !(0..1_000_000).contains(&m_usec) {
            return errno::neg(EINVAL);
        }
        let a = match parse_utimens_slot(LinuxTimespec {
            tv_sec: a_sec,
            tv_nsec: a_usec * 1000,
        }) {
            Ok(v) => v,
            Err(e) => return errno::neg(e),
        };
        let m = match parse_utimens_slot(LinuxTimespec {
            tv_sec: m_sec,
            tv_nsec: m_usec * 1000,
        }) {
            Ok(v) => v,
            Err(e) => return errno::neg(e),
        };
        (a, m)
    };
    match kernel
        .fs
        .utimensat_with_mode(dirfd, path_opt.as_deref(), atime, mtime, false, times_is_now)
    {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sched_pid_exists<R: PrivilegeRatchet>(kernel: &GuestKernel<R>, pid: i32) -> bool {
    pid == 0
        || pid == 1
        || pid == kernel.config.pid as i32
        || pid == kernel.config.ppid as i32
        || kernel.known_children.lock().unwrap().contains_key(&pid)
        || kernel.signals.has_thread(pid as u32)
        || kernel
            .process_hooks
            .as_ref()
            .is_some_and(|h| h.has_live_process(pid))
}

fn sys_sched_setparam<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    pid: i32,
    param_addr: u64,
) -> i64 {
    if pid < 0 || param_addr == 0 {
        return errno::neg(EINVAL);
    }
    let Ok(prio) = mem.read_u32(param_addr) else {
        return errno::neg(EFAULT);
    };
    if !sched_pid_exists(kernel, pid) {
        return errno::neg(ESRCH);
    }
    let is_other = pid > 0 && pid != kernel.config.pid as i32;
    if is_other && !can_sched_modify_target(kernel, pid) {
        return errno::neg(EPERM);
    }
    let policy = if is_other {
        kernel
            .child_sched_params
            .lock()
            .unwrap()
            .get(&pid)
            .map(|&(p, _)| p)
            .or_else(|| {
                kernel
                    .process_hooks
                    .as_ref()
                    .and_then(|h| h.get_process_sched_param(pid))
                    .map(|(p, _)| p)
            })
            .unwrap_or_else(|| kernel.sched_policy.load(Ordering::Acquire))
    } else {
        kernel.sched_policy.load(Ordering::Acquire)
    };
    let prio_i = prio as i32;
    let valid_prio = match policy {
        0 | 3 | 5 => prio_i == 0,
        1 | 2 => (1..=99).contains(&prio_i),
        _ => false,
    };
    if !valid_prio {
        return errno::neg(EINVAL);
    }
    if is_other {
        kernel
            .child_sched_params
            .lock()
            .unwrap()
            .insert(pid, (policy, prio_i));
        if let Some(ref hooks) = kernel.process_hooks {
            let _ = hooks.set_process_sched_param(pid, None, prio_i);
        }
    } else {
        kernel.sched_priority.store(prio_i, Ordering::Release);
    }
    0
}

fn sys_sched_setscheduler<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    pid: i32,
    policy: i32,
    param_addr: u64,
) -> i64 {
    if pid < 0 || param_addr == 0 {
        return errno::neg(EINVAL);
    }
    let Ok(prio) = mem.read_u32(param_addr) else {
        return errno::neg(EFAULT);
    };
    let reset_on_fork = (policy & 0x4000_0000) != 0;
    let base_policy = policy & !0x4000_0000; // strip SCHED_RESET_ON_FORK
    let prio_i = prio as i32;
    match base_policy {
        0 | 3 | 5 => {
            if prio_i != 0 {
                return errno::neg(EINVAL);
            }
        }
        1 | 2 => {
            if !(1..=99).contains(&prio_i) {
                return errno::neg(EINVAL);
            }
            let has_sys_nice = (kernel.cap_effective & (1u64 << 23)) != 0;
            if !has_sys_nice {
                return errno::neg(EPERM);
            }
        }
        _ => return errno::neg(EINVAL),
    }
    if !sched_pid_exists(kernel, pid) {
        return errno::neg(ESRCH);
    }
    let is_other = pid > 0 && pid != kernel.config.pid as i32;
    if is_other && !can_sched_modify_target(kernel, pid) {
        return errno::neg(EPERM);
    }
    if is_other {
        kernel
            .child_sched_params
            .lock()
            .unwrap()
            .insert(pid, (base_policy as u32, prio_i));
        if let Some(ref hooks) = kernel.process_hooks {
            let _ = hooks.set_process_sched_param(pid, Some(base_policy as u32), prio_i);
        }
    } else {
        kernel
            .sched_policy
            .store(base_policy as u32, Ordering::Release);
        kernel.sched_priority.store(prio_i, Ordering::Release);
        kernel
            .sched_reset_on_fork
            .store(reset_on_fork, Ordering::Release);
    }
    0
}

fn sys_sched_setattr<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    pid: i32,
    attr_addr: u64,
    flags: u32,
) -> i64 {
    if pid < 0 || attr_addr == 0 || flags != 0 {
        return errno::neg(EINVAL);
    }
    let Ok(size) = mem.read_u32(attr_addr) else {
        return errno::neg(EFAULT);
    };
    if !(48..=4096).contains(&size) {
        return errno::neg(E2BIG);
    }
    let mut raw = [0u8; 48];
    if mem.read_bytes(attr_addr, &mut raw).is_err() {
        return errno::neg(EFAULT);
    }
    if !sched_pid_exists(kernel, pid) {
        return errno::neg(ESRCH);
    }
    let policy = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let attr_flags = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let nice = i32::from_le_bytes(raw[16..20].try_into().unwrap());
    let priority = u32::from_le_bytes(raw[20..24].try_into().unwrap());
    let runtime = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    let deadline = u64::from_le_bytes(raw[32..40].try_into().unwrap());
    let period = u64::from_le_bytes(raw[40..48].try_into().unwrap());
    if (attr_flags & !0x7F) != 0 {
        return errno::neg(EINVAL);
    }
    let has_sys_nice = (kernel.cap_effective & (1u64 << 23)) != 0;
    match policy {
        0 | 3 | 5 => {
            if priority != 0 || !(-20..=19).contains(&nice) {
                return errno::neg(EINVAL);
            }
            let cur_nice = kernel.nice.load(Ordering::Acquire);
            if nice < cur_nice && !has_sys_nice {
                return errno::neg(EPERM);
            }
            kernel.nice.store(nice, Ordering::Release);
            kernel.sched_policy.store(policy, Ordering::Release);
            kernel.sched_priority.store(0, Ordering::Release);
            kernel
                .sched_reset_on_fork
                .store((attr_flags & 1) != 0, Ordering::Release);
            0
        }
        1 | 2 => {
            if !(1..=99).contains(&priority) {
                return errno::neg(EINVAL);
            }
            if !has_sys_nice {
                return errno::neg(EPERM);
            }
            kernel.sched_policy.store(policy, Ordering::Release);
            kernel.sched_priority.store(priority as i32, Ordering::Release);
            kernel
                .sched_reset_on_fork
                .store((attr_flags & 1) != 0, Ordering::Release);
            0
        }
        6 => {
            // SCHED_DEADLINE: runtime <= deadline <= period (when period != 0)
            if runtime == 0 || deadline == 0 || runtime > deadline {
                return errno::neg(EINVAL);
            }
            if period != 0 && deadline > period {
                return errno::neg(EINVAL);
            }
            if !has_sys_nice {
                return errno::neg(EPERM);
            }
            kernel.sched_policy.store(6, Ordering::Release);
            kernel.sched_priority.store(0, Ordering::Release);
            let eff_period = if period == 0 { deadline } else { period };
            *kernel.sched_deadline.lock().unwrap() = (runtime, deadline, eff_period);
            kernel
                .sched_reset_on_fork
                .store((attr_flags & 1) != 0, Ordering::Release);
            0
        }
        _ => errno::neg(EINVAL),
    }
}

fn sys_sched_getattr<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    pid: i32,
    attr_addr: u64,
    size: u32,
    flags: u32,
) -> i64 {
    if pid < 0 || attr_addr == 0 || size < 48 || flags != 0 {
        return errno::neg(EINVAL);
    }
    if !sched_pid_exists(kernel, pid) {
        return errno::neg(ESRCH);
    }
    let write_sz = (size as usize).min(64);
    if !kernel.vma.is_range_writable(attr_addr, write_sz as u64) {
        return errno::neg(EFAULT);
    }
    let mut raw = vec![0u8; write_sz];
    let reported_size = write_sz.min(56) as u32;
    let cur_policy = kernel.sched_policy.load(Ordering::Acquire);
    raw[0..4].copy_from_slice(&reported_size.to_le_bytes());
    raw[4..8].copy_from_slice(&cur_policy.to_le_bytes());
    let out_flags: u64 = if kernel.sched_reset_on_fork.load(Ordering::Acquire) {
        1
    } else {
        0
    };
    raw[8..16].copy_from_slice(&out_flags.to_le_bytes());
    raw[16..20].copy_from_slice(&kernel.nice.load(Ordering::Acquire).to_le_bytes());
    raw[20..24].copy_from_slice(
        &(kernel.sched_priority.load(Ordering::Acquire).max(0) as u32).to_le_bytes(),
    );
    if cur_policy == 6 {
        let (rt, dl, pr) = *kernel.sched_deadline.lock().unwrap();
        raw[24..32].copy_from_slice(&rt.to_le_bytes());
        raw[32..40].copy_from_slice(&dl.to_le_bytes());
        raw[40..48].copy_from_slice(&pr.to_le_bytes());
    }
    if mem.write_bytes(attr_addr, &raw).is_err() {
        return errno::neg(EFAULT);
    }
    0
}

fn sys_timer_create<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    clockid: i32,
    sevp_addr: u64,
    timerid_addr: u64,
) -> i64 {
    let valid_clk = matches!(
        clockid,
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME | 2 /* PROCESS_CPUTIME */ | 3 /* THREAD_CPUTIME */
    );
    if !valid_clk {
        return errno::neg(EINVAL);
    }
    if timerid_addr == 0 || !kernel.vma.is_range_writable(timerid_addr, 4) {
        return errno::neg(EFAULT);
    }
    let mut signum = 14u32; // SIGALRM default
    let mut sigev_notify = 0i32; // SIGEV_SIGNAL
    let mut sigev_value = 0u64;
    if sevp_addr != 0 {
        let mut raw = [0u8; 32];
        if mem.read_bytes(sevp_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        sigev_value = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let sigev_signo = i32::from_le_bytes(raw[8..12].try_into().unwrap());
        sigev_notify = i32::from_le_bytes(raw[12..16].try_into().unwrap());
        if !matches!(sigev_notify, 0 | 1 | 2 | 4) {
            return errno::neg(EINVAL);
        }
        if sigev_notify == 0 || sigev_notify == 4 {
            if !(1..=64).contains(&sigev_signo) {
                return errno::neg(EINVAL);
            }
            signum = sigev_signo as u32;
        }
    }
    let id = kernel.next_posix_timer_id.fetch_add(1, Ordering::SeqCst);
    if mem.write_u32(timerid_addr, id as u32).is_err() {
        return errno::neg(EFAULT);
    }
    kernel.posix_timers.lock().unwrap().insert(
        id,
        PosixTimer {
            clockid,
            signum,
            sigev_notify,
            sigev_value,
            value_ns: 0,
            interval_ns: 0,
            armed_at: None,
            abs_realtime_ns: None,
            overrun: Arc::new(std::sync::atomic::AtomicI32::new(0)),
        },
    );
    0
}

fn posix_timer_remaining_ns(t: &PosixTimer) -> u64 {
    let Some(armed) = t.armed_at else {
        return 0;
    };
    if t.value_ns == 0 {
        return 0;
    }
    let elapsed = armed.elapsed().as_nanos() as u64;
    if elapsed < t.value_ns {
        t.value_ns - elapsed
    } else if t.interval_ns > 0 {
        let past = elapsed - t.value_ns;
        t.interval_ns - (past % t.interval_ns)
    } else {
        0
    }
}

fn sys_timer_settime<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    timerid: i32,
    flags: i32,
    new_addr: u64,
    old_addr: u64,
) -> i64 {
    if (flags & !TIMER_ABSTIME) != 0 {
        return errno::neg(EINVAL);
    }
    if new_addr == 0 {
        return errno::neg(EINVAL);
    }
    let mut raw_new = [0u8; LinuxItimerspec::SIZE];
    if mem.read_bytes(new_addr, &mut raw_new).is_err() {
        return errno::neg(EFAULT);
    }
    let spec = LinuxItimerspec::from_bytes(&raw_new);
    let val_dur = match timespec_to_duration(&spec.it_value) {
        Ok(d) => d,
        Err(e) => return errno::neg(e),
    };
    let int_dur = match timespec_to_duration(&spec.it_interval) {
        Ok(d) => d,
        Err(e) => return errno::neg(e),
    };
    let (signum, sigev_notify, sigev_value, overrun_arc, immediate_fire, next_delay, cpu_clock) = {
        let mut timers = kernel.posix_timers.lock().unwrap();
        let Some(t) = timers.get_mut(&timerid) else {
            return errno::neg(EINVAL);
        };
        if old_addr != 0 {
            let rem = posix_timer_remaining_ns(t);
            let old = LinuxItimerspec {
                it_interval: LinuxTimespec {
                    tv_sec: (t.interval_ns / 1_000_000_000) as i64,
                    tv_nsec: (t.interval_ns % 1_000_000_000) as i64,
                },
                it_value: LinuxTimespec {
                    tv_sec: (rem / 1_000_000_000) as i64,
                    tv_nsec: (rem % 1_000_000_000) as i64,
                },
            };
            if mem.write_bytes(old_addr, &old.to_bytes()).is_err() {
                return errno::neg(EFAULT);
            }
        }
        t.overrun.store(0, Ordering::Release);
        let interval_ns = int_dur.as_nanos().min(u64::MAX as u128) as u64;
        let clockid = t.clockid;
        let build_cpu_reader = || -> Option<crate::sync::CpuClockReader> {
            let hooks = kernel.process_hooks.as_ref().map(Arc::clone)?;
            match clockid {
                2 /* CLOCK_PROCESS_CPUTIME_ID */ => Some(Arc::new(move || {
                    hooks.read_host_process_cputime().map(|(s, ns)| {
                        (s.max(0) as u128) * 1_000_000_000 + (ns.clamp(0, 999_999_999) as u128)
                    })
                })),
                3 /* CLOCK_THREAD_CPUTIME_ID */ => {
                    let host_tid = kernel
                        .thread_host_tids
                        .lock()
                        .unwrap()
                        .get(&kernel.tid)
                        .copied()
                        .unwrap_or(0);
                    if host_tid <= 0 {
                        return None;
                    }
                    Some(Arc::new(move || {
                        hooks.read_host_tid_cputime(host_tid).map(|(s, ns)| {
                            (s.max(0) as u128) * 1_000_000_000 + (ns.clamp(0, 999_999_999) as u128)
                        })
                    }))
                }
                _ => None,
            }
        };
        if val_dur.is_zero() {
            t.value_ns = 0;
            t.interval_ns = interval_ns;
            t.armed_at = None;
            t.abs_realtime_ns = None;
            (t.signum, t.sigev_notify, t.sigev_value, Arc::clone(&t.overrun), false, None, None)
        } else if (flags & TIMER_ABSTIME) != 0 {
            let now = match clockid {
                CLOCK_REALTIME => kernel.vtime.lock().unwrap().realtime_now_dur(),
                2 | 3 => match compute_guest_clock_timespec(kernel, clockid) {
                    Ok(ts) => Duration::new(
                        ts.tv_sec.max(0) as u64,
                        ts.tv_nsec.clamp(0, 999_999_999) as u32,
                    ),
                    Err(_) => kernel.start_instant.elapsed(),
                },
                CLOCK_BOOTTIME => {
                    let (s, ns) = kernel
                        .vtime
                        .lock()
                        .unwrap()
                        .apply_boottime(kernel.monotonic_now());
                    Duration::new(s.max(0) as u64, ns.clamp(0, 999_999_999) as u32)
                }
                _ => {
                    let (s, ns) = kernel
                        .vtime
                        .lock()
                        .unwrap()
                        .apply_mono(kernel.monotonic_now());
                    Duration::new(s.max(0) as u64, ns.clamp(0, 999_999_999) as u32)
                }
            };
            if val_dur <= now {
                let past_ns = now.saturating_sub(val_dur).as_nanos();
                if interval_ns > 0 {
                    let ov = (past_ns / u128::from(interval_ns)).min(i32::MAX as u128) as i32;
                    t.overrun.store(ov, Ordering::Release);
                }
                t.value_ns = interval_ns;
                t.interval_ns = interval_ns;
                t.armed_at = if interval_ns > 0 { Some(Instant::now()) } else { None };
                t.abs_realtime_ns = if clockid == CLOCK_REALTIME && interval_ns > 0 {
                    Some(now.as_nanos() as i128 + i128::from(interval_ns))
                } else {
                    None
                };
                let nd = if interval_ns > 0 {
                    Some(int_dur.max(Duration::from_millis(1)))
                } else {
                    None
                };
                let cc = if interval_ns > 0 {
                    build_cpu_reader().map(|r| (now.as_nanos().saturating_add(int_dur.as_nanos()), r))
                } else {
                    None
                };
                (t.signum, t.sigev_notify, t.sigev_value, Arc::clone(&t.overrun), true, nd, cc)
            } else {
                let rem = val_dur.saturating_sub(now);
                t.value_ns = rem.as_nanos().min(u64::MAX as u128) as u64;
                t.interval_ns = interval_ns;
                t.armed_at = Some(Instant::now());
                t.abs_realtime_ns = if clockid == CLOCK_REALTIME {
                    Some(val_dur.as_nanos() as i128)
                } else {
                    None
                };
                let cc = build_cpu_reader().map(|r| (val_dur.as_nanos(), r));
                (t.signum, t.sigev_notify, t.sigev_value, Arc::clone(&t.overrun), false, Some(rem), cc)
            }
        } else {
            t.value_ns = val_dur.as_nanos().min(u64::MAX as u128) as u64;
            t.interval_ns = interval_ns;
            t.armed_at = Some(Instant::now());
            t.abs_realtime_ns = None;
            let cc = build_cpu_reader().and_then(|r| {
                let cur = r()?;
                Some((cur.saturating_add(val_dur.as_nanos()), r))
            });
            (t.signum, t.sigev_notify, t.sigev_value, Arc::clone(&t.overrun), false, Some(val_dur), cc)
        }
    };
    if sigev_notify != 1 {
        if immediate_fire {
            kernel.signals.queue_to_process(PendingSignal {
                signum,
                si_code: SI_TIMER,
                si_pid: 0,
                si_uid: 0,
                si_value: Some(sigev_value),
                si_sigsys: None,
            });
            kernel.alarm.kick_now();
        }
        kernel.alarm.set_posix_timer(
            timerid,
            next_delay,
            int_dur,
            signum,
            sigev_value,
            overrun_arc,
            cpu_clock,
        );
    } else {
        kernel.alarm.cancel_posix_timer(timerid);
    }
    0
}

fn sys_timer_gettime<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    timerid: i32,
    curr_addr: u64,
) -> i64 {
    if curr_addr == 0 || !kernel.vma.is_range_writable(curr_addr, LinuxItimerspec::SIZE as u64) {
        return errno::neg(EFAULT);
    }
    let timers = kernel.posix_timers.lock().unwrap();
    let Some(t) = timers.get(&timerid) else {
        return errno::neg(EINVAL);
    };
    let rem = posix_timer_remaining_ns(t);
    let out = LinuxItimerspec {
        it_interval: LinuxTimespec {
            tv_sec: (t.interval_ns / 1_000_000_000) as i64,
            tv_nsec: (t.interval_ns % 1_000_000_000) as i64,
        },
        it_value: LinuxTimespec {
            tv_sec: (rem / 1_000_000_000) as i64,
            tv_nsec: (rem % 1_000_000_000) as i64,
        },
    };
    if mem.write_bytes(curr_addr, &out.to_bytes()).is_err() {
        errno::neg(EFAULT)
    } else {
        0
    }
}

fn sys_rt_sigqueueinfo<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    tgid: i32,
    sig: u32,
    uinfo_addr: u64,
) -> SyscallOutcome {
    if sig > 64 {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    if uinfo_addr == 0 {
        return SyscallOutcome::Continue(errno::neg(EFAULT));
    }
    let mut raw_si = [0u8; LinuxSigInfo::SIZE];
    if mem.read_bytes(uinfo_addr, &mut raw_si).is_err() {
        return SyscallOutcome::Continue(errno::neg(EFAULT));
    }
    let si_code = i32::from_le_bytes(raw_si[8..12].try_into().unwrap());
    let si_val = u64::from_le_bytes(raw_si[24..32].try_into().unwrap());
    let self_pid = kernel.config.pid as i32;
    let is_self_thread = tgid == self_pid || (tgid > 0 && kernel.signals.has_thread(tgid as u32));
    if (si_code >= 0 || si_code == SI_TKILL) && !is_self_thread {
        return SyscallOutcome::Continue(errno::neg(EPERM));
    }
    if is_self_thread {
        if sig > 0 {
            let pending = PendingSignal {
                signum: sig,
                si_code,
                si_pid: self_pid,
                si_uid: kernel.config.uid,
                si_value: Some(si_val),
                si_sigsys: None,
            };
            if tgid == self_pid {
                kernel.signals.queue_to_process(pending);
            } else {
                let _ = kernel.signals.queue_to_thread(tgid as u32, pending);
            }
            kernel.futex.notify_signals();
            kernel.fs.event_bus().notify();
        }
        SyscallOutcome::Continue(0)
    } else if tgid <= 0 {
        SyscallOutcome::Continue(errno::neg(ESRCH))
    } else if let Err(e) = kernel.fs.check_landlock_signal(tgid) {
        SyscallOutcome::Continue(errno::neg(e))
    } else {
        SyscallOutcome::Kill(KillRequest {
            pid: tgid,
            signum: sig,
            si_code,
            si_value: Some(si_val),
        })
    }
}

fn sys_rt_tgsigqueueinfo<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    tgid: i32,
    tid: i32,
    sig: u32,
    uinfo_addr: u64,
) -> SyscallOutcome {
    if sig > 64 || tgid <= 0 || tid <= 0 {
        return SyscallOutcome::Continue(errno::neg(EINVAL));
    }
    if uinfo_addr == 0 {
        return SyscallOutcome::Continue(errno::neg(EFAULT));
    }
    let mut raw_si = [0u8; LinuxSigInfo::SIZE];
    if mem.read_bytes(uinfo_addr, &mut raw_si).is_err() {
        return SyscallOutcome::Continue(errno::neg(EFAULT));
    }
    let si_code = i32::from_le_bytes(raw_si[8..12].try_into().unwrap());
    let si_val = u64::from_le_bytes(raw_si[24..32].try_into().unwrap());
    let self_pid = kernel.config.pid as i32;
    if (si_code >= 0 || si_code == SI_TKILL) && tgid != self_pid {
        return SyscallOutcome::Continue(errno::neg(EPERM));
    }
    if tgid == self_pid {
        if !kernel.signals.has_thread(tid as u32) {
            return SyscallOutcome::Continue(errno::neg(ESRCH));
        }
        if sig > 0 {
            let _ = kernel.signals.queue_to_thread(
                tid as u32,
                PendingSignal {
                    signum: sig,
                    si_code,
                    si_pid: self_pid,
                    si_uid: kernel.config.uid,
                    si_value: Some(si_val),
                    si_sigsys: None,
                },
            );
            kernel.futex.notify_signals();
            kernel.fs.event_bus().notify();
        }
        SyscallOutcome::Continue(0)
    } else if let Err(e) = kernel.fs.check_landlock_signal(tgid) {
        SyscallOutcome::Continue(errno::neg(e))
    } else {
        SyscallOutcome::Kill(KillRequest {
            pid: tgid,
            signum: sig,
            si_code,
            si_value: Some(si_val),
        })
    }
}

fn sys_settimeofday<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    tv_addr: u64,
    tz_addr: u64,
) -> i64 {
    let mut new_tv: Option<(i64, i64)> = None;
    if tv_addr != 0 {
        let mut raw = [0u8; 16];
        if mem.read_bytes(tv_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
        let usec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
        if sec < 0 || !(0..1_000_000).contains(&usec) {
            return errno::neg(EINVAL);
        }
        new_tv = Some((sec, usec));
    }
    if tz_addr != 0 {
        let mut raw_tz = [0u8; 8];
        if mem.read_bytes(tz_addr, &mut raw_tz).is_err() {
            return errno::neg(EFAULT);
        }
    }
    if (kernel.cap_effective & (1u64 << 25 /* CAP_SYS_TIME */)) == 0 {
        return errno::neg(EPERM);
    }
    if let Some((sec, usec)) = new_tv {
        kernel
            .vtime
            .lock()
            .unwrap()
            .set_realtime_sec_nsec(sec, usec * 1000);
        rearm_realtime_posix_timers(kernel);
        clear_vvar_tsc_valid(kernel, mem);
        kernel.fs.event_bus().notify();
    }
    0
}

fn validate_sockopt_level_and_name(
    domain: u32,
    sock_type: u32,
    level: i32,
    optname: i32,
    is_set: bool,
) -> Result<(), i32> {
    const IPPROTO_IP: i32 = 0;
    const IPPROTO_TCP: i32 = 6;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    let is_inet = domain == u32::from(hypercage_abi::syscall::AF_INET);
    let is_inet6 = domain == u32::from(hypercage_abi::syscall::AF_INET6);
    let proto_err = if is_set { ENOPROTOOPT } else { EOPNOTSUPP };
    match level {
        SOL_SOCKET => {
            if !(1..=75).contains(&optname) {
                return Err(ENOPROTOOPT);
            }
            Ok(())
        }
        IPPROTO_IP => {
            if !is_inet && !is_inet6 {
                return Err(proto_err);
            }
            if !(1..=50).contains(&optname) {
                return Err(ENOPROTOOPT);
            }
            Ok(())
        }
        IPPROTO_TCP => {
            if (!is_inet && !is_inet6) || sock_type != SOCK_STREAM as u32 {
                return Err(proto_err);
            }
            if !(1..=38).contains(&optname) {
                return Err(ENOPROTOOPT);
            }
            Ok(())
        }
        IPPROTO_UDP => {
            if (!is_inet && !is_inet6) || sock_type != SOCK_DGRAM as u32 {
                return Err(proto_err);
            }
            if optname != 1 && !(100..=104).contains(&optname) {
                return Err(ENOPROTOOPT);
            }
            Ok(())
        }
        IPPROTO_IPV6 => {
            if !is_inet6 {
                return Err(proto_err);
            }
            if !(1..=75).contains(&optname) {
                return Err(ENOPROTOOPT);
            }
            Ok(())
        }
        270 /* SOL_NETLINK */ => {
            if domain != u32::from(AF_NETLINK) {
                return Err(proto_err);
            }
            Ok(())
        }
        _ => Err(proto_err),
    }
}

fn lookup_socket_meta<R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    fd: i32,
) -> Result<(u32, u32), i32> {
    if kernel.fs.is_netlink_socket(fd) {
        return Ok((u32::from(AF_NETLINK), SOCK_RAW as u32));
    }
    if let Some(is_dgram) = kernel.fs.unix_socket_is_dgram(fd) {
        let ty = if kernel.fs.unix_socket_is_seqpacket(fd) {
            SOCK_SEQPACKET
        } else if is_dgram {
            SOCK_DGRAM
        } else {
            SOCK_STREAM
        };
        let dom = if let Some((local, _)) = kernel.fs.unix_socket_inet_addrs(fd) {
            if local.is_ipv6() {
                u32::from(hypercage_abi::syscall::AF_INET6)
            } else {
                u32::from(hypercage_abi::syscall::AF_INET)
            }
        } else {
            u32::from(AF_UNIX)
        };
        return Ok((dom, ty as u32));
    }
    if let (Some(net), Some((sock_id, _))) =
        (kernel.fs.virt_net(), kernel.fs.virt_socket_info(fd))
    {
        if let Some((dom, ty)) = net.router.lock().unwrap().socket_info(sock_id) {
            let d = match dom {
                SockDomain::Inet => u32::from(hypercage_abi::syscall::AF_INET),
                SockDomain::Inet6 => u32::from(hypercage_abi::syscall::AF_INET6),
            };
            let t = match ty {
                SockType::Stream => SOCK_STREAM as u32,
                SockType::Dgram => SOCK_DGRAM as u32,
            };
            return Ok((d, t));
        }
    }
    if kernel.fs.is_valid_fd(fd) && !kernel.fs.is_path_only_fd(fd) {
        Err(ENOTSOCK)
    } else {
        Err(EBADF)
    }
}

fn sys_setsockopt<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    fd: i32,
    level: i32,
    optname: i32,
    optval_ptr: u64,
    optlen: i32,
) -> i64 {
    let (domain, sock_type) = match lookup_socket_meta(kernel, fd) {
        Ok(m) => m,
        Err(e) => return errno::neg(e),
    };
    if optlen < 0 {
        return errno::neg(EINVAL);
    }
    if (level == hypercage_net::SOL_IP
        && matches!(
            optname,
            hypercage_net::IPT_SO_SET_REPLACE | hypercage_net::IPT_SO_SET_ADD_COUNTERS
        ))
        || (level == hypercage_net::SOL_IPV6
            && matches!(
                optname,
                hypercage_net::IP6T_SO_SET_REPLACE | hypercage_net::IP6T_SO_SET_ADD_COUNTERS
            ))
    {
        if optlen == 0 || optval_ptr == 0 || optlen > 16 * 1024 * 1024 {
            return errno::neg(EINVAL);
        }
        let mut blob = vec![0u8; optlen as usize];
        if mem.read_bytes(optval_ptr, &mut blob).is_err() {
            return errno::neg(EFAULT);
        }
        return match kernel.netfilter.lock().unwrap().setsockopt(level, optname, &blob) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        };
    }
    if optlen > 0 {
        if optval_ptr == 0 {
            return errno::neg(EFAULT);
        }
        let check_len = (optlen as usize).min(256);
        let mut tmp = vec![0u8; check_len];
        if mem.read_bytes(optval_ptr, &mut tmp).is_err() {
            return errno::neg(EFAULT);
        }
    }
    if let Err(e) = validate_sockopt_level_and_name(domain, sock_type, level, optname, true) {
        return errno::neg(e);
    }
    if level == 6 /* IPPROTO_TCP */ && optname == 31 /* TCP_ULP */ {
        // HyperCage does not load in-kernel TCP ULP modules (e.g. kTLS `"tls"`).
        return errno::neg(ENOENT);
    }
    if level == SOL_SOCKET
        && optname != 25 /* SO_BINDTODEVICE */
        && optlen < 4
        && (domain != u32::from(AF_UNIX) || optlen != 0)
    {
        return errno::neg(EINVAL);
    }
    if level == 0 /* IPPROTO_IP */ && matches!(optname, 36 /* IP_DROP_MEMBERSHIP */ | 45 /* MCAST_LEAVE_GROUP */) {
        return errno::neg(hypercage_abi::errno::EADDRNOTAVAIL);
    }
    if level == 41 /* IPPROTO_IPV6 */ && optname == 1 /* IPV6_ADDRFORM */ {
        if optlen < 4 {
            return errno::neg(EINVAL);
        }
        let Ok(v) = mem.read_u32(optval_ptr) else {
            return errno::neg(EFAULT);
        };
        if v == u32::from(hypercage_abi::syscall::AF_INET) {
            if let (Some(net), Some((sock_id, _))) =
                (kernel.fs.virt_net(), kernel.fs.virt_socket_info(fd))
            {
                let _ = net.router.lock().unwrap().set_domain_inet(sock_id);
            }
        } else {
            return errno::neg(EINVAL);
        }
    }
    if domain == u32::from(AF_UNIX) && level == SOL_SOCKET && optname == SO_PASSCRED {
        if let Ok(v) = mem.read_u32(optval_ptr) {
            let _ = kernel.fs.unix_socket_set_passcred(fd, v != 0);
        }
    }
    if level == SOL_SOCKET && optname == 26 /* SO_ATTACH_FILTER */ {
        if optlen < 16 {
            return errno::neg(EINVAL);
        }
        let prog = match crate::seccomp::GuestSocketFilter::read_from_guest(mem, optval_ptr) {
            Ok(p) => p,
            Err(e) => return errno::neg(e),
        };
        if domain == u32::from(AF_UNIX) {
            let seq = kernel
                .next_cbpf_filter_id
                .fetch_add(1, Ordering::Relaxed)
                & 0x7FFF_FFFF;
            let id = 0x8000_0000 | seq.max(1);
            kernel
                .cbpf_socket_filters
                .lock()
                .unwrap()
                .insert(id, Arc::new(prog));
            let _ = kernel.fs.unix_socket_set_bpf_prog(fd, id);
        }
        return 0;
    }
    if domain == u32::from(AF_UNIX) && level == SOL_SOCKET && optname == 50 /* SO_ATTACH_BPF */ {
        if optlen < 4 {
            return errno::neg(EINVAL);
        }
        let Ok(prog_fd) = mem.read_u32(optval_ptr) else {
            return errno::neg(EFAULT);
        };
        let Some(prog_id) = kernel.fs.bpf_obj_id(prog_fd as i32) else {
            return errno::neg(EBADF);
        };
        let _ = kernel.fs.unix_socket_set_bpf_prog(fd, prog_id);
    }
    if domain == u32::from(AF_UNIX) && level == SOL_SOCKET && optname == 27 /* SO_DETACH_FILTER */ {
        let _ = kernel.fs.unix_socket_set_bpf_prog(fd, 0);
    }
    0
}

fn sys_getsockopt<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    level: i32,
    optname: i32,
    optval_ptr: u64,
    optlen_ptr: u64,
) -> i64 {
    let (domain, sock_type) = match lookup_socket_meta(kernel, fd) {
        Ok(m) => m,
        Err(e) => return errno::neg(e),
    };
    if optlen_ptr == 0 || !kernel.vma.is_range_writable(optlen_ptr, 4) {
        return errno::neg(EFAULT);
    }
    let Ok(raw_len) = mem.read_u32(optlen_ptr) else {
        return errno::neg(EFAULT);
    };
    let len_i = raw_len as i32;
    if len_i < 0 {
        return errno::neg(EINVAL);
    }
    if len_i > 0
        && (optval_ptr == 0 || !kernel.vma.is_range_writable(optval_ptr, (len_i as u64).min(256)))
    {
        return errno::neg(EFAULT);
    }
    if (level == hypercage_net::SOL_IP
        && matches!(
            optname,
            hypercage_net::IPT_SO_GET_INFO
                | hypercage_net::IPT_SO_GET_ENTRIES
                | hypercage_net::IPT_SO_GET_REVISION_MATCH
                | hypercage_net::IPT_SO_GET_REVISION_TARGET
        ))
        || (level == hypercage_net::SOL_IPV6
            && matches!(
                optname,
                hypercage_net::IP6T_SO_GET_INFO
                    | hypercage_net::IP6T_SO_GET_ENTRIES
                    | hypercage_net::IP6T_SO_GET_REVISION_MATCH
                    | hypercage_net::IP6T_SO_GET_REVISION_TARGET
            ))
    {
        let req_len = (len_i as usize).min(16 * 1024 * 1024);
        let mut req = vec![0u8; req_len];
        if req_len > 0 && mem.read_bytes(optval_ptr, &mut req).is_err() {
            return errno::neg(EFAULT);
        }
        return match kernel
            .netfilter
            .lock()
            .unwrap()
            .getsockopt(level, optname, &req)
        {
            Ok(resp) => {
                let n = resp.len().min(req_len);
                if n > 0 && mem.write_bytes(optval_ptr, &resp[..n]).is_err() {
                    return errno::neg(EFAULT);
                }
                if mem.write_u32(optlen_ptr, n as u32).is_err() {
                    return errno::neg(EFAULT);
                }
                0
            }
            Err(e) => errno::neg(e),
        };
    }
    if let Err(e) = validate_sockopt_level_and_name(domain, sock_type, level, optname, false) {
        return errno::neg(e);
    }
    if level == SOL_SOCKET && optname == SO_PEERCRED {
        if domain != u32::from(AF_UNIX) {
            return errno::neg(EINVAL);
        }
        if len_i < 12 {
            return errno::neg(EINVAL);
        }
        let (peer_pid, raw_uid, raw_gid) = kernel
            .fs
            .unix_socket_get_peercred(fd)
            .unwrap_or((kernel.config.pid as i32, kernel.config.uid, kernel.config.gid));
        let (peer_uid, peer_gid) =
            if !kernel.config.transparent_root || cfg!(target_os = "macos") {
                (kernel.config.uid, kernel.config.gid)
            } else {
                (raw_uid, raw_gid)
            };
        let mut cred = [0u8; 12];
        cred[0..4].copy_from_slice(&peer_pid.to_le_bytes());
        cred[4..8].copy_from_slice(&peer_uid.to_le_bytes());
        cred[8..12].copy_from_slice(&peer_gid.to_le_bytes());
        if mem.write_bytes(optval_ptr, &cred).is_err() || mem.write_u32(optlen_ptr, 12).is_err() {
            return errno::neg(EFAULT);
        }
        return 0;
    }
    let val: u32 = if level == SOL_SOCKET {
        match optname {
            3 /* SO_TYPE */ => sock_type,
            7 | 8 /* SO_SNDBUF | SO_RCVBUF */ => 65_536,
            16 /* SO_PASSCRED */ => u32::from(kernel.fs.unix_socket_passcred(fd)),
            30 /* SO_ACCEPTCONN */ => {
                if domain == u32::from(AF_UNIX) {
                    u32::from(kernel.fs.unix_socket_is_listening(fd))
                } else if let (Some(net), Some((sock_id, _))) =
                    (kernel.fs.virt_net(), kernel.fs.virt_socket_info(fd))
                {
                    u32::from(net.router.lock().unwrap().is_listening(sock_id))
                } else {
                    0
                }
            }
            39 /* SO_DOMAIN */ => domain,
            _ => 0,
        }
    } else {
        0
    };
    let copy_len = (len_i as usize).min(4);
    if copy_len > 0 && mem.write_bytes(optval_ptr, &val.to_le_bytes()[..copy_len]).is_err() {
        return errno::neg(EFAULT);
    }
    if mem.write_u32(optlen_ptr, copy_len as u32).is_err() {
        return errno::neg(EFAULT);
    }
    0
}

fn sys_sendmmsg<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    sockfd: i32,
    msgvec_addr: u64,
    vlen: u32,
    flags: u32,
) -> i64 {
    if let Some(err) = check_non_socket_fd(kernel, sockfd) {
        return err;
    }
    let count = vlen.min(1024);
    if count == 0 {
        return 0;
    }
    if msgvec_addr == 0 {
        return errno::neg(EFAULT);
    }
    const MMSGHDR_SIZE: u64 = 64; // LinuxMsghdr (56) + msg_len (u32) + pad (u32)
    let mut sent_msgs = 0i64;
    for i in 0..u64::from(count) {
        let Some(entry_addr) = msgvec_addr.checked_add(i * MMSGHDR_SIZE) else {
            return if sent_msgs > 0 { sent_msgs } else { errno::neg(EFAULT) };
        };
        let rc = sys_sendmsg(kernel, mem, sockfd, entry_addr, flags);
        if rc < 0 {
            return if sent_msgs > 0 { sent_msgs } else { rc };
        }
        if mem.write_u32(entry_addr + 56, rc as u32).is_err() {
            return if sent_msgs > 0 { sent_msgs } else { errno::neg(EFAULT) };
        }
        sent_msgs += 1;
    }
    sent_msgs
}

fn sys_recvmmsg<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    sockfd: i32,
    msgvec_addr: u64,
    vlen: u32,
    flags: u32,
    timeout_addr: u64,
) -> i64 {
    if let Some(err) = check_non_socket_fd(kernel, sockfd) {
        return err;
    }
    if timeout_addr != 0 {
        let mut raw_ts = [0u8; LinuxTimespec::SIZE];
        if mem.read_bytes(timeout_addr, &mut raw_ts).is_err() {
            return errno::neg(EFAULT);
        }
        if let Err(e) = timespec_to_duration(&LinuxTimespec::from_bytes(&raw_ts)) {
            return errno::neg(e);
        }
    }
    let count = vlen.min(1024);
    if count == 0 {
        return 0;
    }
    if msgvec_addr == 0 {
        return errno::neg(EFAULT);
    }
    const MMSGHDR_SIZE: u64 = 64;
    let mut recvd = 0i64;
    for i in 0..u64::from(count) {
        let Some(entry_addr) = msgvec_addr.checked_add(i * MMSGHDR_SIZE) else {
            return if recvd > 0 { recvd } else { errno::neg(EFAULT) };
        };
        let eff_flags = if recvd > 0 {
            flags | MSG_DONTWAIT
        } else {
            flags
        };
        let rc = sys_recvmsg(kernel, mem, sockfd, entry_addr, eff_flags);
        if rc < 0 {
            return if recvd > 0 { recvd } else { rc };
        }
        if mem.write_u32(entry_addr + 56, rc as u32).is_err() {
            return if recvd > 0 { recvd } else { errno::neg(EFAULT) };
        }
        recvd += 1;
    }
    recvd
}

/// Linux `cap_emulate_setxuid`: clear effective (and permitted when all UIDs are non-zero)
/// capabilities when transitioning out of UID 0.
fn sync_caps_after_uid_change<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    old_ruid: u32,
    old_euid: u32,
    old_suid: u32,
) {
    let (new_ruid, new_euid, new_suid) = {
        let u = kernel.user_ns.lock().unwrap();
        (u.ruid, u.euid, u.suid)
    };
    if (old_ruid == 0 || old_euid == 0 || old_suid == 0)
        && new_ruid != 0
        && new_euid != 0
        && new_suid != 0
    {
        kernel.cap_permitted = 0;
        kernel.cap_effective = 0;
    } else if old_euid == 0 && new_euid != 0 {
        kernel.cap_effective = 0;
    } else if old_euid != 0 && new_euid == 0 {
        kernel.cap_effective = kernel.cap_permitted;
    }
    kernel.fs.sync_cap_effective(kernel.cap_effective);
}

/// Linux `cap_emulate_setxuid` for `setfsuid(2)`: transitioning `fsuid` out of 0
/// clears filesystem capability bits from `cap_effective`, and transitioning back
/// to 0 restores permitted filesystem capability bits.
fn sync_caps_after_fsuid_change<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    old_fsuid: u32,
    new_fsuid: u32,
) {
    const CAP_FS_MASK: u64 = (1u64 << 0)  // CAP_CHOWN
        | (1u64 << 1)  // CAP_DAC_OVERRIDE
        | (1u64 << 2)  // CAP_DAC_READ_SEARCH
        | (1u64 << 3)  // CAP_FOWNER
        | (1u64 << 4)  // CAP_FSETID
        | (1u64 << 9)  // CAP_LINUX_IMMUTABLE
        | (1u64 << 27); // CAP_MKNOD
    if old_fsuid == 0 && new_fsuid != 0 {
        kernel.cap_effective &= !CAP_FS_MASK;
    } else if old_fsuid != 0 && new_fsuid == 0 {
        kernel.cap_effective |= kernel.cap_permitted & CAP_FS_MASK;
    }
    kernel.fs.sync_cap_effective(kernel.cap_effective);
}

fn notify_cred_change<R: PrivilegeRatchet>(kernel: &GuestKernel<R>) {
    if let Some(ref hooks) = kernel.process_hooks {
        let u = kernel.user_ns.lock().unwrap();
        hooks.on_cred_change(u.ruid, u.euid, u.suid, u.rgid, u.egid, u.sgid);
    }
}

fn can_kill_target<R: PrivilegeRatchet>(kernel: &GuestKernel<R>, target_pid: i32) -> bool {
    if (kernel.cap_effective & (1u64 << 5 /* CAP_KILL */)) != 0 {
        return true;
    }
    let Some((t_ruid, _t_euid, t_suid, _, _, _)) = kernel
        .process_hooks
        .as_ref()
        .and_then(|h| h.get_process_creds(target_pid))
    else {
        return true;
    };
    let u = kernel.user_ns.lock().unwrap();
    u.ruid == t_ruid || u.ruid == t_suid || u.euid == t_ruid || u.euid == t_suid
}

fn can_ptrace_target<R: PrivilegeRatchet>(kernel: &GuestKernel<R>, target_pid: i32) -> bool {
    if (kernel.cap_effective & (1u64 << 19 /* CAP_SYS_PTRACE */)) != 0 {
        return true;
    }
    let Some((t_ruid, t_euid, t_suid, t_rgid, t_egid, t_sgid)) = kernel
        .process_hooks
        .as_ref()
        .and_then(|h| h.get_process_creds(target_pid))
    else {
        return true;
    };
    let u = kernel.user_ns.lock().unwrap();
    u.euid == t_ruid
        && u.euid == t_euid
        && u.euid == t_suid
        && u.egid == t_rgid
        && u.egid == t_egid
        && u.egid == t_sgid
}

fn can_sched_modify_target<R: PrivilegeRatchet>(kernel: &GuestKernel<R>, target_pid: i32) -> bool {
    if (kernel.cap_effective & (1u64 << 23 /* CAP_SYS_NICE */)) != 0 {
        return true;
    }
    let u = kernel.user_ns.lock().unwrap();
    if target_pid == 1 {
        return u.euid == 0;
    }
    let Some((t_ruid, t_euid, _t_suid, _, _, _)) = kernel
        .process_hooks
        .as_ref()
        .and_then(|h| h.get_process_creds(target_pid))
    else {
        return u.euid == 0;
    };
    u.euid == t_euid || u.euid == t_ruid
}

/// RAII guard notifying `ProcessControlHooks` that this guest process is sleeping
/// (`'S'`) inside a blocking syscall and restoring `'R'` upon exit.
struct SleepStateGuard<'a>(&'a Option<Arc<dyn crate::ProcessControlHooks>>);

impl<'a> SleepStateGuard<'a> {
    #[inline]
    fn enter(hooks: &'a Option<Arc<dyn crate::ProcessControlHooks>>) -> Self {
        if let Some(ref h) = hooks {
            h.on_proc_state('S');
        }
        Self(hooks)
    }
}

impl Drop for SleepStateGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(ref h) = self.0 {
            h.on_proc_state('R');
        }
    }
}

fn sys_bpf_container<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    cmd: u32,
    attr_addr: u64,
    size: u32,
) -> i64 {
    use hypercage_container::bpf_keyring::BpfObjHandle;
    use hypercage_container::{
        BPF_MAP_CREATE, BPF_MAP_DELETE_ELEM, BPF_MAP_GET_NEXT_KEY, BPF_MAP_LOOKUP_ELEM,
        BPF_MAP_UPDATE_ELEM, BPF_OBJ_GET, BPF_OBJ_GET_INFO_BY_FD, BPF_OBJ_PIN, BPF_PROG_ATTACH,
        BPF_PROG_DETACH, BPF_PROG_LOAD, BPF_PROG_TEST_RUN,
    };

    if attr_addr == 0 || size < 16 || size > 4096 {
        return errno::neg(EINVAL);
    }
    let mut attr = vec![0u8; size as usize];
    if mem.read_bytes(attr_addr, &mut attr).is_err() {
        return errno::neg(EFAULT);
    }
    let u32_at = |o: usize| {
        if o + 4 <= attr.len() {
            u32::from_le_bytes(attr[o..o + 4].try_into().unwrap())
        } else {
            0
        }
    };
    let u64_at = |o: usize| {
        if o + 8 <= attr.len() {
            u64::from_le_bytes(attr[o..o + 8].try_into().unwrap())
        } else {
            0
        }
    };

    let mut bpf = kernel.bpf.lock().unwrap();
    match cmd {
        BPF_MAP_CREATE => {
            let map_type = u32_at(0);
            let key_size = u32_at(4);
            let value_size = u32_at(8);
            let max_entries = u32_at(12);
            match bpf.map_create(map_type, key_size, value_size, max_entries, "") {
                Ok(id) => {
                    drop(bpf);
                    match kernel.fs.alloc_bpf_fd(id) {
                        Ok(fd) => i64::from(fd),
                        Err(e) => errno::neg(e),
                    }
                }
                Err(e) => errno::neg(e),
            }
        }
        BPF_MAP_LOOKUP_ELEM => {
            let map_fd = u32_at(0) as i32;
            let key_ptr = u64_at(8);
            let val_ptr = u64_at(16);
            let Some(map_id) = kernel.fs.bpf_obj_id(map_fd) else {
                return errno::neg(EBADF);
            };
            let Ok(info) = bpf.map_info(map_id) else {
                return errno::neg(EINVAL);
            };
            let mut key = vec![0u8; info.key_size as usize];
            if !key.is_empty() && (key_ptr == 0 || mem.read_bytes(key_ptr, &mut key).is_err()) {
                return errno::neg(EFAULT);
            }
            match bpf.map_lookup(map_id, &key) {
                Ok(val) => {
                    if !val.is_empty() && (val_ptr == 0 || mem.write_bytes(val_ptr, &val).is_err())
                    {
                        return errno::neg(EFAULT);
                    }
                    0
                }
                Err(e) => errno::neg(e),
            }
        }
        BPF_MAP_UPDATE_ELEM => {
            let map_fd = u32_at(0) as i32;
            let key_ptr = u64_at(8);
            let val_ptr = u64_at(16);
            let flags = u64_at(24);
            let Some(map_id) = kernel.fs.bpf_obj_id(map_fd) else {
                return errno::neg(EBADF);
            };
            let Ok(info) = bpf.map_info(map_id) else {
                return errno::neg(EINVAL);
            };
            let mut key = vec![0u8; info.key_size as usize];
            let mut val = vec![0u8; info.value_size as usize];
            if !key.is_empty() && (key_ptr == 0 || mem.read_bytes(key_ptr, &mut key).is_err()) {
                return errno::neg(EFAULT);
            }
            if !val.is_empty() && (val_ptr == 0 || mem.read_bytes(val_ptr, &mut val).is_err()) {
                return errno::neg(EFAULT);
            }
            match bpf.map_update(map_id, &key, &val, flags) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        BPF_MAP_DELETE_ELEM => {
            let map_fd = u32_at(0) as i32;
            let key_ptr = u64_at(8);
            let Some(map_id) = kernel.fs.bpf_obj_id(map_fd) else {
                return errno::neg(EBADF);
            };
            let Ok(info) = bpf.map_info(map_id) else {
                return errno::neg(EINVAL);
            };
            let mut key = vec![0u8; info.key_size as usize];
            if !key.is_empty() && (key_ptr == 0 || mem.read_bytes(key_ptr, &mut key).is_err()) {
                return errno::neg(EFAULT);
            }
            match bpf.map_delete(map_id, &key) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        BPF_MAP_GET_NEXT_KEY => {
            let map_fd = u32_at(0) as i32;
            let key_ptr = u64_at(8);
            let next_ptr = u64_at(16);
            let Some(map_id) = kernel.fs.bpf_obj_id(map_fd) else {
                return errno::neg(EBADF);
            };
            let Ok(info) = bpf.map_info(map_id) else {
                return errno::neg(EINVAL);
            };
            let prev_key = if key_ptr != 0 {
                let mut k = vec![0u8; info.key_size as usize];
                if !k.is_empty() && mem.read_bytes(key_ptr, &mut k).is_err() {
                    return errno::neg(EFAULT);
                }
                Some(k)
            } else {
                None
            };
            match bpf.map_get_next_key(map_id, prev_key.as_deref()) {
                Ok(next) => {
                    if !next.is_empty()
                        && (next_ptr == 0 || mem.write_bytes(next_ptr, &next).is_err())
                    {
                        return errno::neg(EFAULT);
                    }
                    0
                }
                Err(e) => errno::neg(e),
            }
        }
        BPF_PROG_LOAD => {
            let prog_type = u32_at(0);
            let insn_cnt = u32_at(4);
            let insns_ptr = u64_at(8);
            let log_size = u32_at(28);
            let log_buf = u64_at(32);
            let mut stored_insns: Vec<[u8; 8]> = Vec::new();
            if insn_cnt > 0 && insns_ptr != 0 {
                let check_cnt = (insn_cnt as usize).min(4096);
                let mut raw_insns = vec![0u8; check_cnt * 8];
                if mem.read_bytes(insns_ptr, &mut raw_insns).is_err() {
                    return errno::neg(EFAULT);
                }
                #[derive(Clone, Copy, PartialEq, Eq)]
                enum RegKind {
                    Scalar,
                    MapValOrNull,
                    MapVal,
                    AllocMemOrNull,
                    AllocMem { offset: i64 },
                }
                let mut regs = [RegKind::Scalar; 11];
                let mut reject_reason: Option<&'static [u8]> = None;
                for chunk in raw_insns.chunks_exact(8) {
                    let op = chunk[0];
                    let regs_byte = chunk[1];
                    let dst_reg = (regs_byte & 0x0F) as usize;
                    let src_reg = ((regs_byte >> 4) & 0x0F) as usize;
                    let off = i16::from_le_bytes([chunk[2], chunk[3]]);
                    let imm = i32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                    if dst_reg > 10 || src_reg > 10 {
                        reject_reason = Some(b"invalid BPF register\n\0");
                        break;
                    }
                    let class = op & 0x07;
                    let alu_op = op & 0xF0;
                    if op == 0x85 {
                        // BPF_CALL helper
                        match imm {
                            1 => {
                                // BPF_FUNC_map_lookup_elem -> PTR_TO_MAP_VALUE_OR_NULL
                                regs[0] = RegKind::MapValOrNull;
                            }
                            131 => {
                                // BPF_FUNC_ringbuf_reserve -> PTR_TO_ALLOC_MEM_OR_NULL
                                regs[0] = RegKind::AllocMemOrNull;
                            }
                            132 | 133 => {
                                // BPF_FUNC_ringbuf_submit / ringbuf_discard: R1 must be exact offset 0
                                match regs[1] {
                                    RegKind::AllocMem { offset: 0 } => {}
                                    _ => {
                                        reject_reason = Some(
                                            b"R1 invalid offset/null ringbuf pointer passed to submit/discard\n\0",
                                        );
                                        break;
                                    }
                                }
                                regs[0] = RegKind::Scalar;
                            }
                            _ => {
                                regs[0] = RegKind::Scalar;
                            }
                        }
                        continue;
                    }
                    // Null-check branches (`JEQ`/`JNE` against 0) refine `*_OR_NULL` pointers.
                    if (class == 0x05 || class == 0x06) && (op & 0x08) == 0 && imm == 0 {
                        let jmp_op = op & 0xF0;
                        if jmp_op == 0x10 || jmp_op == 0x50 {
                            match regs[dst_reg] {
                                RegKind::MapValOrNull => regs[dst_reg] = RegKind::MapVal,
                                RegKind::AllocMemOrNull => {
                                    regs[dst_reg] = RegKind::AllocMem { offset: 0 };
                                }
                                _ => {}
                            }
                        }
                        continue;
                    }
                    // MOV64_REG / MOV32_REG / MOV_IMM
                    if (class == 0x07 || class == 0x04) && alu_op == 0xB0 {
                        if (op & 0x08) != 0 {
                            regs[dst_reg] = regs[src_reg];
                        } else {
                            regs[dst_reg] = RegKind::Scalar;
                        }
                        continue;
                    }
                    // ALU64 / ALU32 arithmetic on pointers
                    if class == 0x07 || class == 0x04 {
                        match regs[dst_reg] {
                            RegKind::AllocMemOrNull | RegKind::MapValOrNull => {
                                reject_reason =
                                    Some(b"R0/Rn pointer arithmetic on *_OR_NULL prohibited\n\0");
                                break;
                            }
                            RegKind::AllocMem { offset } => {
                                if alu_op == 0x00 && (op & 0x08) == 0 {
                                    regs[dst_reg] = RegKind::AllocMem {
                                        offset: offset.saturating_add(i64::from(imm)),
                                    };
                                } else if alu_op == 0x10 && (op & 0x08) == 0 {
                                    regs[dst_reg] = RegKind::AllocMem {
                                        offset: offset.saturating_sub(i64::from(imm)),
                                    };
                                } else {
                                    reject_reason =
                                        Some(b"R0 invalid arithmetic on alloc_mem pointer\n\0");
                                    break;
                                }
                            }
                            RegKind::MapVal => {
                                // Reject unbounded/negative/SUB pointer arithmetic on map_value
                                if alu_op == 0x10
                                    || (op & 0x08) != 0
                                    || (alu_op == 0x00 && imm < 0)
                                    || (alu_op != 0x00 && alu_op != 0xB0)
                                {
                                    reject_reason = Some(
                                        b"R0 invalid unbounded/OOB map_value pointer arithmetic\n\0",
                                    );
                                    break;
                                }
                            }
                            RegKind::Scalar => {}
                        }
                        continue;
                    }
                    // Memory store through map_value / alloc_mem pointer with out-of-range offset
                    if class == 0x03 || class == 0x02 {
                        if matches!(
                            regs[dst_reg],
                            RegKind::MapVal | RegKind::MapValOrNull | RegKind::AllocMemOrNull
                        ) && (off < 0 || off >= 4096)
                        {
                            reject_reason =
                                Some(b"R0 invalid unbounded/OOB map_value pointer access\n\0");
                            break;
                        }
                        if matches!(regs[dst_reg], RegKind::MapValOrNull | RegKind::AllocMemOrNull)
                        {
                            reject_reason = Some(b"dereference of unchecked *_OR_NULL pointer\n\0");
                            break;
                        }
                    }
                }
                if let Some(msg) = reject_reason {
                    if log_buf != 0 && log_size > 0 {
                        let take = msg.len().min(log_size as usize);
                        let _ = mem.write_bytes(log_buf, &msg[..take]);
                    }
                    return errno::neg(EACCES);
                }
                // Resolve `BPF_LD | BPF_IMM | BPF_DW` `src_reg == 1` (`BPF_PSEUDO_MAP_FD`)
                // from guest fd to internal `map_id` for pure-safe socket filter execution.
                stored_insns.reserve(check_cnt);
                for chunk in raw_insns.chunks_exact(8) {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(chunk);
                    if b[0] == 0x18 && ((b[1] >> 4) & 0x0F) == 1 {
                        let map_fd = i32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                        if let Some(map_id) = kernel.fs.bpf_obj_id(map_fd) {
                            b[4..8].copy_from_slice(&(map_id as i32).to_le_bytes());
                        }
                    }
                    stored_insns.push(b);
                }
            }
            let load_res = if stored_insns.is_empty() {
                bpf.prog_load(prog_type, insn_cnt, "")
            } else {
                bpf.prog_load_with_insns(prog_type, stored_insns, "")
            };
            match load_res {
                Ok(id) => {
                    drop(bpf);
                    match kernel.fs.alloc_bpf_fd(id) {
                        Ok(fd) => i64::from(fd),
                        Err(e) => errno::neg(e),
                    }
                }
                Err(e) => errno::neg(e),
            }
        }
        BPF_PROG_ATTACH => {
            let target_fd = u32_at(0);
            let attach_bpf_fd = u32_at(4) as i32;
            let attach_type = u32_at(8);
            let prog_id = kernel
                .fs
                .bpf_obj_id(attach_bpf_fd)
                .unwrap_or(attach_bpf_fd as u32);
            match bpf.prog_attach(prog_id, target_fd, attach_type) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        BPF_PROG_DETACH => {
            let target_fd = u32_at(0);
            let attach_bpf_fd = u32_at(4) as i32;
            let attach_type = u32_at(8);
            let prog_id = kernel
                .fs
                .bpf_obj_id(attach_bpf_fd)
                .unwrap_or(attach_bpf_fd as u32);
            match bpf.prog_detach(prog_id, target_fd, attach_type) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        BPF_PROG_TEST_RUN => {
            // Pure-safe HyperCage validates eBPF programs and supports map CRUD / pinning /
            // metadata inspection, without executing unprivileged eBPF JIT bytecode.
            errno::neg(ENOSYS)
        }
        BPF_OBJ_GET_INFO_BY_FD => {
            let bpf_fd = u32_at(0) as i32;
            let info_len = u32_at(4) as usize;
            let info_ptr = u64_at(8);
            let Some(obj_id) = kernel.fs.bpf_obj_id(bpf_fd) else {
                return errno::neg(EBADF);
            };
            let mut out = vec![0u8; info_len.min(256)];
            if let Ok(minfo) = bpf.map_info(obj_id) {
                if out.len() >= 20 {
                    out[0..4].copy_from_slice(&minfo.map_type.to_raw().to_le_bytes());
                    out[4..8].copy_from_slice(&minfo.id.to_le_bytes());
                    out[8..12].copy_from_slice(&minfo.key_size.to_le_bytes());
                    out[12..16].copy_from_slice(&minfo.value_size.to_le_bytes());
                    out[16..20].copy_from_slice(&minfo.max_entries.to_le_bytes());
                }
            }
            if !out.is_empty() && (info_ptr == 0 || mem.write_bytes(info_ptr, &out).is_err()) {
                return errno::neg(EFAULT);
            }
            0
        }
        BPF_OBJ_PIN => {
            let path_ptr = u64_at(0);
            let bpf_fd = u32_at(8) as i32;
            let bpf_id = kernel.fs.bpf_obj_id(bpf_fd).unwrap_or(bpf_fd as u32);
            let Ok(path) = mem.read_cstr(path_ptr, MAX_PATH_LEN) else {
                return errno::neg(EFAULT);
            };
            match bpf.obj_pin(&path, BpfObjHandle::Map(bpf_id)) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        BPF_OBJ_GET => {
            let path_ptr = u64_at(0);
            let Ok(path) = mem.read_cstr(path_ptr, MAX_PATH_LEN) else {
                return errno::neg(EFAULT);
            };
            match bpf.obj_get(&path) {
                Ok(BpfObjHandle::Map(id) | BpfObjHandle::Prog(id)) => {
                    drop(bpf);
                    match kernel.fs.alloc_bpf_fd(id) {
                        Ok(fd) => i64::from(fd),
                        Err(e) => errno::neg(e),
                    }
                }
                Err(e) => errno::neg(e),
            }
        }
        _ => errno::neg(EINVAL),
    }
}

fn sys_add_key_container<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    type_addr: u64,
    desc_addr: u64,
    payload_addr: u64,
    plen: usize,
    dest_keyring: i32,
) -> i64 {
    let Ok(key_type) = mem.read_cstr(type_addr, 256) else {
        return errno::neg(EFAULT);
    };
    let Ok(desc) = mem.read_cstr(desc_addr, 4096) else {
        return errno::neg(EFAULT);
    };
    if plen > 1024 * 1024 {
        return errno::neg(EINVAL);
    }
    let mut payload = vec![0u8; plen];
    if plen > 0 && (payload_addr == 0 || mem.read_bytes(payload_addr, &mut payload).is_err()) {
        return errno::neg(EFAULT);
    }
    let (uid, gid) = {
        let u = kernel.user_ns.lock().unwrap();
        (u.euid, u.egid)
    };
    let (gc_delay, root_maxkeys, maxkeys, root_maxbytes, maxbytes) = kernel.fs.keys_sysctl_limits();
    let mut kr = kernel.keyring.lock().unwrap();
    kr.set_owner_creds(uid, gid);
    kr.set_sysctl_limits(gc_delay, root_maxkeys, maxkeys, root_maxbytes, maxbytes);
    match kr.add_key(&key_type, &desc, &payload, dest_keyring) {
        Ok(serial) => i64::from(serial),
        Err(e) => errno::neg(e),
    }
}

fn sys_request_key_container<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    type_addr: u64,
    desc_addr: u64,
    callout_addr: u64,
    dest_keyring: i32,
) -> i64 {
    let Ok(key_type) = mem.read_cstr(type_addr, 256) else {
        return errno::neg(EFAULT);
    };
    let Ok(desc) = mem.read_cstr(desc_addr, 4096) else {
        return errno::neg(EFAULT);
    };
    let callout = if callout_addr != 0 {
        match mem.read_cstr(callout_addr, 4096) {
            Ok(s) => Some(s),
            Err(_) => return errno::neg(EFAULT),
        }
    } else {
        None
    };
    if key_type.starts_with('.') {
        return errno::neg(EPERM);
    }
    let (uid, gid) = {
        let u = kernel.user_ns.lock().unwrap();
        (u.euid, u.egid)
    };
    let mut kr = kernel.keyring.lock().unwrap();
    kr.set_owner_creds(uid, gid);
    match kr.request_key_with_callout(&key_type, &desc, callout.as_deref(), dest_keyring) {
        Ok(serial) => i64::from(serial),
        Err(e) => errno::neg(e),
    }
}

fn sys_keyctl_container<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    cmd: u32,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> i64 {
    use hypercage_container::{
        KEYCTL_CAPABILITIES, KEYCTL_CHOWN, KEYCTL_CLEAR, KEYCTL_DESCRIBE, KEYCTL_DH_COMPUTE,
        KEYCTL_GET_KEYRING_ID, KEYCTL_GET_SECURITY, KEYCTL_INVALIDATE,
        KEYCTL_JOIN_SESSION_KEYRING, KEYCTL_LINK, KEYCTL_MOVE, KEYCTL_READ,
        KEYCTL_RESTRICT_KEYRING, KEYCTL_REVOKE, KEYCTL_SEARCH, KEYCTL_SESSION_TO_PARENT,
        KEYCTL_SETPERM, KEYCTL_SET_REQKEY_KEYRING, KEYCTL_SET_TIMEOUT, KEYCTL_UNLINK,
        KEYCTL_UPDATE,
    };

    let (uid, gid) = {
        let u = kernel.user_ns.lock().unwrap();
        (u.euid, u.egid)
    };
    let mut kr = kernel.keyring.lock().unwrap();
    kr.set_owner_creds(uid, gid);
    match cmd {
        KEYCTL_GET_KEYRING_ID => match kr.resolve_keyring_id(arg2 as i32, arg3 != 0) {
            Ok(id) => i64::from(id),
            Err(e) => errno::neg(e),
        },
        KEYCTL_JOIN_SESSION_KEYRING => {
            let name = if arg2 != 0 {
                match mem.read_cstr(arg2, 256) {
                    Ok(s) => {
                        if s.starts_with('.') {
                            return errno::neg(EPERM);
                        }
                        Some(s)
                    }
                    Err(_) => return errno::neg(EFAULT),
                }
            } else {
                None
            };
            i64::from(kr.join_session_keyring(name.as_deref()))
        }
        KEYCTL_UPDATE => {
            let plen = (arg4 as usize).min(1024 * 1024);
            let mut payload = vec![0u8; plen];
            if plen > 0 && (arg3 == 0 || mem.read_bytes(arg3, &mut payload).is_err()) {
                return errno::neg(EFAULT);
            }
            match kr.update(arg2 as i32, &payload) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        KEYCTL_REVOKE => match kr.revoke(arg2 as i32) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        },
        KEYCTL_CHOWN => match kr.chown(arg2 as i32, arg3 as u32, arg4 as u32) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        },
        KEYCTL_SETPERM => match kr.setperm(arg2 as i32, arg3 as u32) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        },
        KEYCTL_INVALIDATE => match kr.invalidate(arg2 as i32) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        },
        KEYCTL_CLEAR => match kr.clear(arg2 as i32) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        },
        KEYCTL_LINK => match kr.link(arg2 as i32, arg3 as i32) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        },
        KEYCTL_UNLINK => match kr.unlink(arg2 as i32, arg3 as i32) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        },
        KEYCTL_READ => match kr.read(arg2 as i32) {
            Ok(data) => {
                let cap = arg4 as usize;
                if arg3 != 0 && cap > 0 {
                    let n = data.len().min(cap);
                    if mem.write_bytes(arg3, &data[..n]).is_err() {
                        return errno::neg(EFAULT);
                    }
                }
                data.len() as i64
            }
            Err(e) => errno::neg(e),
        },
        KEYCTL_DESCRIBE => match kr.describe(arg2 as i32) {
            Ok(desc) => {
                let mut bytes = desc.into_bytes();
                bytes.push(0);
                let cap = arg4 as usize;
                // Linux KEYCTL_DESCRIBE only copies into user buffer when `buflen >= full_len`.
                if arg3 != 0 && cap >= bytes.len() {
                    if mem.write_bytes(arg3, &bytes).is_err() {
                        return errno::neg(EFAULT);
                    }
                }
                bytes.len() as i64
            }
            Err(e) => errno::neg(e),
        },
        KEYCTL_GET_SECURITY => match kr.get_security(arg2 as i32) {
            Ok(sec) => {
                let mut bytes = sec.into_bytes();
                bytes.push(0);
                let cap = arg4 as usize;
                // Linux KEYCTL_GET_SECURITY performs a truncated copy when `buflen < full_len`.
                if arg3 != 0 && cap > 0 {
                    let n = bytes.len().min(cap);
                    if mem.write_bytes(arg3, &bytes[..n]).is_err() {
                        return errno::neg(EFAULT);
                    }
                }
                bytes.len() as i64
            }
            Err(e) => errno::neg(e),
        },
        KEYCTL_SEARCH => {
            let Ok(kt) = mem.read_cstr(arg3, 256) else {
                return errno::neg(EFAULT);
            };
            let Ok(desc) = mem.read_cstr(arg4, 4096) else {
                return errno::neg(EFAULT);
            };
            match kr.search(arg2 as i32, &kt, &desc) {
                Ok(id) => {
                    if arg5 != 0 {
                        if let Ok(dst) = kr.resolve_keyring_id(arg5 as i32, false) {
                            let _ = kr.link(id, dst);
                        }
                    }
                    i64::from(id)
                }
                Err(e) => errno::neg(e),
            }
        }
        KEYCTL_SET_REQKEY_KEYRING => match kr.set_reqkey_keyring(arg2 as i32) {
            Ok(prev) => i64::from(prev),
            Err(e) => errno::neg(e),
        },
        KEYCTL_SET_TIMEOUT => match kr.set_timeout(arg2 as i32, arg3 as u32) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        },
        KEYCTL_SESSION_TO_PARENT => 0,
        KEYCTL_RESTRICT_KEYRING => {
            // Linux rejects NULL type with non-NULL restriction OR non-NULL type with NULL restriction (`keyctl24`).
            if (arg3 == 0 && arg4 != 0) || (arg3 != 0 && arg4 == 0) {
                return errno::neg(EINVAL);
            }
            let key_type = if arg3 != 0 {
                match mem.read_cstr(arg3, 256) {
                    Ok(s) => Some(s),
                    Err(_) => return errno::neg(EFAULT),
                }
            } else {
                None
            };
            match kr.restrict_keyring(arg2 as i32, key_type.as_deref()) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        KEYCTL_MOVE => match kr.move_key(arg2 as i32, arg3 as i32, arg4 as i32, arg5 as u32) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        },
        KEYCTL_CAPABILITIES => {
            let caps = kr.capabilities();
            let cap = arg3 as usize;
            if cap > 0 {
                if arg2 == 0 {
                    return errno::neg(EFAULT);
                }
                let n = caps.len().min(cap);
                if mem.write_bytes(arg2, &caps[..n]).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            caps.len() as i64
        }
        KEYCTL_DH_COMPUTE => {
            if arg2 == 0 {
                return errno::neg(EFAULT);
            }
            let mut params_raw = [0u8; 12];
            if mem.read_bytes(arg2, &mut params_raw).is_err() {
                return errno::neg(EFAULT);
            }
            let priv_id = i32::from_le_bytes(params_raw[0..4].try_into().unwrap());
            let prime_id = i32::from_le_bytes(params_raw[4..8].try_into().unwrap());
            let base_id = i32::from_le_bytes(params_raw[8..12].try_into().unwrap());
            let buf_ptr = arg3;
            let buflen = arg4 as usize;
            let kdf_ptr = arg5;

            let kdf_owned: Option<(String, Vec<u8>)> = if kdf_ptr != 0 {
                let mut kdf_raw = [0u8; 52];
                if mem.read_bytes(kdf_ptr, &mut kdf_raw).is_err() {
                    return errno::neg(EFAULT);
                }
                let hashname_ptr = u64::from_le_bytes(kdf_raw[0..8].try_into().unwrap());
                let otherinfo_ptr = u64::from_le_bytes(kdf_raw[8..16].try_into().unwrap());
                let otherinfolen = u32::from_le_bytes(kdf_raw[16..20].try_into().unwrap()) as usize;
                // All 8 `__spare` u32 fields (bytes 20..52) must be zero.
                if kdf_raw[20..52].iter().any(|&b| b != 0) {
                    return errno::neg(EINVAL);
                }
                if buflen > 1024 || otherinfolen > 64 {
                    return errno::neg(hypercage_abi::errno::EMSGSIZE);
                }
                if hashname_ptr == 0 {
                    return errno::neg(EFAULT);
                }
                let Ok(hashname) = mem.read_cstr(hashname_ptr, 64) else {
                    return errno::neg(EFAULT);
                };
                let mut otherinfo = vec![0u8; otherinfolen];
                if otherinfolen > 0 {
                    if otherinfo_ptr == 0 || mem.read_bytes(otherinfo_ptr, &mut otherinfo).is_err()
                    {
                        return errno::neg(EFAULT);
                    }
                }
                Some((hashname, otherinfo))
            } else {
                None
            };

            let kdf_ref = kdf_owned.as_ref().map(|(h, oi)| (h.as_str(), oi.as_slice()));
            match kr.dh_compute(priv_id, prime_id, base_id, buflen, buf_ptr == 0, kdf_ref) {
                Ok((len, Some(out))) => {
                    if mem.write_bytes(buf_ptr, &out).is_err() {
                        return errno::neg(EFAULT);
                    }
                    len as i64
                }
                Ok((len, None)) => len as i64,
                Err(e) => errno::neg(e),
            }
        }
        _ => errno::neg(EOPNOTSUPP),
    }
}

// ==================== ioprio, kcmp, sysfs, ustat, cachestat, lsm ====================

fn ioprio_who_matches<R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    which: i32,
    who: i32,
) -> Result<(), i32> {
    const IOPRIO_WHO_PROCESS: i32 = 1;
    const IOPRIO_WHO_PGRP: i32 = 2;
    const IOPRIO_WHO_USER: i32 = 3;
    match which {
        IOPRIO_WHO_PROCESS => {
            if who < 0 {
                return Err(ESRCH);
            }
            if who == 0 || who == kernel.config.pid as i32 || who == kernel.tid as i32 {
                Ok(())
            } else {
                Err(ESRCH)
            }
        }
        IOPRIO_WHO_PGRP => {
            if who < 0 {
                return Err(ESRCH);
            }
            let live_pgid = kernel
                .process_hooks
                .as_ref()
                .and_then(|h| h.effective_pgid())
                .unwrap_or(kernel.config.pgid);
            if who == 0 || who == live_pgid as i32 {
                Ok(())
            } else {
                Err(ESRCH)
            }
        }
        IOPRIO_WHO_USER => {
            if who < 0 {
                return Err(ESRCH);
            }
            let euid = kernel.user_ns.lock().unwrap().euid;
            if who == 0 || who == kernel.config.uid as i32 || who == euid as i32 {
                Ok(())
            } else {
                Err(ESRCH)
            }
        }
        _ => Err(EINVAL),
    }
}

fn sys_ioprio_set<R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    which: i32,
    who: i32,
    ioprio: i32,
) -> i64 {
    if ioprio < 0 || (ioprio & !0xFFFF) != 0 {
        return errno::neg(EINVAL);
    }
    let class = (ioprio >> 13) & 0x7;
    let level = ioprio & 0x1FFF;
    match class {
        0 => {
            // IOPRIO_CLASS_NONE requires level 0.
            if level != 0 {
                return errno::neg(EINVAL);
            }
        }
        1 => {
            // IOPRIO_CLASS_RT requires level 0..8 and CAP_SYS_ADMIN.
            if level >= 8 {
                return errno::neg(EINVAL);
            }
            let euid = kernel.user_ns.lock().unwrap().euid;
            if euid != 0 && (kernel.cap_effective & (1u64 << 21)) == 0 {
                return errno::neg(EPERM);
            }
        }
        2 | 3 => {
            // IOPRIO_CLASS_BE / IOPRIO_CLASS_IDLE: level 0..8.
            if level >= 8 {
                return errno::neg(EINVAL);
            }
        }
        _ => return errno::neg(EINVAL),
    }
    if let Err(e) = ioprio_who_matches(kernel, which, who) {
        return errno::neg(e);
    }
    kernel.ioprio.store(ioprio as u32, Ordering::Release);
    0
}

fn sys_ioprio_get<R: PrivilegeRatchet>(kernel: &GuestKernel<R>, which: i32, who: i32) -> i64 {
    if let Err(e) = ioprio_who_matches(kernel, which, who) {
        return errno::neg(e);
    }
    i64::from(kernel.ioprio.load(Ordering::Acquire))
}

fn sys_kcmp<R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    pid1: i32,
    pid2: i32,
    kcmp_type: i32,
    idx1: u64,
    idx2: u64,
) -> i64 {
    const KCMP_FILE: i32 = 0;
    const KCMP_VM: i32 = 1;
    const KCMP_FILES: i32 = 2;
    const KCMP_FS: i32 = 3;
    const KCMP_SIGHAND: i32 = 4;
    const KCMP_IO: i32 = 5;
    const KCMP_SYSVSEM: i32 = 6;
    const KCMP_EPOLL_TFD: i32 = 7;
    const CLONE_IO: u64 = 0x8000_0000;
    const CLONE_SYSVSEM: u64 = 0x0004_0000;

    if !(KCMP_FILE..=KCMP_EPOLL_TFD).contains(&kcmp_type) {
        return errno::neg(EINVAL);
    }
    let self_pid = kernel.config.pid as i32;
    let ppid = kernel.config.ppid as i32;
    let pid_known = |p: i32| -> bool {
        if p <= 0 {
            return false;
        }
        p == self_pid
            || p == kernel.tid as i32
            || (ppid > 0 && p == ppid)
            || kernel.known_children.lock().unwrap().contains_key(&p)
    };
    if !pid_known(pid1) || !pid_known(pid2) {
        return errno::neg(ESRCH);
    }
    let cmp_u64 = |a: u64, b: u64| -> i64 {
        if a == b {
            0
        } else if a < b {
            1
        } else {
            2
        }
    };
    if kcmp_type == KCMP_FILE {
        let resolve_ofd = |pid: i32, fd: i32| -> Result<u64, i32> {
            if fd < 0 {
                return Err(EBADF);
            }
            if pid == self_pid || pid == kernel.tid as i32 {
                kernel.fs.slot_ofd_id(fd).ok_or(EBADF)
            } else if ppid > 0 && pid == ppid {
                if (kernel.shared_with_parent_clone_flags & CLONE_FILES) != 0 {
                    kernel.fs.slot_ofd_id(fd).ok_or(EBADF)
                } else {
                    kernel.fs.parent_fork_ofd_id(fd).ok_or(EBADF)
                }
            } else {
                Err(EBADF)
            }
        };
        let o1 = match resolve_ofd(pid1, idx1 as i32) {
            Ok(v) => v,
            Err(e) => return errno::neg(e),
        };
        let o2 = match resolve_ofd(pid2, idx2 as i32) {
            Ok(v) => v,
            Err(e) => return errno::neg(e),
        };
        return cmp_u64(o1, o2);
    }
    if kcmp_type == KCMP_EPOLL_TFD {
        return errno::neg(EOPNOTSUPP);
    }
    if pid1 == pid2 {
        return 0;
    }
    let is_parent_child = (pid1 == self_pid && ppid > 0 && pid2 == ppid)
        || (pid2 == self_pid && ppid > 0 && pid1 == ppid);
    if is_parent_child {
        let needed = match kcmp_type {
            KCMP_VM => CLONE_VM,
            KCMP_FILES => CLONE_FILES,
            KCMP_FS => CLONE_FS,
            KCMP_SIGHAND => hypercage_abi::syscall::CLONE_SIGHAND,
            KCMP_IO => CLONE_IO,
            KCMP_SYSVSEM => CLONE_SYSVSEM,
            _ => 0,
        };
        if needed != 0 && (kernel.shared_with_parent_clone_flags & needed) != 0 {
            return 0;
        }
    }
    cmp_u64(pid1 as u64, pid2 as u64)
}

fn sys_sysfs<M: GuestMemory>(mem: &mut M, option: i32, arg1: u64, arg2: u64) -> i64 {
    const FS_TYPES: &[&str] = &[
        "ext4", "tmpfs", "proc", "sysfs", "devtmpfs", "overlay", "fuse", "sockfs", "pipefs",
        "ramfs", "bpf", "cgroup2",
    ];
    match option {
        1 => {
            if arg1 == 0 {
                return errno::neg(EFAULT);
            }
            let Ok(name) = mem.read_cstr(arg1, 256) else {
                return errno::neg(EFAULT);
            };
            match FS_TYPES.iter().position(|&fs| fs == name) {
                Some(idx) => idx as i64,
                None => errno::neg(EINVAL),
            }
        }
        2 => {
            let idx = arg1 as usize;
            let Some(name) = FS_TYPES.get(idx) else {
                return errno::neg(EINVAL);
            };
            if arg2 == 0 {
                return errno::neg(EFAULT);
            }
            let mut bytes = name.as_bytes().to_vec();
            bytes.push(0);
            if mem.write_bytes(arg2, &bytes).is_err() {
                return errno::neg(EFAULT);
            }
            0
        }
        3 => FS_TYPES.len() as i64,
        _ => errno::neg(EINVAL),
    }
}

fn sys_ustat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    dev: u32,
    ubuf_ptr: u64,
) -> i64 {
    if dev == u32::MAX || dev == 0 {
        return errno::neg(EINVAL);
    }
    let snap = kernel.proc_snapshot();
    let root_dev = kernel
        .fs
        .stat_path_ex(AT_FDCWD, "/", false, &snap)
        .map(|s| s.st_dev as u32)
        .unwrap_or(0);
    if dev != root_dev {
        return errno::neg(EINVAL);
    }
    if ubuf_ptr == 0 {
        return errno::neg(EFAULT);
    }
    let sfs = kernel
        .fs
        .statfs_path(AT_FDCWD, "/", &snap)
        .unwrap_or_else(|_| hypercage_abi::structs::LinuxStatfs::hypercage_default());
    let mut raw = [0u8; 32];
    let tfree = (sfs.f_bfree.min(i32::MAX as u64)) as i32;
    let tinode = sfs.f_ffree;
    raw[0..4].copy_from_slice(&tfree.to_le_bytes());
    raw[8..16].copy_from_slice(&tinode.to_le_bytes());
    if mem.write_bytes(ubuf_ptr, &raw).is_err() {
        return errno::neg(EFAULT);
    }
    0
}

fn sys_cachestat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    range_ptr: u64,
    cstat_ptr: u64,
    flags: u32,
) -> i64 {
    if flags != 0 {
        return errno::neg(EINVAL);
    }
    if range_ptr == 0 || cstat_ptr == 0 {
        return errno::neg(EFAULT);
    }
    let mut range_raw = [0u8; 16];
    if mem.read_bytes(range_ptr, &mut range_raw).is_err() {
        return errno::neg(EFAULT);
    }
    let off = u64::from_le_bytes(range_raw[0..8].try_into().unwrap());
    let len = u64::from_le_bytes(range_raw[8..16].try_into().unwrap());
    let file_size = match kernel.fs.cachestat_fd_size(fd) {
        Ok(sz) => sz,
        Err(e) => return errno::neg(e),
    };
    let end = if len == 0 {
        file_size
    } else {
        off.saturating_add(len).min(file_size)
    };
    let nr_cache = if file_size == 0 || off >= end {
        0u64
    } else {
        let first_page = off / 4096;
        let last_page = (end - 1) / 4096;
        last_page - first_page + 1
    };
    let mut out = [0u8; 40];
    out[0..8].copy_from_slice(&nr_cache.to_le_bytes());
    if mem.write_bytes(cstat_ptr, &out).is_err() {
        return errno::neg(EFAULT);
    }
    0
}

fn sys_lsm_list_modules<M: GuestMemory>(
    mem: &mut M,
    ids_ptr: u64,
    size_ptr: u64,
    flags: u32,
) -> i64 {
    if flags != 0 {
        return errno::neg(EINVAL);
    }
    if ids_ptr == 0 || size_ptr == 0 {
        return errno::neg(EFAULT);
    }
    let Ok(buf_size) = mem.read_u32(size_ptr) else {
        return errno::neg(EFAULT);
    };
    const LSM_ID_CAPABILITY: u64 = 100;
    const LSM_ID_LANDLOCK: u64 = 110;
    let ids: [u64; 2] = [LSM_ID_CAPABILITY, LSM_ID_LANDLOCK];
    let needed = (ids.len() * 8) as u32;
    if buf_size < needed {
        let _ = mem.write_u32(size_ptr, needed);
        return errno::neg(hypercage_abi::errno::E2BIG);
    }
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&ids[0].to_le_bytes());
    bytes[8..16].copy_from_slice(&ids[1].to_le_bytes());
    if mem.write_bytes(ids_ptr, &bytes).is_err() || mem.write_u32(size_ptr, needed).is_err() {
        return errno::neg(EFAULT);
    }
    ids.len() as i64
}

fn sys_lsm_self_attr<M: GuestMemory>(
    mem: &M,
    _attr: u64,
    _ctx_ptr: u64,
    size_ptr: u64,
    flags: u32,
) -> i64 {
    const LSM_FLAG_SINGLE: u32 = 1;
    if (flags & !LSM_FLAG_SINGLE) != 0 {
        return errno::neg(EINVAL);
    }
    if size_ptr == 0 || mem.read_u32(size_ptr).is_err() {
        return errno::neg(EFAULT);
    }
    // Neither capability nor landlock implements LSM_ATTR_* self-attributes.
    errno::neg(EOPNOTSUPP)
}

fn sys_readahead<R: PrivilegeRatchet>(kernel: &GuestKernel<R>, fd: i32) -> i64 {
    match kernel.fs.readahead_check(fd) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_sync_file_range<R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    fd: i32,
    offset: i64,
    nbytes: i64,
    flags: u32,
) -> i64 {
    const VALID_FLAGS: u32 = 1 | 2 | 4;
    if offset < 0 || nbytes < 0 || (flags & !VALID_FLAGS) != 0 {
        return errno::neg(EINVAL);
    }
    if offset.checked_add(nbytes).is_none() {
        return errno::neg(EINVAL);
    }
    match kernel.fs.sync_file_range_check(fd) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_membarrier<R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    cmd: i32,
    flags: u32,
) -> i64 {
    const CMD_QUERY: i32 = 0;
    const CMD_GLOBAL: i32 = 1 << 0;
    const CMD_GLOBAL_EXPEDITED: i32 = 1 << 1;
    const CMD_REGISTER_GLOBAL_EXPEDITED: i32 = 1 << 2;
    const CMD_PRIVATE_EXPEDITED: i32 = 1 << 3;
    const CMD_REGISTER_PRIVATE_EXPEDITED: i32 = 1 << 4;
    const CMD_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 5;
    const CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 6;
    const CMD_PRIVATE_EXPEDITED_RSEQ: i32 = 1 << 7;
    const CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ: i32 = 1 << 8;
    const SUPPORTED: i32 = CMD_GLOBAL
        | CMD_GLOBAL_EXPEDITED
        | CMD_REGISTER_GLOBAL_EXPEDITED
        | CMD_PRIVATE_EXPEDITED
        | CMD_REGISTER_PRIVATE_EXPEDITED
        | CMD_PRIVATE_EXPEDITED_SYNC_CORE
        | CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
        | CMD_PRIVATE_EXPEDITED_RSEQ
        | CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ;
    if flags != 0 {
        return errno::neg(EINVAL);
    }
    match cmd {
        CMD_QUERY => i64::from(SUPPORTED),
        CMD_GLOBAL | CMD_GLOBAL_EXPEDITED => {
            std::sync::atomic::fence(Ordering::SeqCst);
            0
        }
        CMD_REGISTER_GLOBAL_EXPEDITED
        | CMD_REGISTER_PRIVATE_EXPEDITED
        | CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
        | CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ => {
            kernel
                .membarrier_registered
                .fetch_or(cmd as u32, Ordering::AcqRel);
            0
        }
        CMD_PRIVATE_EXPEDITED => {
            if (kernel.membarrier_registered.load(Ordering::Acquire)
                & (CMD_REGISTER_PRIVATE_EXPEDITED as u32))
                == 0
            {
                return errno::neg(EPERM);
            }
            std::sync::atomic::fence(Ordering::SeqCst);
            0
        }
        CMD_PRIVATE_EXPEDITED_SYNC_CORE => {
            if (kernel.membarrier_registered.load(Ordering::Acquire)
                & (CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE as u32))
                == 0
            {
                return errno::neg(EPERM);
            }
            std::sync::atomic::fence(Ordering::SeqCst);
            0
        }
        CMD_PRIVATE_EXPEDITED_RSEQ => {
            if (kernel.membarrier_registered.load(Ordering::Acquire)
                & (CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ as u32))
                == 0
            {
                return errno::neg(EPERM);
            }
            std::sync::atomic::fence(Ordering::SeqCst);
            0
        }
        _ => errno::neg(EINVAL),
    }
}

fn sys_listmount<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    req_ptr: u64,
    mnt_ids_ptr: u64,
    nr_mnt_ids: usize,
    flags: u64,
) -> i64 {
    const LISTMOUNT_REVERSE: u64 = 1 << 0;
    const MNT_ID_REQ_SIZE_VER0: u32 = 24;
    const LSMT_ROOT: u64 = u64::MAX;
    if (flags & !LISTMOUNT_REVERSE) != 0 {
        return errno::neg(EINVAL);
    }
    if req_ptr == 0 || mnt_ids_ptr == 0 {
        return errno::neg(EFAULT);
    }
    let mut raw = [0u8; 24];
    if mem.read_bytes(req_ptr, &mut raw).is_err() {
        return errno::neg(EFAULT);
    }
    let size = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let mnt_ns_fd = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let mnt_id = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let param = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    if size < MNT_ID_REQ_SIZE_VER0 || size > 64 {
        return errno::neg(EINVAL);
    }
    if mnt_ns_fd != 0 {
        let fd = mnt_ns_fd as i32;
        if fd < 0 || !kernel.fs.is_valid_fd(fd) {
            return errno::neg(EBADF);
        }
    }
    if mnt_id == 0 || param != 0 {
        return errno::neg(EINVAL);
    }
    if mnt_id != LSMT_ROOT && mnt_id != 1 {
        return errno::neg(ENOENT);
    }
    if mnt_id == 1
        && kernel.user_ns.lock().unwrap().euid != 0
        && (kernel.cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0
    {
        return errno::neg(EPERM);
    }
    if nr_mnt_ids == 0 {
        return 0;
    }
    let root_id: u64 = 1;
    if mem.write_u64(mnt_ids_ptr, root_id).is_err() {
        return errno::neg(EFAULT);
    }
    1
}

fn sys_io_setup<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    nr_events: i32,
    ctx_idp: u64,
) -> i64 {
    const AIO_MAX_NR: u32 = 65536;
    if ctx_idp == 0 {
        return errno::neg(EFAULT);
    }
    let Ok(existing) = mem.read_u64(ctx_idp) else {
        return errno::neg(EFAULT);
    };
    if existing != 0 || nr_events <= 0 {
        return errno::neg(EINVAL);
    }
    let nr = nr_events as u32;
    let mut map = kernel.aio_contexts.lock().unwrap();
    let total_used: u64 = map.values().map(|c| u64::from(c.max_events)).sum();
    if total_used.saturating_add(u64::from(nr)) > u64::from(AIO_MAX_NR) {
        return errno::neg(EAGAIN);
    }
    let ctx_id = kernel.next_aio_ctx_id.fetch_add(0x1000, Ordering::SeqCst);
    if mem.write_u64(ctx_idp, ctx_id).is_err() {
        return errno::neg(EFAULT);
    }
    map.insert(
        ctx_id,
        crate::AioContext {
            max_events: nr,
            events: std::collections::VecDeque::new(),
        },
    );
    0
}

fn sys_io_destroy<R: PrivilegeRatchet>(kernel: &GuestKernel<R>, ctx_id: u64) -> i64 {
    if ctx_id == 0 || kernel.aio_contexts.lock().unwrap().remove(&ctx_id).is_none() {
        return errno::neg(EINVAL);
    }
    0
}

fn sys_io_submit<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    ctx_id: u64,
    nr: i64,
    iocbpp: u64,
) -> i64 {
    if ctx_id == 0 || nr < 0 {
        return errno::neg(EINVAL);
    }
    if !kernel.aio_contexts.lock().unwrap().contains_key(&ctx_id) {
        return errno::neg(EINVAL);
    }
    if nr == 0 {
        return 0;
    }
    if iocbpp == 0 {
        return errno::neg(EFAULT);
    }
    let count = (nr as usize).min(1024);
    let mut submitted = 0i64;
    for i in 0..count {
        let ptr_addr = iocbpp.wrapping_add((i * 8) as u64);
        let Ok(cb_addr) = mem.read_u64(ptr_addr) else {
            return if submitted > 0 { submitted } else { errno::neg(EFAULT) };
        };
        if cb_addr == 0 {
            return if submitted > 0 { submitted } else { errno::neg(EFAULT) };
        }
        let mut cb = [0u8; 64];
        if mem.read_bytes(cb_addr, &mut cb).is_err() {
            return if submitted > 0 { submitted } else { errno::neg(EFAULT) };
        }
        let aio_data = u64::from_le_bytes(cb[0..8].try_into().unwrap());
        let aio_rw_flags = i32::from_le_bytes(cb[12..16].try_into().unwrap());
        let opcode = u16::from_le_bytes(cb[16..18].try_into().unwrap());
        let fd = i32::from_le_bytes(cb[20..24].try_into().unwrap());
        let buf_addr = u64::from_le_bytes(cb[24..32].try_into().unwrap());
        let nbytes = u64::from_le_bytes(cb[32..40].try_into().unwrap());
        let offset = i64::from_le_bytes(cb[40..48].try_into().unwrap());
        const IOCB_CMD_PREAD: u16 = 0;
        const IOCB_CMD_PWRITE: u16 = 1;
        const IOCB_CMD_FSYNC: u16 = 2;
        const IOCB_CMD_FDSYNC: u16 = 3;
        const IOCB_CMD_NOOP: u16 = 6;
        const RWF_NOWAIT: i32 = 0x8;
        let is_write = opcode == IOCB_CMD_PWRITE;
        let is_pipe_or_sock = match kernel.fs.aio_check_fd(fd, is_write) {
            Ok(v) => v,
            Err(e) => {
                return if submitted > 0 {
                    submitted
                } else {
                    errno::neg(e)
                };
            }
        };
        let res: i64 = match opcode {
            IOCB_CMD_PREAD => {
                if nbytes == 0 {
                    0
                } else if (aio_rw_flags & RWF_NOWAIT) != 0 && is_pipe_or_sock {
                    let ready = kernel
                        .fs
                        .poll_fd_readiness(fd, kernel.tid)
                        .map(|(m, _)| (m & (POLLIN | POLLHUP | POLLERR)) != 0)
                        .unwrap_or(false);
                    if !ready {
                        errno::neg(EAGAIN)
                    } else {
                        let mut tmp = vec![0u8; (nbytes as usize).min(MAX_IO_CHUNK)];
                        match kernel.fs.read(fd, &mut tmp) {
                            Ok(n) => {
                                if mem.write_bytes(buf_addr, &tmp[..n]).is_err() {
                                    errno::neg(EFAULT)
                                } else {
                                    n as i64
                                }
                            }
                            Err(e) => errno::neg(e),
                        }
                    }
                } else if is_pipe_or_sock {
                    let mut tmp = vec![0u8; (nbytes as usize).min(MAX_IO_CHUNK)];
                    match kernel.fs.read(fd, &mut tmp) {
                        Ok(n) => {
                            if mem.write_bytes(buf_addr, &tmp[..n]).is_err() {
                                errno::neg(EFAULT)
                            } else {
                                n as i64
                            }
                        }
                        Err(e) => errno::neg(e),
                    }
                } else {
                    sys_pread64(kernel, mem, fd, buf_addr, nbytes, offset.max(0) as u64)
                }
            }
            IOCB_CMD_PWRITE => {
                if nbytes == 0 {
                    0
                } else if is_pipe_or_sock {
                    let mut tmp = vec![0u8; (nbytes as usize).min(MAX_IO_CHUNK)];
                    if mem.read_bytes(buf_addr, &mut tmp).is_err() {
                        errno::neg(EFAULT)
                    } else {
                        match kernel.fs.write(fd, &tmp, kernel.cap_effective) {
                            Ok(n) => n as i64,
                            Err(e) => errno::neg(e),
                        }
                    }
                } else {
                    sys_pwrite64(kernel, mem, fd, buf_addr, nbytes, offset.max(0) as u64)
                }
            }
            IOCB_CMD_FSYNC | IOCB_CMD_FDSYNC | IOCB_CMD_NOOP => 0,
            _ => {
                return if submitted > 0 {
                    submitted
                } else {
                    errno::neg(EINVAL)
                };
            }
        };
        if let Some(ctx) = kernel.aio_contexts.lock().unwrap().get_mut(&ctx_id) {
            ctx.events.push_back(crate::AioCompletionEvent {
                data: aio_data,
                obj: cb_addr,
                res,
                res2: 0,
            });
        }
        submitted += 1;
    }
    submitted
}

fn sys_io_getevents<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    ctx_id: u64,
    min_nr: i64,
    nr: i64,
    events_ptr: u64,
    timeout_ptr: u64,
) -> i64 {
    if ctx_id == 0 || min_nr < 0 || nr < 0 {
        return errno::neg(EINVAL);
    }
    if timeout_ptr != 0 {
        let mut raw_ts = [0u8; LinuxTimespec::SIZE];
        if mem.read_bytes(timeout_ptr, &mut raw_ts).is_err() {
            return errno::neg(EFAULT);
        }
        let ts = LinuxTimespec::from_bytes(&raw_ts);
        if ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
            return errno::neg(EINVAL);
        }
    }
    let mut map = kernel.aio_contexts.lock().unwrap();
    let Some(ctx) = map.get_mut(&ctx_id) else {
        return errno::neg(EINVAL);
    };
    let take_n = (nr as usize).min(ctx.events.len());
    if take_n > 0 && events_ptr == 0 {
        return errno::neg(EFAULT);
    }
    let mut written = 0i64;
    for i in 0..take_n {
        let Some(ev) = ctx.events.pop_front() else {
            break;
        };
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&ev.data.to_le_bytes());
        raw[8..16].copy_from_slice(&ev.obj.to_le_bytes());
        raw[16..24].copy_from_slice(&ev.res.to_le_bytes());
        raw[24..32].copy_from_slice(&ev.res2.to_le_bytes());
        if mem
            .write_bytes(events_ptr.wrapping_add((i * 32) as u64), &raw)
            .is_err()
        {
            return if written > 0 {
                written
            } else {
                errno::neg(EFAULT)
            };
        }
        written += 1;
    }
    written
}

fn sys_io_cancel<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &M,
    ctx_id: u64,
    iocb_ptr: u64,
    result_ptr: u64,
) -> i64 {
    if iocb_ptr == 0 || result_ptr == 0 {
        return errno::neg(EFAULT);
    }
    let mut tmp = [0u8; 64];
    if mem.read_bytes(iocb_ptr, &mut tmp).is_err() {
        return errno::neg(EFAULT);
    }
    if ctx_id == 0 || !kernel.aio_contexts.lock().unwrap().contains_key(&ctx_id) {
        return errno::neg(EINVAL);
    }
    errno::neg(EAGAIN)
}

// ==================== SysV IPC & POSIX Mqueue syscall handlers ====================

fn sys_msgsnd<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &M,
    msqid: i32,
    msgp: u64,
    msgsz: isize,
    msgflg: i32,
) -> i64 {
    if msgsz < 0 || msgsz as usize > crate::sysvipc::MSGMAX {
        return errno::neg(EINVAL);
    }
    if msgp == 0 {
        return errno::neg(EFAULT);
    }
    let mut mtype_raw = [0u8; 8];
    if mem.read_bytes(msgp, &mut mtype_raw).is_err() {
        return errno::neg(EFAULT);
    }
    let mtype = i64::from_le_bytes(mtype_raw);
    let sz = msgsz as usize;
    let mut data = vec![0u8; sz];
    if sz > 0 && mem.read_bytes(msgp.wrapping_add(8), &mut data).is_err() {
        return errno::neg(EFAULT);
    }
    let uns = kernel.user_ns.lock().unwrap();
    let (uid, gid) = (uns.euid, uns.egid);
    drop(uns);
    let _sleep_guard = if (msgflg & crate::sysvipc::IPC_NOWAIT) == 0 {
        Some(SleepStateGuard::enter(&kernel.process_hooks))
    } else {
        None
    };
    match kernel.sysvipc.msgsnd(
        msqid,
        mtype,
        data,
        msgflg,
        kernel.config.pid as i32,
        uid,
        gid,
        &kernel.signals,
        kernel.tid,
        kernel.sigmask,
    ) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_msgrcv<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    msqid: i32,
    msgp: u64,
    msgsz: isize,
    msgtyp: i64,
    msgflg: i32,
) -> i64 {
    if msgsz < 0 {
        return errno::neg(EINVAL);
    }
    if msgp == 0 || !kernel.vma.is_range_writable(msgp, 8) {
        return errno::neg(EFAULT);
    }
    let sz = (msgsz as usize).min(1024 * 1024);
    let uns = kernel.user_ns.lock().unwrap();
    let (uid, gid) = (uns.euid, uns.egid);
    drop(uns);
    let mut entered_sleep = false;
    let res = kernel.sysvipc.msgrcv_with_sleep_hook(
        msqid,
        sz,
        msgtyp,
        msgflg,
        kernel.config.pid as i32,
        uid,
        gid,
        &kernel.signals,
        kernel.tid,
        kernel.sigmask,
        || {
            if !entered_sleep {
                entered_sleep = true;
                if let Some(ref hooks) = kernel.process_hooks {
                    hooks.on_proc_state('S');
                }
            }
        },
    );
    if entered_sleep {
        if let Some(ref hooks) = kernel.process_hooks {
            hooks.on_proc_state('R');
        }
    }
    match res {
        Ok((mtype, data)) => {
            if mem.write_bytes(msgp, &mtype.to_le_bytes()).is_err() {
                return errno::neg(EFAULT);
            }
            if !data.is_empty() && mem.write_bytes(msgp.wrapping_add(8), &data).is_err() {
                return errno::neg(EFAULT);
            }
            data.len() as i64
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_msgctl<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    msqid: i32,
    cmd: i32,
    buf_addr: u64,
) -> i64 {
    use crate::sysvipc::{IPC_INFO, IPC_SET, IPC_STAT, MSG_INFO, MSG_STAT, MSG_STAT_ANY};
    let clean = cmd & !0x100;
    let set_buf = if clean == IPC_SET {
        if buf_addr == 0 {
            return errno::neg(EFAULT);
        }
        let mut raw = [0u8; 120];
        if mem.read_bytes(buf_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        Some(raw)
    } else {
        None
    };
    let needs_write = matches!(clean, IPC_STAT | MSG_STAT | MSG_STAT_ANY | IPC_INFO | MSG_INFO);
    if needs_write && (buf_addr == 0 || !kernel.vma.is_range_writable(buf_addr, 32)) {
        return errno::neg(EFAULT);
    }
    let uns = kernel.user_ns.lock().unwrap();
    let (uid, gid) = (uns.euid, uns.egid);
    drop(uns);
    match kernel
        .sysvipc
        .msgctl(msqid, cmd, uid, gid, set_buf.as_ref().map(|b| &b[..]))
    {
        Ok((ret, maybe_out)) => {
            if let Some(out) = maybe_out {
                if mem.write_bytes(buf_addr, &out).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            i64::from(ret)
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_semtimedop<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &M,
    semid: i32,
    sops_addr: u64,
    nsops: usize,
    timeout_addr: u64,
) -> i64 {
    if nsops == 0 {
        return errno::neg(EINVAL);
    }
    if nsops > crate::sysvipc::SEMOPM {
        return errno::neg(E2BIG);
    }
    if sops_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mut raw = vec![0u8; nsops * 6];
    if mem.read_bytes(sops_addr, &mut raw).is_err() {
        return errno::neg(EFAULT);
    }
    let mut ops = Vec::with_capacity(nsops);
    for chunk in raw.chunks_exact(6) {
        let num = u16::from_le_bytes([chunk[0], chunk[1]]);
        let op = i16::from_le_bytes([chunk[2], chunk[3]]);
        let flg = i16::from_le_bytes([chunk[4], chunk[5]]);
        ops.push((num, op, flg));
    }
    let timeout = if timeout_addr != 0 {
        let mut ts_raw = [0u8; LinuxTimespec::SIZE];
        if mem.read_bytes(timeout_addr, &mut ts_raw).is_err() {
            return errno::neg(EFAULT);
        }
        let ts = LinuxTimespec::from_bytes(&ts_raw);
        match timespec_to_duration(&ts) {
            Ok(d) => Some(d),
            Err(e) => return errno::neg(e),
        }
    } else {
        None
    };
    let uns = kernel.user_ns.lock().unwrap();
    let (uid, gid) = (uns.euid, uns.egid);
    drop(uns);
    let mut entered_sleep = false;
    let res = kernel.sysvipc.semtimedop_with_sleep_hook(
        semid,
        &ops,
        timeout,
        kernel.config.pid as i32,
        uid,
        gid,
        &kernel.signals,
        kernel.tid,
        kernel.sigmask,
        || {
            if !entered_sleep {
                entered_sleep = true;
                if let Some(ref hooks) = kernel.process_hooks {
                    hooks.on_proc_state('S');
                }
            }
        },
    );
    if entered_sleep {
        if let Some(ref hooks) = kernel.process_hooks {
            hooks.on_proc_state('R');
        }
    }
    match res {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_semctl<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    semid: i32,
    semnum: i32,
    cmd: i32,
    arg: u64,
) -> i64 {
    use crate::sysvipc::{
        GETALL, IPC_INFO, IPC_SET, IPC_STAT, SEM_INFO, SEM_STAT, SEM_STAT_ANY, SETALL,
    };
    let clean = cmd & !0x100;
    let set_ds = if clean == IPC_SET {
        if arg == 0 {
            return errno::neg(EFAULT);
        }
        let mut raw = [0u8; 104];
        if mem.read_bytes(arg, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        Some(raw)
    } else {
        None
    };
    let array_in = if clean == SETALL {
        let n = match kernel.sysvipc.semctl_num_sems(semid) {
            Ok(n) => n,
            Err(e) => return errno::neg(e),
        };
        if arg == 0 {
            return errno::neg(EFAULT);
        }
        let mut raw = vec![0u8; n * 2];
        if mem.read_bytes(arg, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let vals: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(vals)
    } else {
        None
    };
    let needs_write = matches!(
        clean,
        IPC_STAT | SEM_STAT | SEM_STAT_ANY | IPC_INFO | SEM_INFO | GETALL
    );
    if needs_write && (arg == 0 || !kernel.vma.is_range_writable(arg, 2)) {
        return errno::neg(EFAULT);
    }
    let uns = kernel.user_ns.lock().unwrap();
    let (uid, gid) = (uns.euid, uns.egid);
    drop(uns);
    match kernel.sysvipc.semctl(
        semid,
        semnum,
        cmd,
        arg as i32,
        array_in.as_deref(),
        set_ds.as_ref().map(|b| &b[..]),
        kernel.config.pid as i32,
        uid,
        gid,
    ) {
        Ok((ret, maybe_ds, maybe_arr)) => {
            if let Some(ds) = maybe_ds {
                if mem.write_bytes(arg, &ds).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            if let Some(arr) = maybe_arr {
                let mut raw = Vec::with_capacity(arr.len() * 2);
                for v in arr {
                    raw.extend_from_slice(&v.to_le_bytes());
                }
                if mem.write_bytes(arg, &raw).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            i64::from(ret)
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_shmat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    shmid: i32,
    shmaddr: u64,
    shmflg: i32,
) -> i64 {
    use crate::sysvipc::{SHM_EXEC, SHM_REMAP, SHM_RND};
    let uns = kernel.user_ns.lock().unwrap();
    let (uid, gid) = (uns.euid, uns.egid);
    drop(uns);
    if shmaddr == 0 && (shmflg & SHM_REMAP) != 0 {
        return errno::neg(EINVAL);
    }
    let hint = if shmaddr != 0 && (shmflg & SHM_RND) != 0 {
        shmaddr & !0xFFF
    } else if shmaddr != 0 && (shmaddr & 0xFFF) != 0 {
        return errno::neg(EINVAL);
    } else {
        shmaddr
    };
    let (backing, path, size, rdonly, rmid_flag, newly_created) = match kernel
        .sysvipc
        .shm_prepare_attach_with_backend(
            shmid,
            shmflg,
            uid,
            gid,
            kernel.config.host_lock_backend.as_ref(),
        ) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    let aligned = ((size as u64) + 4095) & !4095;
    let mut prot = 1u32; // PROT_READ
    if !rdonly {
        prot |= 2; // PROT_WRITE
    }
    if (shmflg & SHM_EXEC) != 0 && rdonly {
        prot |= 4; // PROT_EXEC (W^X safe)
    }
    let mut flags = MAP_SHARED;
    if hint != 0 {
        flags |= if (shmflg & SHM_REMAP) != 0 {
            MAP_FIXED
        } else {
            MAP_FIXED_NOREPLACE
        };
    }
    let init_opt = if newly_created {
        None
    } else {
        let mut init_buf = vec![0u8; aligned as usize];
        let _ = std::os::unix::fs::FileExt::read_at(&*backing, &mut init_buf, 0);
        Some(init_buf)
    };
    let va = kernel.vma.mmap_with_backing(
        mem,
        hint,
        aligned,
        prot,
        flags,
        init_opt.as_deref(),
        Some("/SYSV (deleted)"),
        Some(crate::vma::SharedFileBacking {
            file: backing,
            host_path: path,
            file_offset: 0,
            mapped_len: aligned,
            writable: !rdonly,
            host_direct_mmap: false,
            memfd_seals: None,
            shm_removed: Some(rmid_flag),
            last_synced: Vec::new(),
        }),
    );
    if va < 0 {
        return va;
    }
    kernel
        .sysvipc
        .shm_record_attach(shmid, va as u64, aligned, kernel.config.pid as i32);
    if let Some(ref hooks) = kernel.process_hooks {
        hooks.on_shm_nattch_change(shmid, 1);
    }
    va
}

fn sys_shmdt<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    shmaddr: u64,
) -> i64 {
    if shmaddr == 0 || (shmaddr & 0xFFF) != 0 {
        return errno::neg(EINVAL);
    }
    let (shmid, aligned_len) = match kernel
        .sysvipc
        .shmdt_lookup_ex(shmaddr, kernel.config.pid as i32)
    {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    let _ = kernel.vma.munmap(mem, shmaddr, aligned_len);
    if let Some(ref hooks) = kernel.process_hooks {
        hooks.on_shm_nattch_change(shmid, -1);
    }
    0
}

fn sys_shmctl<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    shmid: i32,
    cmd: i32,
    buf_addr: u64,
) -> i64 {
    use crate::sysvipc::{IPC_INFO, IPC_SET, IPC_STAT, SHM_INFO, SHM_STAT, SHM_STAT_ANY};
    if let Some(ref hooks) = kernel.process_hooks {
        hooks.sync_shm_nattch();
    }
    let clean = cmd & !0x100;
    let set_buf = if clean == IPC_SET {
        if buf_addr == 0 {
            return errno::neg(EFAULT);
        }
        let mut raw = [0u8; 112];
        if mem.read_bytes(buf_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        Some(raw)
    } else {
        None
    };
    let needs_write = matches!(
        clean,
        IPC_STAT | SHM_STAT | SHM_STAT_ANY | IPC_INFO | SHM_INFO
    );
    if needs_write && (buf_addr == 0 || !kernel.vma.is_range_writable(buf_addr, 48)) {
        return errno::neg(EFAULT);
    }
    let uns = kernel.user_ns.lock().unwrap();
    let (uid, gid) = (uns.euid, uns.egid);
    drop(uns);
    match kernel
        .sysvipc
        .shmctl(shmid, cmd, uid, gid, set_buf.as_ref().map(|b| &b[..]))
    {
        Ok((ret, maybe_out)) => {
            if let Some(out) = maybe_out {
                if mem.write_bytes(buf_addr, &out).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            i64::from(ret)
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_mq_open<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    name_addr: u64,
    oflag: i32,
    mode: u32,
    attr_addr: u64,
) -> i64 {
    let Ok(name) = mem.read_cstr(name_addr, 512) else {
        return errno::neg(EFAULT);
    };
    let attr = if (oflag & O_CREAT) != 0 && attr_addr != 0 {
        let mut raw = [0u8; 64];
        if mem.read_bytes(attr_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        crate::sysvipc::PosixMqAttr::from_bytes(&raw)
    } else {
        None
    };
    let (fsuid, fsgid) = {
        let u = kernel.user_ns.lock().unwrap();
        (u.fsuid, u.fsgid)
    };
    let groups = kernel.supplementary_groups.lock().unwrap().clone();
    let umask = kernel.umask.load(Ordering::Acquire);
    let qmax = kernel.fs.mqueue_queues_max();
    match kernel.posix_mq.open_with_creds(
        &name,
        oflag,
        mode,
        umask,
        attr,
        fsuid,
        fsgid,
        kernel.cap_effective,
        &groups,
        qmax,
    ) {
        Ok((q, created)) => match kernel.fs.alloc_posix_mq_fd(q, oflag) {
            Ok(fd) => i64::from(fd),
            Err(e) => {
                if created {
                    let _ = kernel.posix_mq.unlink(&name);
                }
                errno::neg(e)
            }
        },
        Err(e) => errno::neg(e),
    }
}

fn sys_mq_unlink<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &M,
    name_addr: u64,
) -> i64 {
    let Ok(name) = mem.read_cstr(name_addr, 512) else {
        return errno::neg(EFAULT);
    };
    let fsuid = kernel.user_ns.lock().unwrap().fsuid;
    match kernel
        .posix_mq
        .unlink_with_creds(&name, fsuid, kernel.cap_effective)
    {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn parse_abs_realtime_deadline<M: GuestMemory>(
    mem: &M,
    ts_addr: u64,
) -> Result<Option<Instant>, i32> {
    if ts_addr == 0 {
        return Ok(None);
    }
    let mut raw = [0u8; LinuxTimespec::SIZE];
    if mem.read_bytes(ts_addr, &mut raw).is_err() {
        return Err(EFAULT);
    }
    let ts = LinuxTimespec::from_bytes(&raw);
    if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return Err(EINVAL);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let target = Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32);
    let rem = target.saturating_sub(now);
    Ok(Some(Instant::now() + rem))
}

fn sys_mq_timedsend<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &M,
    mqdes: i32,
    msg_ptr: u64,
    msg_len: usize,
    msg_prio: u32,
    abs_timeout_addr: u64,
) -> i64 {
    let (q, flags) = match kernel.fs.posix_mq_get(mqdes) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    if (flags & O_ACCMODE) == hypercage_abi::syscall::O_RDONLY {
        return errno::neg(EBADF);
    }
    let nonblock = (flags & hypercage_abi::syscall::O_NONBLOCK) != 0;
    let deadline = match parse_abs_realtime_deadline(mem, abs_timeout_addr) {
        Ok(d) => d,
        Err(e) => return errno::neg(e),
    };
    if msg_len > 1024 * 1024 {
        return errno::neg(hypercage_abi::errno::EMSGSIZE);
    }
    let mut data = vec![0u8; msg_len];
    if msg_len > 0 && (msg_ptr == 0 || mem.read_bytes(msg_ptr, &mut data).is_err()) {
        return errno::neg(EFAULT);
    }
    let _sleep_guard = if !nonblock {
        Some(SleepStateGuard::enter(&kernel.process_hooks))
    } else {
        None
    };
    match q.send(
        data,
        msg_prio,
        nonblock,
        deadline,
        &kernel.signals,
        kernel.tid,
        kernel.sigmask,
    ) {
        Ok(maybe_notify) => {
            if let Some(n) = maybe_notify {
                if n.sigev_notify == 0 /* SIGEV_SIGNAL */ && n.sigev_signo > 0 && n.sigev_signo <= 64 {
                    kernel.signals.queue_to_process(PendingSignal {
                        signum: n.sigev_signo,
                        si_code: -3, // SI_MESGQ
                        si_pid: kernel.config.pid as i32,
                        si_uid: kernel.config.uid,
                        si_value: Some(n.sigev_value),
                        si_sigsys: None,
                    });
                } else if n.sigev_notify == 2 /* SIGEV_THREAD */ {
                    if let Some(mut cookie) = n.nl_cookie {
                        cookie[31] = 1; // NOTIFY_WOKENUP
                        kernel
                            .fs
                            .netlink_push_msg(n.sigev_signo as i32, cookie.to_vec());
                    }
                }
            }
            kernel.fs.event_bus().notify();
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_mq_timedreceive<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    mqdes: i32,
    msg_ptr: u64,
    msg_len: usize,
    prio_ptr: u64,
    abs_timeout_addr: u64,
) -> i64 {
    let (q, flags) = match kernel.fs.posix_mq_get(mqdes) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    if (flags & O_ACCMODE) == O_WRONLY {
        return errno::neg(EBADF);
    }
    if msg_len > 0 && (msg_ptr == 0 || !kernel.vma.is_range_writable(msg_ptr, 1)) {
        return errno::neg(EFAULT);
    }
    let nonblock = (flags & hypercage_abi::syscall::O_NONBLOCK) != 0;
    let deadline = match parse_abs_realtime_deadline(mem, abs_timeout_addr) {
        Ok(d) => d,
        Err(e) => return errno::neg(e),
    };
    let _sleep_guard = if !nonblock {
        Some(SleepStateGuard::enter(&kernel.process_hooks))
    } else {
        None
    };
    match q.receive(
        msg_len,
        nonblock,
        deadline,
        &kernel.signals,
        kernel.tid,
        kernel.sigmask,
    ) {
        Ok((prio, payload)) => {
            if !payload.is_empty() && mem.write_bytes(msg_ptr, &payload).is_err() {
                return errno::neg(EFAULT);
            }
            if prio_ptr != 0 && mem.write_u32(prio_ptr, prio).is_err() {
                return errno::neg(EFAULT);
            }
            kernel.fs.event_bus().notify();
            payload.len() as i64
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_mq_notify<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &M,
    mqdes: i32,
    sevp_addr: u64,
) -> i64 {
    let spec = if sevp_addr != 0 {
        let mut raw = [0u8; 64];
        if mem.read_bytes(sevp_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let sigev_value = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let sigev_signo = i32::from_le_bytes(raw[8..12].try_into().unwrap());
        let sigev_notify = i32::from_le_bytes(raw[12..16].try_into().unwrap());
        if !matches!(sigev_notify, 0 | 1 | 2) {
            return errno::neg(EINVAL);
        }
        if sigev_notify == 0 && !(1..=64).contains(&sigev_signo) {
            return errno::neg(EINVAL);
        }
        let nl_cookie = if sigev_notify == 2 /* SIGEV_THREAD */ {
            let mut cookie = [0u8; 32];
            if sigev_value == 0 || mem.read_bytes(sigev_value, &mut cookie).is_err() {
                return errno::neg(EFAULT);
            }
            if let Err(e) = kernel.fs.netlink_enable_blocking(sigev_signo) {
                return errno::neg(e);
            }
            Some(cookie)
        } else {
            None
        };
        Some(crate::sysvipc::MqNotifySpec {
            owner_pid: kernel.config.pid as i32,
            sigev_notify,
            sigev_signo: sigev_signo.max(0) as u32,
            sigev_value,
            nl_cookie,
        })
    } else {
        None
    };
    let (q, _) = match kernel.fs.posix_mq_get(mqdes) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    match q.set_notify(spec, kernel.config.pid as i32) {
        Ok(removed) => {
            if let Some(old) = removed {
                if old.sigev_notify == 2 {
                    if let Some(mut cookie) = old.nl_cookie {
                        cookie[31] = 2; // NOTIFY_REMOVED
                        kernel
                            .fs
                            .netlink_push_msg(old.sigev_signo as i32, cookie.to_vec());
                    }
                }
            }
            0
        }
        Err(e) => errno::neg(e),
    }
}

fn sys_mq_getsetattr<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    mqdes: i32,
    newattr_addr: u64,
    oldattr_addr: u64,
) -> i64 {
    let (q, old_flags) = match kernel.fs.posix_mq_get(mqdes) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    if oldattr_addr != 0 {
        let old = crate::sysvipc::PosixMqAttr {
            mq_flags: i64::from(old_flags & hypercage_abi::syscall::O_NONBLOCK),
            mq_maxmsg: q.maxmsg() as i64,
            mq_msgsize: q.msgsize() as i64,
            mq_curmsgs: q.curmsgs() as i64,
        };
        if mem.write_bytes(oldattr_addr, &old.to_bytes()).is_err() {
            return errno::neg(EFAULT);
        }
    }
    if newattr_addr != 0 {
        let mut raw = [0u8; 64];
        if mem.read_bytes(newattr_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        if let Some(na) = crate::sysvipc::PosixMqAttr::from_bytes(&raw) {
            let _ = kernel.fs.posix_mq_set_flags(mqdes, na.mq_flags as i32);
        }
    }
    0
}

fn try_socket_ioctl<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    req: u64,
    arg: u64,
) -> Option<i64> {
    let is_sock = kernel.fs.virt_socket_info(fd).is_some()
        || kernel.fs.is_unix_socket(fd)
        || kernel.fs.is_netlink_socket(fd);
    let req32 = req as u32;
    const FIOSETOWN: u32 = 0x8901;
    const SIOCSPGRP: u32 = 0x8902;
    const FIOGETOWN: u32 = 0x8903;
    const SIOCGPGRP: u32 = 0x8904;
    const SIOCATMARK: u32 = 0x8905;
    const SIOCGSTAMP_OLD: u32 = 0x8906;
    const SIOCGIFCONF: u32 = 0x8912;
    const SIOCGIFFLAGS: u32 = 0x8913;
    const SIOCSIFFLAGS: u32 = 0x8914;
    const SIOCGIFADDR: u32 = 0x8915;
    const SIOCGIFBRDADDR: u32 = 0x8919;
    const SIOCGIFNETMASK: u32 = 0x891B;
    const SIOCGIFMTU: u32 = 0x8921;
    const SIOCGIFHWADDR: u32 = 0x8927;
    const SIOCGIFINDEX: u32 = 0x8933;
    if !(0x8900..=0x89FF).contains(&req32) {
        return None;
    }
    if !is_sock {
        return Some(errno::neg(ENOTTY));
    }
    match req32 {
        FIOSETOWN | SIOCSPGRP => {
            if arg == 0 || mem.read_u32(arg).is_err() {
                return Some(errno::neg(EFAULT));
            }
            Some(0)
        }
        FIOGETOWN | SIOCGPGRP => {
            if arg == 0
                || !kernel.vma.is_range_writable(arg, 4)
                || mem.write_u32(arg, kernel.config.pid).is_err()
            {
                return Some(errno::neg(EFAULT));
            }
            Some(0)
        }
        SIOCATMARK => {
            if let Ok((_, ty)) = lookup_socket_meta(kernel, fd) {
                if ty == SOCK_DGRAM as u32 {
                    return Some(errno::neg(ENOTTY));
                }
            }
            if arg == 0
                || !kernel.vma.is_range_writable(arg, 4)
                || mem.write_u32(arg, 0).is_err()
            {
                return Some(errno::neg(EFAULT));
            }
            Some(0)
        }
        SIOCGSTAMP_OLD => {
            if arg == 0
                || !kernel.vma.is_range_writable(arg, 16)
                || mem.write_bytes(arg, &[0u8; 16]).is_err()
            {
                return Some(errno::neg(EFAULT));
            }
            Some(0)
        }
        SIOCGIFCONF => {
            // struct ifconf { int ifc_len; pad(4); union { char *ifc_buf; struct ifreq *ifc_req; }; } (16 bytes on 64-bit)
            if arg == 0 || !kernel.vma.is_range_writable(arg, 16) {
                return Some(errno::neg(EFAULT));
            }
            let mut raw = [0u8; 16];
            if mem.read_bytes(arg, &mut raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let ifc_len = i32::from_le_bytes(raw[0..4].try_into().unwrap());
            let ifc_buf = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            const IFREQ_SIZE: usize = 40;
            if ifc_buf == 0 {
                raw[0..4].copy_from_slice(&(IFREQ_SIZE as i32).to_le_bytes());
                return if mem.write_bytes(arg, &raw).is_err() {
                    Some(errno::neg(EFAULT))
                } else {
                    Some(0)
                };
            }
            if ifc_len < 0 {
                return Some(errno::neg(EINVAL));
            }
            if (ifc_len as usize) < IFREQ_SIZE {
                raw[0..4].copy_from_slice(&0i32.to_le_bytes());
                return if mem.write_bytes(arg, &raw).is_err() {
                    Some(errno::neg(EFAULT))
                } else {
                    Some(0)
                };
            }
            if !kernel.vma.is_range_writable(ifc_buf, IFREQ_SIZE as u64) {
                return Some(errno::neg(EFAULT));
            }
            let mut ifr = [0u8; IFREQ_SIZE];
            ifr[0..2].copy_from_slice(b"lo");
            // sockaddr_in at offset 16: family=AF_INET(2), port=0, addr=127.0.0.1
            ifr[16..18].copy_from_slice(&hypercage_abi::syscall::AF_INET.to_le_bytes());
            ifr[20..24].copy_from_slice(&[127, 0, 0, 1]);
            if mem.write_bytes(ifc_buf, &ifr).is_err() {
                return Some(errno::neg(EFAULT));
            }
            raw[0..4].copy_from_slice(&(IFREQ_SIZE as i32).to_le_bytes());
            if mem.write_bytes(arg, &raw).is_err() {
                return Some(errno::neg(EFAULT));
            }
            Some(0)
        }
        SIOCGIFFLAGS
        | SIOCGIFADDR
        | SIOCGIFBRDADDR
        | SIOCGIFNETMASK
        | SIOCGIFMTU
        | SIOCGIFHWADDR
        | SIOCGIFINDEX => {
            const IFREQ_SIZE: usize = 40;
            if arg == 0 || !kernel.vma.is_range_writable(arg, IFREQ_SIZE as u64) {
                return Some(errno::neg(EFAULT));
            }
            let mut ifr = [0u8; IFREQ_SIZE];
            if mem.read_bytes(arg, &mut ifr).is_err() {
                return Some(errno::neg(EFAULT));
            }
            let nul = ifr[..16].iter().position(|&b| b == 0).unwrap_or(16);
            let name = std::str::from_utf8(&ifr[..nul]).unwrap_or("");
            if name != "lo" {
                return Some(errno::neg(hypercage_abi::errno::ENODEV));
            }
            ifr[16..IFREQ_SIZE].fill(0);
            match req32 {
                SIOCGIFFLAGS => {
                    // IFF_UP(0x1) | IFF_LOOPBACK(0x8) | IFF_RUNNING(0x40)
                    let flags: i16 = 0x1 | 0x8 | 0x40;
                    ifr[16..18].copy_from_slice(&flags.to_le_bytes());
                }
                SIOCGIFADDR => {
                    ifr[16..18].copy_from_slice(&hypercage_abi::syscall::AF_INET.to_le_bytes());
                    ifr[20..24].copy_from_slice(&[127, 0, 0, 1]);
                }
                SIOCGIFBRDADDR => {
                    ifr[16..18].copy_from_slice(&hypercage_abi::syscall::AF_INET.to_le_bytes());
                    ifr[20..24].copy_from_slice(&[127, 255, 255, 255]);
                }
                SIOCGIFNETMASK => {
                    ifr[16..18].copy_from_slice(&hypercage_abi::syscall::AF_INET.to_le_bytes());
                    ifr[20..24].copy_from_slice(&[255, 0, 0, 0]);
                }
                SIOCGIFMTU => {
                    ifr[16..20].copy_from_slice(&65536i32.to_le_bytes());
                }
                SIOCGIFHWADDR => {
                    // ARPHRD_LOOPBACK = 772
                    ifr[16..18].copy_from_slice(&772u16.to_le_bytes());
                }
                SIOCGIFINDEX => {
                    ifr[16..20].copy_from_slice(&1i32.to_le_bytes());
                }
                _ => {}
            }
            if mem.write_bytes(arg, &ifr).is_err() {
                return Some(errno::neg(EFAULT));
            }
            Some(0)
        }
        SIOCSIFFLAGS => {
            let mut ifr = [0u8; 40];
            if arg == 0 || mem.read_bytes(arg, &mut ifr).is_err() {
                return Some(errno::neg(EFAULT));
            }
            if (kernel.cap_effective & (1u64 << 12)) == 0 {
                return Some(errno::neg(EPERM));
            }
            Some(0)
        }
        0x8922 /* SIOCSIFMTU */ => {
            let mut ifr = [0u8; 40];
            if arg == 0 || mem.read_bytes(arg, &mut ifr).is_err() {
                return Some(errno::neg(EFAULT));
            }
            Some(0)
        }
        _ => Some(errno::neg(EINVAL)),
    }
}

fn sys_vmsplice<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    iov_addr: u64,
    nr_segs: u64,
    flags: u32,
) -> i64 {
    const SPLICE_F_MOVE: u32 = 1;
    const SPLICE_F_NONBLOCK: u32 = 2;
    const SPLICE_F_MORE: u32 = 4;
    const SPLICE_F_GIFT: u32 = 8;
    if (flags & !(SPLICE_F_MOVE | SPLICE_F_NONBLOCK | SPLICE_F_MORE | SPLICE_F_GIFT)) != 0 {
        return errno::neg(EINVAL);
    }
    if nr_segs > 1024 {
        return errno::neg(EINVAL);
    }
    let is_write_end = match kernel.fs.vmsplice_pipe_direction(fd) {
        Ok(w) => w,
        Err(e) => return errno::neg(e),
    };
    if nr_segs == 0 {
        return 0;
    }
    let iovs = match read_iovecs(mem, iov_addr, nr_segs) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    let nonblock = (flags & SPLICE_F_NONBLOCK) != 0;
    let _sleep_guard = if !nonblock {
        Some(SleepStateGuard::enter(&kernel.process_hooks))
    } else {
        None
    };
    let mut total: usize = 0;
    if is_write_end {
        for iov in iovs {
            if iov.iov_len == 0 {
                continue;
            }
            let len = (iov.iov_len as usize).min(MAX_IO_CHUNK);
            let mut buf = vec![0u8; len];
            if mem.read_bytes(iov.iov_base, &mut buf).is_err() {
                return if total > 0 { total as i64 } else { errno::neg(EFAULT) };
            }
            let mut off = 0usize;
            while off < buf.len() {
                match kernel.fs.pipe_vmsplice_write(fd, &buf[off..], true) {
                    Ok(0) => break,
                    Ok(n) => {
                        off += n;
                        total += n;
                    }
                    Err(e) if e == EAGAIN && total > 0 => return total as i64,
                    Err(e) if e == EAGAIN && !nonblock => {
                        if kernel.futex.is_exiting()
                            || kernel.is_timed_out()
                            || kernel
                                .signals
                                .has_unblocked_pending(kernel.tid, kernel.sigmask)
                        {
                            return if total > 0 { total as i64 } else { errno::neg(EINTR) };
                        }
                        let bus = kernel.fs.event_bus();
                        let gen = bus.snapshot();
                        bus.wait_until(gen, Some(Instant::now() + Duration::from_millis(2)));
                    }
                    Err(e) => {
                        if e == EPIPE {
                            let _ = kernel.signals.queue_to_thread(
                                kernel.tid,
                                PendingSignal {
                                    signum: SIGPIPE,
                                    si_code: SI_USER,
                                    si_pid: kernel.config.pid as i32,
                                    si_uid: kernel.user_ns.lock().unwrap().euid,
                                    si_value: None,
                                    si_sigsys: None,
                                },
                            );
                        }
                        return if total > 0 { total as i64 } else { errno::neg(e) };
                    }
                }
            }
        }
    } else {
        for iov in iovs {
            if iov.iov_len == 0 {
                continue;
            }
            let len = (iov.iov_len as usize).min(MAX_IO_CHUNK);
            if !kernel.vma.is_range_writable(iov.iov_base, len as u64) {
                return if total > 0 { total as i64 } else { errno::neg(EFAULT) };
            }
            let mut buf = vec![0u8; len];
            loop {
                let nb = nonblock || total > 0;
                match kernel.fs.pipe_vmsplice_read(fd, &mut buf, nb) {
                    Ok(0) => return total as i64,
                    Ok(n) => {
                        if mem.write_bytes(iov.iov_base, &buf[..n]).is_err() {
                            return if total > 0 { total as i64 } else { errno::neg(EFAULT) };
                        }
                        total += n;
                        if n < len {
                            return total as i64;
                        }
                        break;
                    }
                    Err(e) if e == EAGAIN && total > 0 => return total as i64,
                    Err(e) if e == EAGAIN && !nonblock => {
                        if kernel.futex.is_exiting()
                            || kernel.is_timed_out()
                            || kernel
                                .signals
                                .has_unblocked_pending(kernel.tid, kernel.sigmask)
                        {
                            return if total > 0 { total as i64 } else { errno::neg(EINTR) };
                        }
                        let bus = kernel.fs.event_bus();
                        let gen = bus.snapshot();
                        bus.wait_until(gen, Some(Instant::now() + Duration::from_millis(2)));
                    }
                    Err(e) => {
                        return if total > 0 { total as i64 } else { errno::neg(e) };
                    }
                }
            }
        }
    }
    total as i64
}

fn sys_name_to_handle_at<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    dirfd: i32,
    pathname_addr: u64,
    handle_addr: u64,
    mount_id_addr: u64,
    flags: i32,
) -> i64 {
    const MAX_HANDLE_SZ: u32 = 128;
    const HANDLE_LEN: u32 = 8;
    if handle_addr == 0 || mount_id_addr == 0 {
        return errno::neg(EFAULT);
    }
    if !kernel.vma.is_range_writable(handle_addr, 8)
        || !kernel.vma.is_range_writable(mount_id_addr, 4)
    {
        return errno::neg(EFAULT);
    }
    let Ok(user_bytes) = mem.read_u32(handle_addr) else {
        return errno::neg(EFAULT);
    };
    if user_bytes > MAX_HANDLE_SZ {
        return errno::neg(EINVAL);
    }
    let path = match read_path(mem, pathname_addr) {
        Ok(p) => p,
        Err(e) => return errno::neg(e),
    };
    let snap = kernel.proc_snapshot();
    let (hid, mnt_id) = match kernel.fs.name_to_handle_at(dirfd, &path, flags, &snap) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    if user_bytes < HANDLE_LEN {
        let _ = mem.write_u32(handle_addr, HANDLE_LEN);
        return errno::neg(hypercage_abi::errno::EOVERFLOW);
    }
    if !kernel
        .vma
        .is_range_writable(handle_addr, 8 + u64::from(HANDLE_LEN))
    {
        return errno::neg(EFAULT);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&HANDLE_LEN.to_le_bytes());
    out[4..8].copy_from_slice(&1i32.to_le_bytes()); // handle_type = FILEID_INO32_GEN
    out[8..16].copy_from_slice(&hid.to_le_bytes());
    if mem.write_bytes(handle_addr, &out).is_err() {
        return errno::neg(EFAULT);
    }
    if mem.write_u32(mount_id_addr, mnt_id as u32).is_err() {
        return errno::neg(EFAULT);
    }
    0
}

fn sys_open_by_handle_at<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    mount_fd: i32,
    handle_addr: u64,
    flags: i32,
) -> i64 {
    if (kernel.cap_effective & (1u64 << 2)) == 0 {
        return errno::neg(EPERM);
    }
    if mount_fd != AT_FDCWD && !kernel.fs.is_valid_fd(mount_fd) {
        return errno::neg(EBADF);
    }
    if handle_addr == 0 {
        return errno::neg(EFAULT);
    }
    let mut hdr = [0u8; 8];
    if mem.read_bytes(handle_addr, &mut hdr).is_err() {
        return errno::neg(EFAULT);
    }
    let handle_bytes = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    if handle_bytes < 8 || handle_bytes > 128 {
        return errno::neg(EINVAL);
    }
    let Ok(hid) = mem.read_u64(handle_addr + 8) else {
        return errno::neg(EFAULT);
    };
    let Some(rec) = kernel.fs.lookup_file_handle(hid) else {
        return errno::neg(hypercage_abi::errno::ESTALE);
    };
    if let Err(e) = kernel
        .fs
        .validate_open_by_handle_mount_fd(mount_fd, rec.mount_id)
    {
        return errno::neg(e);
    }
    if rec.is_symlink && (flags & hypercage_abi::syscall::O_PATH) == 0 {
        return errno::neg(hypercage_abi::errno::ELOOP);
    }
    let snap = kernel.proc_snapshot();
    match kernel.fs.openat_with_mode(
        AT_FDCWD,
        &rec.vpath.to_string_lossy(),
        flags | if rec.is_symlink {
            hypercage_abi::syscall::O_NOFOLLOW
        } else {
            0
        },
        0,
        kernel.umask.load(Ordering::Acquire),
        &snap,
    ) {
        Ok(fd) => i64::from(fd),
        Err(ENOENT) => errno::neg(hypercage_abi::errno::ESTALE),
        Err(e) => errno::neg(e),
    }
}

fn sys_adjtimex<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    txc_addr: u64,
) -> i64 {
    const TIMEX_SIZE: usize = 208;
    if txc_addr == 0 || !kernel.vma.is_range_writable(txc_addr, TIMEX_SIZE as u64) {
        return errno::neg(EFAULT);
    }
    let mut raw = [0u8; TIMEX_SIZE];
    if mem.read_bytes(txc_addr, &mut raw).is_err() {
        return errno::neg(EFAULT);
    }
    let modes = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let in_offset = i64::from_le_bytes(raw[8..16].try_into().unwrap());
    let in_freq = i64::from_le_bytes(raw[16..24].try_into().unwrap());
    let in_maxerror = i64::from_le_bytes(raw[24..32].try_into().unwrap());
    let in_esterror = i64::from_le_bytes(raw[32..40].try_into().unwrap());
    let in_status = i32::from_le_bytes(raw[40..44].try_into().unwrap());
    let in_constant = i64::from_le_bytes(raw[48..56].try_into().unwrap());
    let in_time_sec = i64::from_le_bytes(raw[72..80].try_into().unwrap());
    let in_time_usec = i64::from_le_bytes(raw[80..88].try_into().unwrap());
    let in_tick = i64::from_le_bytes(raw[88..96].try_into().unwrap());

    const ADJ_OFFSET: u32 = 0x0001;
    const ADJ_FREQUENCY: u32 = 0x0002;
    const ADJ_MAXERROR: u32 = 0x0004;
    const ADJ_ESTERROR: u32 = 0x0008;
    const ADJ_STATUS: u32 = 0x0010;
    const ADJ_TIMECONST: u32 = 0x0020;
    const ADJ_TAI: u32 = 0x0080;
    const ADJ_SETOFFSET: u32 = 0x0100;
    const ADJ_MICRO: u32 = 0x1000;
    const ADJ_NANO: u32 = 0x2000;
    const ADJ_TICK: u32 = 0x4000;
    const ADJ_ADJTIME: u32 = 0x8000;
    const ADJ_OFFSET_SINGLESHOT: u32 = 0x8001;
    const ADJ_OFFSET_SS_READ: u32 = 0xA001;
    const STA_INS: i32 = 0x0010;
    const STA_DEL: i32 = 0x0020;
    const STA_NANO: i32 = 0x2000;
    const STA_RONLY: i32 = 0xFF00;

    if (modes & ADJ_ADJTIME) != 0
        && modes != ADJ_OFFSET_SINGLESHOT
        && modes != ADJ_OFFSET_SS_READ
    {
        return errno::neg(EINVAL);
    }
    if modes != 0 && modes != ADJ_OFFSET_SS_READ && (kernel.cap_effective & (1u64 << 25)) == 0 {
        return errno::neg(EPERM);
    }
    if (modes & ADJ_TICK) != 0 && !(9_000..=11_000).contains(&in_tick) {
        return errno::neg(EINVAL);
    }
    if (modes & ADJ_SETOFFSET) != 0 {
        let nano = (modes & ADJ_NANO) != 0;
        let max_sub = if nano { 1_000_000_000 } else { 1_000_000 };
        if !(0..max_sub).contains(&in_time_usec) {
            return errno::neg(EINVAL);
        }
    }
    if (modes & ADJ_OFFSET) != 0 && modes != ADJ_OFFSET_SINGLESHOT && modes != ADJ_OFFSET_SS_READ {
        let nano = (modes & ADJ_NANO) != 0
            || ((kernel.vtime.lock().unwrap().timex_status & STA_NANO) != 0
                && (modes & ADJ_MICRO) == 0);
        let limit = if nano { 500_000_000 } else { 512_000 };
        if !(-limit..=limit).contains(&in_offset) {
            return errno::neg(EINVAL);
        }
    }
    if (modes & ADJ_FREQUENCY) != 0 && !(-32_768_000..=32_768_000).contains(&in_freq) {
        return errno::neg(EINVAL);
    }

    let mut did_set_realtime = false;
    let (rt_sec, rt_nsec, out_off, out_freq, out_maxerr, out_esterr, out_status, out_const, out_prec, out_tol, out_tick, out_tai) = {
        let mut vt = kernel.vtime.lock().unwrap();
        if (modes & ADJ_NANO) != 0 {
            vt.timex_status |= STA_NANO;
        }
        if (modes & ADJ_MICRO) != 0 {
            vt.timex_status &= !STA_NANO;
        }
        if (modes & ADJ_STATUS) != 0 {
            vt.timex_status = (vt.timex_status & STA_RONLY) | (in_status & !STA_RONLY);
        }
        if (modes & ADJ_OFFSET) != 0 && modes != ADJ_OFFSET_SS_READ {
            vt.timex_offset = in_offset;
        }
        if (modes & ADJ_FREQUENCY) != 0 {
            vt.timex_freq = in_freq.clamp(-32_768_000, 32_768_000);
        }
        if (modes & ADJ_MAXERROR) != 0 {
            vt.timex_maxerror = in_maxerror;
        }
        if (modes & ADJ_ESTERROR) != 0 {
            vt.timex_esterror = in_esterror;
        }
        if (modes & ADJ_TIMECONST) != 0 {
            vt.timex_constant = in_constant.clamp(0, 10);
        }
        if (modes & ADJ_TAI) != 0 && in_constant > 0 {
            vt.timex_tai = in_constant as i32;
        }
        if (modes & ADJ_TICK) != 0 {
            vt.timex_tick = in_tick;
        }
        if (modes & ADJ_SETOFFSET) != 0 {
            let sub_ns = if (modes & ADJ_NANO) != 0 {
                in_time_usec
            } else {
                in_time_usec * 1000
            };
            let delta_ns = in_time_sec
                .saturating_mul(1_000_000_000)
                .saturating_add(sub_ns);
            vt.add_realtime_offset_ns(delta_ns);
            did_set_realtime = true;
        }
        let (s, ns) = vt.realtime_now_sec_nsec();
        (
            s,
            ns,
            vt.timex_offset,
            vt.timex_freq,
            vt.timex_maxerror,
            vt.timex_esterror,
            vt.timex_status,
            vt.timex_constant,
            vt.timex_precision,
            vt.timex_tolerance,
            vt.timex_tick,
            vt.timex_tai,
        )
    };
    if did_set_realtime {
        clear_vvar_tsc_valid(kernel, mem);
        kernel.fs.event_bus().notify();
    }

    let is_nano = (out_status & STA_NANO) != 0;
    let time_sub = if is_nano { rt_nsec } else { rt_nsec / 1000 };
    raw[8..16].copy_from_slice(&out_off.to_le_bytes());
    raw[16..24].copy_from_slice(&out_freq.to_le_bytes());
    raw[24..32].copy_from_slice(&out_maxerr.to_le_bytes());
    raw[32..40].copy_from_slice(&out_esterr.to_le_bytes());
    raw[40..44].copy_from_slice(&out_status.to_le_bytes());
    raw[48..56].copy_from_slice(&out_const.to_le_bytes());
    raw[56..64].copy_from_slice(&out_prec.to_le_bytes());
    raw[64..72].copy_from_slice(&out_tol.to_le_bytes());
    raw[72..80].copy_from_slice(&rt_sec.to_le_bytes());
    raw[80..88].copy_from_slice(&time_sub.to_le_bytes());
    raw[88..96].copy_from_slice(&out_tick.to_le_bytes());
    raw[160..164].copy_from_slice(&out_tai.to_le_bytes());
    if mem.write_bytes(txc_addr, &raw).is_err() {
        return errno::neg(EFAULT);
    }
    if (out_status & STA_INS) != 0 {
        1 // TIME_INS
    } else if (out_status & STA_DEL) != 0 {
        2 // TIME_DEL
    } else {
        0 // TIME_OK
    }
}

fn sys_clock_adjtime<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    clk_id: i32,
    txc_addr: u64,
) -> i64 {
    if clk_id != CLOCK_REALTIME {
        return errno::neg(if clk_id < 0 { ENODEV } else { EINVAL });
    }
    sys_adjtimex(kernel, mem, txc_addr)
}

fn read_vm_iovecs<M: GuestMemory>(
    mem: &M,
    vec_addr: u64,
    iovcnt: u64,
) -> Result<(Vec<(u64, u64)>, u64), i32> {
    const IOV_MAX: u64 = 1024;
    if iovcnt > IOV_MAX {
        return Err(EINVAL);
    }
    if iovcnt == 0 {
        return Ok((Vec::new(), 0));
    }
    if vec_addr == 0 {
        return Err(EFAULT);
    }
    let byte_len = (iovcnt as usize) * 16;
    let mut raw = vec![0u8; byte_len];
    if mem.read_bytes(vec_addr, &mut raw).is_err() {
        return Err(EFAULT);
    }
    let mut iovs = Vec::with_capacity(iovcnt as usize);
    let mut total = 0u64;
    for chunk in raw.chunks_exact(16) {
        let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        if (len as i64) < 0 {
            return Err(EINVAL);
        }
        let Some(next) = total.checked_add(len) else {
            return Err(EINVAL);
        };
        if next > i64::MAX as u64 {
            return Err(EINVAL);
        }
        total = next;
        iovs.push((base, len));
    }
    Ok((iovs, total))
}

#[allow(clippy::too_many_arguments)]
fn sys_process_vm_rw<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    pid: i32,
    lvec_addr: u64,
    liovcnt: u64,
    rvec_addr: u64,
    riovcnt: u64,
    flags: u64,
    is_write: bool,
) -> i64 {
    if flags != 0 {
        return errno::neg(EINVAL);
    }
    let (liovs, l_total) = match read_vm_iovecs(mem, lvec_addr, liovcnt) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    let (riovs, r_total) = match read_vm_iovecs(mem, rvec_addr, riovcnt) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    if pid <= 0 {
        return errno::neg(ESRCH);
    }
    let self_pid = kernel.config.pid as i32;
    let is_self = pid == self_pid || pid == kernel.tid as i32;
    if !is_self {
        // Same-sandbox / same-user permission check (init PID 1 requires CAP_SYS_PTRACE
        // unless UID 0 or target is our direct parent in the same sandbox).
        if pid == 1
            && kernel.config.ppid != 1
            && kernel.user_ns.lock().unwrap().euid != 0
            && (kernel.cap_effective & (1u64 << 19)) == 0
        {
            return errno::neg(EPERM);
        }
        if !can_ptrace_target(kernel, pid) {
            return errno::neg(EPERM);
        }
        let Some(ref hooks) = kernel.process_hooks else {
            return errno::neg(ESRCH);
        };
        let probe = if is_write {
            hooks.on_ptrace_write(SYS_PROCESS_VM_WRITEV, pid, 0, &[])
        } else {
            hooks.on_ptrace_read(SYS_PROCESS_VM_READV, pid, 0, 0).map(|_| ())
        };
        if let Err(e) = probe {
            return errno::neg(e);
        }
    }
    if l_total == 0 || r_total == 0 {
        return 0;
    }

    let mut li = 0usize;
    let mut loff = 0u64;
    let mut ri = 0usize;
    let mut roff = 0u64;
    let mut transferred = 0u64;

    while li < liovs.len() && ri < riovs.len() {
        let (lbase, llen) = liovs[li];
        if loff >= llen {
            li += 1;
            loff = 0;
            continue;
        }
        let (rbase, rlen) = riovs[ri];
        if roff >= rlen {
            ri += 1;
            roff = 0;
            continue;
        }
        let Some(laddr) = lbase.checked_add(loff) else {
            return if transferred > 0 {
                transferred as i64
            } else {
                errno::neg(EFAULT)
            };
        };
        let Some(raddr) = rbase.checked_add(roff) else {
            return if transferred > 0 {
                transferred as i64
            } else {
                errno::neg(EFAULT)
            };
        };
        let lrem = llen - loff;
        let rrem = rlen - roff;
        let page_rem_l = 4096 - (laddr & 4095);
        let page_rem_r = 4096 - (raddr & 4095);
        let max_step = if !is_write && !is_self {
            // Remote reads can cross multiple pages in one RPC (remote handler
            // validates page-by-page and returns partial bytes on fault).
            lrem.min(rrem).min(page_rem_l).min(65536) as usize
        } else {
            lrem.min(rrem).min(page_rem_l).min(page_rem_r) as usize
        };

        if !is_write {
            // process_vm_readv: remote -> local
            let bytes = if is_self {
                if !kernel.vma.is_range_readable(raddr, max_step as u64) {
                    return if transferred > 0 {
                        transferred as i64
                    } else {
                        errno::neg(EFAULT)
                    };
                }
                let mut buf = vec![0u8; max_step];
                if mem.read_bytes(raddr, &mut buf).is_err() {
                    return if transferred > 0 {
                        transferred as i64
                    } else {
                        errno::neg(EFAULT)
                    };
                }
                buf
            } else {
                let Some(ref hooks) = kernel.process_hooks else {
                    return if transferred > 0 {
                        transferred as i64
                    } else {
                        errno::neg(ESRCH)
                    };
                };
                match hooks.on_ptrace_read(SYS_PROCESS_VM_READV, pid, raddr, max_step) {
                    Ok(b) if !b.is_empty() => b,
                    Ok(_) => {
                        return if transferred > 0 {
                            transferred as i64
                        } else {
                            errno::neg(EFAULT)
                        };
                    }
                    Err(e) => {
                        return if transferred > 0 {
                            transferred as i64
                        } else {
                            errno::neg(e)
                        };
                    }
                }
            };
            let got = bytes.len();
            if !kernel.vma.is_range_writable(laddr, got as u64)
                || mem.write_bytes(laddr, &bytes).is_err()
            {
                return if transferred > 0 {
                    transferred as i64
                } else {
                    errno::neg(EFAULT)
                };
            }
            transferred += got as u64;
            loff += got as u64;
            roff += got as u64;
            if got < max_step {
                return transferred as i64;
            }
        } else {
            // process_vm_writev: local -> remote
            if !kernel.vma.is_range_readable(laddr, max_step as u64) {
                return if transferred > 0 {
                    transferred as i64
                } else {
                    errno::neg(EFAULT)
                };
            }
            let mut buf = vec![0u8; max_step];
            if mem.read_bytes(laddr, &mut buf).is_err() {
                return if transferred > 0 {
                    transferred as i64
                } else {
                    errno::neg(EFAULT)
                };
            }
            if is_self {
                if !kernel.vma.is_range_writable(raddr, max_step as u64)
                    || mem.write_bytes(raddr, &buf).is_err()
                {
                    return if transferred > 0 {
                        transferred as i64
                    } else {
                        errno::neg(EFAULT)
                    };
                }
            } else {
                let Some(ref hooks) = kernel.process_hooks else {
                    return if transferred > 0 {
                        transferred as i64
                    } else {
                        errno::neg(ESRCH)
                    };
                };
                if let Err(e) = hooks.on_ptrace_write(SYS_PROCESS_VM_WRITEV, pid, raddr, &buf) {
                    return if transferred > 0 {
                        transferred as i64
                    } else {
                        errno::neg(e)
                    };
                }
            }
            transferred += max_step as u64;
            loff += max_step as u64;
            roff += max_step as u64;
        }
    }
    transferred as i64
}

fn sys_ptrace<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    request: u64,
    pid: i32,
    addr: u64,
    data: u64,
) -> i64 {
    match request {
        PTRACE_TRACEME => {
            if kernel.signals.is_ptrace_traced() {
                return errno::neg(EPERM);
            }
            kernel.signals.set_ptrace_traced(true);
            if let Some(ref hooks) = kernel.process_hooks {
                hooks.on_ptrace_traceme();
            }
            0
        }
        PTRACE_ATTACH | PTRACE_SEIZE => {
            if pid == kernel.config.pid as i32 {
                return errno::neg(EPERM);
            }
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            if pid == 1 && (kernel.cap_effective & (1u64 << 19)) == 0 {
                // CAP_SYS_PTRACE (19) required to attach to init (PID 1).
                return errno::neg(EPERM);
            }
            if !can_ptrace_target(kernel, pid) {
                return errno::neg(EPERM);
            }
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_child(request, pid, addr, data) {
                Ok(v) => v,
                Err(ESRCH) if hooks.has_live_process(pid) => errno::neg(EPERM),
                Err(e) => errno::neg(e),
            }
        }
        PTRACE_CONT | PTRACE_DETACH | PTRACE_SYSCALL | PTRACE_SINGLESTEP => {
            if data > 64 {
                return errno::neg(EIO);
            }
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_child(request, pid, addr, data) {
                Ok(v) => v,
                Err(e) => errno::neg(e),
            }
        }
        PTRACE_KILL | PTRACE_SETOPTIONS | PTRACE_INTERRUPT | PTRACE_LISTEN => {
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_child(request, pid, addr, data) {
                Ok(v) => v,
                Err(e) => errno::neg(e),
            }
        }
        PTRACE_PEEKTEXT | PTRACE_PEEKDATA | PTRACE_PEEKUSER => {
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            if data == 0 {
                return errno::neg(EFAULT);
            }
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_read(request, pid, addr, 8) {
                Ok(bytes) => {
                    if bytes.len() < 8 || mem.write_bytes(data, &bytes[..8]).is_err() {
                        errno::neg(EFAULT)
                    } else {
                        0
                    }
                }
                Err(e) => errno::neg(e),
            }
        }
        PTRACE_POKETEXT | PTRACE_POKEDATA | PTRACE_POKEUSER => {
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_write(request, pid, addr, &data.to_le_bytes()) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        PTRACE_GETREGS | PTRACE_GETFPREGS => {
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            if data == 0 {
                return errno::neg(EFAULT);
            }
            let len = if request == PTRACE_GETREGS { 216 } else { 512 };
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_read(request, pid, addr, len) {
                Ok(bytes) => {
                    if mem.write_bytes(data, &bytes).is_err() {
                        errno::neg(EFAULT)
                    } else {
                        0
                    }
                }
                Err(e) => errno::neg(e),
            }
        }
        PTRACE_SETREGS | PTRACE_SETFPREGS => {
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            if data == 0 {
                return errno::neg(EFAULT);
            }
            let len = if request == PTRACE_SETREGS { 216 } else { 512 };
            let mut buf = vec![0u8; len];
            if mem.read_bytes(data, &mut buf).is_err() {
                return errno::neg(EFAULT);
            }
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_write(request, pid, addr, &buf) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        PTRACE_GETREGSET => {
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            if data == 0 {
                return errno::neg(EFAULT);
            }
            let mut iov = [0u8; 16];
            if mem.read_bytes(data, &mut iov).is_err() {
                return errno::neg(EFAULT);
            }
            let iov_base = u64::from_le_bytes(iov[0..8].try_into().unwrap());
            let iov_len = u64::from_le_bytes(iov[8..16].try_into().unwrap()) as usize;
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_read(request, pid, addr, iov_len.min(4096)) {
                Ok(bytes) => {
                    let take = bytes.len().min(iov_len);
                    if take > 0 && mem.write_bytes(iov_base, &bytes[..take]).is_err() {
                        return errno::neg(EFAULT);
                    }
                    if mem.write_u64(data + 8, take as u64).is_err() {
                        return errno::neg(EFAULT);
                    }
                    0
                }
                Err(e) => errno::neg(e),
            }
        }
        PTRACE_SETREGSET => {
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            if data == 0 {
                return errno::neg(EFAULT);
            }
            let mut iov = [0u8; 16];
            if mem.read_bytes(data, &mut iov).is_err() {
                return errno::neg(EFAULT);
            }
            let iov_base = u64::from_le_bytes(iov[0..8].try_into().unwrap());
            let iov_len = (u64::from_le_bytes(iov[8..16].try_into().unwrap()) as usize).min(4096);
            let mut buf = vec![0u8; iov_len];
            if iov_len > 0 && mem.read_bytes(iov_base, &mut buf).is_err() {
                return errno::neg(EFAULT);
            }
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_write(request, pid, addr, &buf) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        PTRACE_GETSIGINFO => {
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            if data == 0 {
                return errno::neg(EFAULT);
            }
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_read(request, pid, 0, LinuxSigInfo::SIZE) {
                Ok(bytes) => {
                    if mem.write_bytes(data, &bytes).is_err() {
                        errno::neg(EFAULT)
                    } else {
                        0
                    }
                }
                Err(e) => errno::neg(e),
            }
        }
        PTRACE_SETSIGINFO => {
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            if data == 0 {
                return errno::neg(EFAULT);
            }
            let mut buf = [0u8; LinuxSigInfo::SIZE];
            if mem.read_bytes(data, &mut buf).is_err() {
                return errno::neg(EFAULT);
            }
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_write(request, pid, 0, &buf) {
                Ok(()) => 0,
                Err(e) => errno::neg(e),
            }
        }
        PTRACE_GETEVENTMSG => {
            if pid <= 0 {
                return errno::neg(ESRCH);
            }
            if data == 0 {
                return errno::neg(EFAULT);
            }
            let Some(ref hooks) = kernel.process_hooks else {
                return errno::neg(ESRCH);
            };
            match hooks.on_ptrace_read(request, pid, 0, 8) {
                Ok(bytes) => {
                    if bytes.len() < 8 || mem.write_bytes(data, &bytes[..8]).is_err() {
                        errno::neg(EFAULT)
                    } else {
                        0
                    }
                }
                Err(e) => errno::neg(e),
            }
        }
        _ => errno::neg(EIO),
    }
}

/// Linux 6.17+ `file_getattr(2)` (syscall 468): query inode extended file attributes
/// (`struct file_attr`, `FILE_ATTR_SIZE_VER0 = 24`).
fn sys_file_getattr<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    dfd: i32,
    filename_ptr: u64,
    ufattr_ptr: u64,
    usize_arg: u64,
    at_flags: u32,
) -> i64 {
    const FILE_ATTR_SIZE_VER0: usize = 24;
    if (at_flags & !(AT_SYMLINK_NOFOLLOW as u32 | AT_EMPTY_PATH as u32)) != 0 {
        return errno::neg(EINVAL);
    }
    if usize_arg < FILE_ATTR_SIZE_VER0 as u64 {
        return errno::neg(EINVAL);
    }
    if usize_arg > 4096 {
        return errno::neg(E2BIG);
    }
    if ufattr_ptr == 0 {
        return errno::neg(EFAULT);
    }
    if let Err(e) = resolve_file_attr_target(kernel, mem, dfd, filename_ptr, at_flags) {
        return errno::neg(e);
    }
    let zeros = vec![0u8; usize_arg as usize];
    if mem.write_bytes(ufattr_ptr, &zeros).is_err() {
        return errno::neg(EFAULT);
    }
    0
}

/// Linux 6.17+ `file_setattr(2)` (syscall 469): update inode extended file attributes
/// (`struct file_attr`, `FILE_ATTR_SIZE_VER0 = 24`).
fn sys_file_setattr<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    dfd: i32,
    filename_ptr: u64,
    ufattr_ptr: u64,
    usize_arg: u64,
    at_flags: u32,
) -> i64 {
    const FILE_ATTR_SIZE_VER0: usize = 24;
    const FS_XFLAG_IMMUTABLE: u64 = 0x0000_0008;
    const FS_XFLAG_APPEND: u64 = 0x0000_0010;
    if (at_flags & !(AT_SYMLINK_NOFOLLOW as u32 | AT_EMPTY_PATH as u32)) != 0 {
        return errno::neg(EINVAL);
    }
    if usize_arg < FILE_ATTR_SIZE_VER0 as u64 {
        return errno::neg(EINVAL);
    }
    if usize_arg > 4096 {
        return errno::neg(E2BIG);
    }
    if ufattr_ptr == 0 {
        return errno::neg(EFAULT);
    }
    let mut buf = vec![0u8; usize_arg as usize];
    if mem.read_bytes(ufattr_ptr, &mut buf).is_err() {
        return errno::neg(EFAULT);
    }
    if buf[FILE_ATTR_SIZE_VER0..].iter().any(|&b| b != 0) {
        return errno::neg(E2BIG);
    }
    if let Err(e) = resolve_file_attr_target(kernel, mem, dfd, filename_ptr, at_flags) {
        return errno::neg(e);
    }
    if filename_ptr != 0 {
        if let Ok(path) = read_path(mem, filename_ptr) {
            if !path.is_empty() && kernel.fs.is_tmpfs_path(dfd, &path) {
                return errno::neg(EOPNOTSUPP);
            }
        }
    }
    let fa_xflags = u64::from_le_bytes(buf[0..8].try_into().unwrap());
    if (fa_xflags & (FS_XFLAG_IMMUTABLE | FS_XFLAG_APPEND)) != 0
        && (kernel.cap_effective & (1u64 << 9 /* CAP_LINUX_IMMUTABLE */)) == 0
    {
        return errno::neg(EPERM);
    }
    0
}

fn resolve_file_attr_target<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &M,
    dfd: i32,
    filename_ptr: u64,
    at_flags: u32,
) -> Result<(), i32> {
    let empty_path = (at_flags & AT_EMPTY_PATH as u32) != 0;
    let nofollow = (at_flags & AT_SYMLINK_NOFOLLOW as u32) != 0;
    if filename_ptr == 0 {
        if empty_path && dfd >= 0 {
            kernel.fs.fstat(dfd)?;
            return Ok(());
        }
        return Err(EFAULT);
    }
    let path = read_path(mem, filename_ptr)?;
    let snap = kernel.proc_snapshot_for_path(dfd, &path);
    if path.is_empty() {
        if empty_path {
            if dfd == AT_FDCWD {
                kernel.fs.stat_path_ex(AT_FDCWD, ".", nofollow, &snap)?;
            } else {
                kernel.fs.fstat(dfd)?;
            }
            return Ok(());
        }
        return Err(ENOENT);
    }
    kernel.fs.stat_path_ex(dfd, &path, nofollow, &snap)?;
    Ok(())
}
