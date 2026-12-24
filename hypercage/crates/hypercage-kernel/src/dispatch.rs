//! Deny-by-default host-side Linux x86_64 syscall dispatcher (`#![forbid(unsafe_code)]`).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hypercage_abi::errno::{
    self, EACCES, EAGAIN, EBADF, EFAULT, EINVAL, ENOSYS, ENOTTY, EPERM, ERANGE,
};
use hypercage_abi::memory::GuestMemory;
use hypercage_abi::ratchet::{OuterSeccompTightening, PrivilegeRatchet};
use hypercage_abi::structs::{
    CapUserData, CapUserHeader, GuestRegs, LandlockPathBeneathAttr, LandlockRulesetAttr,
    LinuxIovec, LinuxRlimit, LinuxStatfs, LinuxTimespec, LinuxUtsname,
};
use hypercage_abi::syscall::{
    ARCH_GET_FS, ARCH_SET_FS, AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW,
    CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW, CLOCK_REALTIME,
    CLOCK_REALTIME_COARSE, CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_PARENT_SETTID,
    CLONE_THREAD, FIOCLEX, FIONBIO, FIONCLEX, LANDLOCK_ACCESS_FS_ALL_READ,
    LANDLOCK_ACCESS_FS_ALL_WRITE, LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_CREATE_RULESET_VERSION,
    LANDLOCK_RULE_PATH_BENEATH, LINUX_CAPABILITY_VERSION_3, MAP_ANONYMOUS, MAP_PRIVATE,
    MAP_SHARED, MSG_DONTWAIT, O_CLOEXEC, PR_CAPBSET_DROP, PR_CAPBSET_READ, PR_GET_NO_NEW_PRIVS,
    PR_GET_SECCOMP, PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, PROT_WRITE, SECCOMP_MODE_FILTER,
    SECCOMP_MODE_STRICT, SECCOMP_SET_MODE_FILTER, SECCOMP_SET_MODE_STRICT, SOCK_CLOEXEC,
    SOCK_NONBLOCK, SYS_ACCEPT, SYS_ACCEPT4, SYS_ACCESS, SYS_ARCH_PRCTL, SYS_BIND, SYS_BRK,
    SYS_CAPGET, SYS_CAPSET, SYS_CHDIR, SYS_CHROOT, SYS_CLOCK_GETRES, SYS_CLOCK_GETTIME, SYS_CLONE,
    SYS_CLOSE, SYS_CLOSE_RANGE, SYS_CONNECT, SYS_DUP, SYS_DUP2, SYS_DUP3, SYS_EXECVE, SYS_EXIT,
    SYS_EXIT_GROUP, SYS_FACCESSAT, SYS_FACCESSAT2, SYS_FADVISE64, SYS_FCNTL, SYS_FDATASYNC,
    SYS_FORK, SYS_FSTAT, SYS_FSTATFS, SYS_FSYNC, SYS_FTRUNCATE, SYS_FUTEX, SYS_GETCPU, SYS_GETCWD,
    SYS_GETDENTS64, SYS_GETEGID, SYS_GETEUID, SYS_GETGID, SYS_GETGROUPS, SYS_GETPEERNAME,
    SYS_GETPID, SYS_GETPPID, SYS_GETRANDOM, SYS_GETRESGID, SYS_GETRESUID, SYS_GETSOCKNAME,
    SYS_GETSOCKOPT, SYS_GETTID, SYS_GETTIMEOFDAY, SYS_GETUID, SYS_IOCTL, SYS_IO_URING_ENTER,
    SYS_IO_URING_REGISTER, SYS_IO_URING_SETUP, SYS_LANDLOCK_ADD_RULE,
    SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_RESTRICT_SELF, SYS_LISTEN, SYS_LSEEK, SYS_LSTAT,
    SYS_MADVISE, SYS_MKDIR, SYS_MKDIRAT, SYS_MMAP, SYS_MOUNT, SYS_MPROTECT, SYS_MUNMAP,
    SYS_NEWFSTATAT, SYS_OPEN, SYS_OPENAT, SYS_PRCTL, SYS_PREAD64, SYS_PRLIMIT64, SYS_PWRITE64,
    SYS_READ, SYS_READLINK, SYS_READLINKAT, SYS_READV, SYS_RECVFROM, SYS_RENAME, SYS_RENAMEAT,
    SYS_RENAMEAT2, SYS_RMDIR, SYS_RSEQ, SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK, SYS_RT_SIGRETURN,
    SYS_SCHED_YIELD, SYS_SECCOMP, SYS_SENDTO, SYS_SETGID, SYS_SETREGID, SYS_SETRESGID,
    SYS_SETRESUID, SYS_SETREUID, SYS_SETSOCKOPT, SYS_SETUID, SYS_SET_ROBUST_LIST,
    SYS_SET_TID_ADDRESS, SYS_SHUTDOWN, SYS_SIGALTSTACK, SYS_SOCKET, SYS_SOCKETPAIR, SYS_STAT,
    SYS_STATFS, SYS_STATX, SYS_SYMLINK, SYS_SYMLINKAT, SYS_TIME, SYS_UMASK, SYS_UMOUNT2,
    SYS_UNAME, SYS_UNLINK, SYS_UNLINKAT, SYS_VFORK, SYS_WAIT4, SYS_WRITE, SYS_WRITEV, TCGETS,
    TIOCGWINSZ,
};
use hypercage_fuse::abi::{
    FuseBackingMap, FUSE_DEV_IOC_BACKING_CLOSE, FUSE_DEV_IOC_BACKING_CREATE,
    FUSE_DEV_IOC_BACKING_OPEN, FUSE_DEV_IOC_CLONE, FUSE_DEV_IOC_SYNC_INIT,
};
use hypercage_net::{ShutdownHow, SockDomain, SockType};
use hypercage_uring::{IoUringParams, RingMemory};

use crate::net::{read_guest_sockaddr, write_guest_sockaddr};
use crate::uring::{KernelUringBackend, SharedGuestRingMemory};
use crate::{ExecveRequest, ForkRequest, GuestKernel, SyscallOutcome, Wait4Request};

const MAX_IO_CHUNK: usize = 4 * 1024 * 1024;
const MAX_MMAP_FILE_READ: usize = 32 * 1024 * 1024;
const MAX_PATH_LEN: usize = 4096;
const MAX_EXEC_ARGS: usize = 512;

pub fn dispatch_syscall<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    regs: &GuestRegs,
) -> SyscallOutcome {
    let nr = regs.syscall_nr();
    let args = regs.syscall_args();
    kernel.stats.record_syscall(nr);

    // Enforce guest strict seccomp mode if active.
    if kernel.guest_seccomp_mode == SECCOMP_MODE_STRICT as u32
        && !matches!(
            nr,
            SYS_READ | SYS_WRITE | SYS_EXIT | SYS_EXIT_GROUP | SYS_RT_SIGRETURN
        )
    {
        kernel.stats.record_denied(nr);
        return SyscallOutcome::Continue(errno::neg(EPERM));
    }

    match nr {
        SYS_EXIT | SYS_EXIT_GROUP => SyscallOutcome::Exit((args[0] & 0xFF) as i32),

        // === Process lifecycle: fork / vfork / clone / execve / wait4 ===
        SYS_FORK | SYS_VFORK => sys_fork(kernel, regs, 0, 0, 0, 0),
        SYS_CLONE => sys_fork(kernel, regs, args[0], args[1], args[2], args[3]),
        SYS_EXECVE => sys_execve(kernel, mem, args[0], args[1], args[2]),
        SYS_WAIT4 => SyscallOutcome::Wait4(Wait4Request {
            pid: args[0] as i32,
            wstatus_ptr: args[1],
            options: args[2] as i32,
            rusage_ptr: args[3],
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

        SYS_OPEN => SyscallOutcome::Continue(sys_openat(
            kernel,
            mem,
            AT_FDCWD,
            args[0],
            args[1] as i32,
            args[2] as u32,
        )),
        SYS_OPENAT => SyscallOutcome::Continue(sys_openat(
            kernel,
            mem,
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3] as u32,
        )),
        SYS_CLOSE => match kernel.fs.close(args[0] as i32) {
            Ok(()) => SyscallOutcome::Continue(0),
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_CLOSE_RANGE => {
            kernel.fs.close_range(args[0] as u32, args[1] as u32);
            SyscallOutcome::Continue(0)
        }
        SYS_DUP => match kernel.fs.dup(args[0] as i32) {
            Ok(fd) => SyscallOutcome::Continue(i64::from(fd)),
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_DUP2 => match kernel.fs.dup2(args[0] as i32, args[1] as i32, false) {
            Ok(fd) => SyscallOutcome::Continue(i64::from(fd)),
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_DUP3 => {
            let oldfd = args[0] as i32;
            let newfd = args[1] as i32;
            let flags = args[2] as i32;
            if oldfd == newfd {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            } else {
                match kernel.fs.dup2(oldfd, newfd, (flags & O_CLOEXEC) != 0) {
                    Ok(fd) => SyscallOutcome::Continue(i64::from(fd)),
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
            args[4],
        )),
        SYS_STATFS | SYS_FSTATFS => {
            let buf_addr = args[1];
            let sfs = LinuxStatfs::hypercage_default().to_bytes();
            let ret = match mem.write_bytes(buf_addr, &sfs) {
                Ok(()) => 0,
                Err(_) => errno::neg(EFAULT),
            };
            SyscallOutcome::Continue(ret)
        }
        SYS_GETCWD => SyscallOutcome::Continue(sys_getcwd(kernel, mem, args[0], args[1])),
        SYS_CHDIR => SyscallOutcome::Continue(sys_chdir(kernel, mem, args[0])),
        SYS_GETDENTS64 => {
            SyscallOutcome::Continue(sys_getdents64(kernel, mem, args[0] as i32, args[1], args[2]))
        }
        SYS_ACCESS => SyscallOutcome::Continue(sys_faccessat(kernel, mem, AT_FDCWD, args[0])),
        SYS_FACCESSAT | SYS_FACCESSAT2 => {
            SyscallOutcome::Continue(sys_faccessat(kernel, mem, args[0] as i32, args[1]))
        }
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
        SYS_FSYNC => match kernel.fs.fsync(args[0] as i32, false) {
            Ok(()) => SyscallOutcome::Continue(0),
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_FDATASYNC => match kernel.fs.fsync(args[0] as i32, true) {
            Ok(()) => SyscallOutcome::Continue(0),
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_FTRUNCATE => match kernel.fs.ftruncate(args[0] as i32, args[1]) {
            Ok(()) => SyscallOutcome::Continue(0),
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_MOUNT => SyscallOutcome::Continue(sys_mount(
            kernel, mem, args[0], args[1], args[2], args[3], args[4],
        )),
        SYS_UMOUNT2 => SyscallOutcome::Continue(sys_umount2(kernel, mem, args[0], args[1] as i32)),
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
        SYS_FADVISE64 => SyscallOutcome::Continue(0),

        // === Memory management (W^X enforced via GuestMemory page tables) ===
        SYS_BRK => SyscallOutcome::Continue(kernel.vma.brk(mem, args[0]) as i64),
        SYS_MMAP => SyscallOutcome::Continue(sys_mmap(kernel, mem, args)),
        SYS_MUNMAP => SyscallOutcome::Continue(kernel.vma.munmap(mem, args[0], args[1])),
        SYS_MPROTECT => {
            SyscallOutcome::Continue(kernel.vma.mprotect(mem, args[0], args[1], args[2] as u32))
        }
        SYS_MADVISE => SyscallOutcome::Continue(0),

        // === Core Linux process, identity, time, TLS, signals, entropy ===
        SYS_UNAME => {
            let uts = LinuxUtsname::hypercage_default().to_bytes();
            let ret = match mem.write_bytes(args[0], &uts) {
                Ok(()) => 0,
                Err(_) => errno::neg(EFAULT),
            };
            SyscallOutcome::Continue(ret)
        }
        SYS_GETPID | SYS_GETTID => SyscallOutcome::Continue(i64::from(kernel.config.pid)),
        SYS_GETPPID => SyscallOutcome::Continue(i64::from(kernel.config.ppid)),
        SYS_GETUID | SYS_GETEUID => SyscallOutcome::Continue(i64::from(kernel.config.uid)),
        SYS_GETGID | SYS_GETEGID => SyscallOutcome::Continue(i64::from(kernel.config.gid)),
        SYS_SETUID => SyscallOutcome::Continue(sys_set_id(
            kernel,
            SYS_SETUID,
            kernel.config.uid,
            &[args[0] as u32],
            false,
        )),
        SYS_SETGID => SyscallOutcome::Continue(sys_set_id(
            kernel,
            SYS_SETGID,
            kernel.config.gid,
            &[args[0] as u32],
            false,
        )),
        SYS_SETREUID => SyscallOutcome::Continue(sys_set_id(
            kernel,
            SYS_SETREUID,
            kernel.config.uid,
            &[args[0] as u32, args[1] as u32],
            true,
        )),
        SYS_SETREGID => SyscallOutcome::Continue(sys_set_id(
            kernel,
            SYS_SETREGID,
            kernel.config.gid,
            &[args[0] as u32, args[1] as u32],
            true,
        )),
        SYS_SETRESUID => SyscallOutcome::Continue(sys_set_id(
            kernel,
            SYS_SETRESUID,
            kernel.config.uid,
            &[args[0] as u32, args[1] as u32, args[2] as u32],
            true,
        )),
        SYS_SETRESGID => SyscallOutcome::Continue(sys_set_id(
            kernel,
            SYS_SETRESGID,
            kernel.config.gid,
            &[args[0] as u32, args[1] as u32, args[2] as u32],
            true,
        )),
        SYS_GETRESUID => {
            let u = kernel.config.uid;
            let ok = (args[0] == 0 || mem.write_u32(args[0], u).is_ok())
                && (args[1] == 0 || mem.write_u32(args[1], u).is_ok())
                && (args[2] == 0 || mem.write_u32(args[2], u).is_ok());
            SyscallOutcome::Continue(if ok { 0 } else { errno::neg(EFAULT) })
        }
        SYS_GETRESGID => {
            let g = kernel.config.gid;
            let ok = (args[0] == 0 || mem.write_u32(args[0], g).is_ok())
                && (args[1] == 0 || mem.write_u32(args[1], g).is_ok())
                && (args[2] == 0 || mem.write_u32(args[2], g).is_ok());
            SyscallOutcome::Continue(if ok { 0 } else { errno::neg(EFAULT) })
        }
        SYS_GETGROUPS => {
            let size = args[0] as i32;
            if size == 0 {
                SyscallOutcome::Continue(1)
            } else if size > 0 && args[1] != 0 {
                match mem.write_u32(args[1], kernel.config.gid) {
                    Ok(()) => SyscallOutcome::Continue(1),
                    Err(_) => SyscallOutcome::Continue(errno::neg(EFAULT)),
                }
            } else {
                SyscallOutcome::Continue(errno::neg(EINVAL))
            }
        }
        SYS_UMASK => {
            let old = kernel.umask;
            kernel.umask = (args[0] as u32) & 0o777;
            SyscallOutcome::Continue(i64::from(old))
        }
        SYS_CLOCK_GETTIME => {
            SyscallOutcome::Continue(sys_clock_gettime(kernel, mem, args[0] as i32, args[1]))
        }
        SYS_CLOCK_GETRES => {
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
        SYS_GETTIMEOFDAY => SyscallOutcome::Continue(sys_gettimeofday(mem, args[0])),
        SYS_TIME => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if args[0] != 0 && mem.write_u64(args[0], secs as u64).is_err() {
                SyscallOutcome::Continue(errno::neg(EFAULT))
            } else {
                SyscallOutcome::Continue(secs)
            }
        }
        SYS_GETCPU => {
            if args[0] != 0 && mem.write_u32(args[0], 0).is_err() {
                return SyscallOutcome::Continue(errno::neg(EFAULT));
            }
            if args[1] != 0 && mem.write_u32(args[1], 0).is_err() {
                return SyscallOutcome::Continue(errno::neg(EFAULT));
            }
            SyscallOutcome::Continue(0)
        }
        SYS_GETRANDOM => SyscallOutcome::Continue(sys_getrandom(kernel, mem, args[0], args[1])),
        SYS_SET_TID_ADDRESS => {
            kernel.clear_child_tid = args[0];
            SyscallOutcome::Continue(i64::from(kernel.config.pid))
        }
        SYS_SET_ROBUST_LIST => {
            kernel.robust_list_head = args[0];
            SyscallOutcome::Continue(0)
        }
        SYS_ARCH_PRCTL => SyscallOutcome::Continue(sys_arch_prctl(mem, args[0], args[1])),
        SYS_PRLIMIT64 => SyscallOutcome::Continue(sys_prlimit64(mem, args[1] as u32, args[3])),
        SYS_IOCTL => {
            SyscallOutcome::Continue(sys_ioctl(kernel, mem, args[0] as i32, args[1], args[2]))
        }
        SYS_FCNTL => match kernel.fs.fcntl(args[0] as i32, args[1], args[2]) {
            Ok(v) => SyscallOutcome::Continue(v),
            Err(e) => SyscallOutcome::Continue(errno::neg(e)),
        },
        SYS_RT_SIGACTION => {
            SyscallOutcome::Continue(sys_rt_sigaction(kernel, mem, args[0] as u32, args[1], args[2]))
        }
        SYS_RT_SIGPROCMASK => SyscallOutcome::Continue(sys_rt_sigprocmask(
            kernel,
            mem,
            args[0] as u32,
            args[1],
            args[2],
        )),
        SYS_SIGALTSTACK | SYS_SCHED_YIELD => SyscallOutcome::Continue(0),
        SYS_FUTEX => SyscallOutcome::Continue(sys_futex(mem, args[0], args[1] as u32, args[2] as u32)),
        SYS_RSEQ => SyscallOutcome::Continue(errno::neg(ENOSYS)),

        // === Co-Permission Dropping (Monotonic Privilege Narrowing) ===
        SYS_PRCTL => SyscallOutcome::Continue(sys_prctl(kernel, args)),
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
        SYS_SECCOMP => SyscallOutcome::Continue(sys_seccomp(kernel, args[0], args[1], args[2])),
        SYS_CHROOT => SyscallOutcome::Continue(sys_chroot(kernel, mem, args[0])),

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
        SYS_SETSOCKOPT => {
            if kernel.fs.virt_net().is_some() {
                if kernel.fs.virt_socket_info(args[0] as i32).is_some() {
                    SyscallOutcome::Continue(0)
                } else {
                    SyscallOutcome::Continue(errno::neg(EBADF))
                }
            } else {
                kernel.stats.record_denied(nr);
                SyscallOutcome::Continue(errno::neg(if kernel.config.no_net {
                    EPERM
                } else {
                    ENOSYS
                }))
            }
        }
        SYS_GETSOCKOPT => {
            if kernel.fs.virt_net().is_some() {
                if kernel.fs.virt_socket_info(args[0] as i32).is_some() {
                    // Return 0 (e.g. SO_ERROR == 0) into optval if provided.
                    if args[3] != 0 && args[4] != 0 {
                        if let Ok(len) = mem.read_u32(args[4]) {
                            if len >= 4 {
                                let _ = mem.write_u32(args[3], 0);
                                let _ = mem.write_u32(args[4], 4);
                            }
                        }
                    }
                    SyscallOutcome::Continue(0)
                } else {
                    SyscallOutcome::Continue(errno::neg(EBADF))
                }
            } else {
                kernel.stats.record_denied(nr);
                SyscallOutcome::Continue(errno::neg(if kernel.config.no_net {
                    EPERM
                } else {
                    ENOSYS
                }))
            }
        }
        SYS_SOCKETPAIR => {
            kernel.stats.record_denied(nr);
            if kernel.config.no_net && kernel.fs.virt_net().is_none() {
                SyscallOutcome::Continue(errno::neg(EPERM))
            } else {
                SyscallOutcome::Continue(errno::neg(ENOSYS))
            }
        }

        // Strict deny-by-default: EVERY unimplemented syscall terminates in safe Rust
        // with `-ENOSYS` and is NEVER forwarded to the host Linux kernel!
        _ => {
            kernel.stats.record_denied(nr);
            SyscallOutcome::Continue(errno::neg(ENOSYS))
        }
    }
}

fn sys_fork<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    regs: &GuestRegs,
    clone_flags: u64,
    child_stack: u64,
    ptid_ptr: u64,
    ctid_ptr: u64,
) -> SyscallOutcome {
    // Reject shared-VM OS threads (`CLONE_THREAD`) cleanly with -ENOSYS; support
    // full process creation (`fork`, `vfork`, `clone(SIGCHLD, ...)`).
    if (clone_flags & CLONE_THREAD) != 0 {
        return SyscallOutcome::Continue(errno::neg(ENOSYS));
    }
    let child_pid = kernel.next_child_pid;
    kernel.next_child_pid = kernel.next_child_pid.saturating_add(1);

    let mut child_regs = *regs;
    child_regs.rax = 0; // Child sees 0 from fork/clone!
    if child_stack != 0 {
        child_regs.rsp = child_stack;
    }

    SyscallOutcome::Fork(ForkRequest {
        child_guest_pid: child_pid,
        child_regs,
        parent_tid_ptr: if (clone_flags & CLONE_PARENT_SETTID) != 0 {
            ptid_ptr
        } else {
            0
        },
        child_tid_ptr: ctid_ptr,
        set_child_tid: (clone_flags & CLONE_CHILD_SETTID) != 0,
        clear_child_tid: (clone_flags & CLONE_CHILD_CLEARTID) != 0,
    })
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
        let s = mem.read_cstr(ptr, MAX_PATH_LEN).map_err(|_| EFAULT)?;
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
    let Ok(raw_path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return SyscallOutcome::Continue(errno::neg(EFAULT));
    };
    let argv = match read_cstr_array(mem, argv_addr, MAX_EXEC_ARGS) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
    };
    let envp = match read_cstr_array(mem, envp_addr, MAX_EXEC_ARGS) {
        Ok(v) => v,
        Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
    };
    let (vpath, host_path, _) = match kernel.fs.resolve(AT_FDCWD, &raw_path) {
        Ok(r) => r,
        Err(e) => return SyscallOutcome::Continue(errno::neg(e)),
    };
    if !host_path.is_file() {
        return SyscallOutcome::Continue(errno::neg(hypercage_abi::errno::ENOENT));
    }
    SyscallOutcome::Execve(ExecveRequest {
        virtual_path: vpath.to_string_lossy().into_owned(),
        host_path,
        argv,
        envp,
    })
}

fn sys_read<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    buf_addr: u64,
    count: u64,
) -> i64 {
    let len = (count as usize).min(MAX_IO_CHUNK);
    let mut tmp = vec![0u8; len];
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

fn sys_write<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    buf_addr: u64,
    count: u64,
) -> i64 {
    let len = (count as usize).min(MAX_IO_CHUNK);
    let mut tmp = vec![0u8; len];
    if mem.read_bytes(buf_addr, &mut tmp).is_err() {
        return errno::neg(EFAULT);
    }
    match kernel.fs.write(fd, &tmp, kernel.cap_effective) {
        Ok(n) => n as i64,
        Err(e) => errno::neg(e),
    }
}

fn sys_readv<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    iov_addr: u64,
    iovcnt: u64,
) -> i64 {
    if iovcnt > 1024 {
        return errno::neg(EINVAL);
    }
    let mut total: i64 = 0;
    for i in 0..iovcnt {
        let mut raw = [0u8; LinuxIovec::SIZE];
        let Some(entry_addr) = iov_addr.checked_add(i * LinuxIovec::SIZE as u64) else {
            return errno::neg(EFAULT);
        };
        if mem.read_bytes(entry_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let iov = LinuxIovec::from_bytes(&raw);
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
    if iovcnt > 1024 {
        return errno::neg(EINVAL);
    }
    let mut total: i64 = 0;
    for i in 0..iovcnt {
        let mut raw = [0u8; LinuxIovec::SIZE];
        let Some(entry_addr) = iov_addr.checked_add(i * LinuxIovec::SIZE as u64) else {
            return errno::neg(EFAULT);
        };
        if mem.read_bytes(entry_addr, &mut raw).is_err() {
            return errno::neg(EFAULT);
        }
        let iov = LinuxIovec::from_bytes(&raw);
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
    let len = (count as usize).min(MAX_IO_CHUNK);
    match kernel.fs.read_file_at(fd, offset, len) {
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

fn sys_pwrite64<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    buf_addr: u64,
    count: u64,
    offset: u64,
) -> i64 {
    let len = (count as usize).min(MAX_IO_CHUNK);
    let mut tmp = vec![0u8; len];
    if mem.read_bytes(buf_addr, &mut tmp).is_err() {
        return errno::neg(EFAULT);
    }
    match kernel.fs.write_file_at(fd, offset, &tmp) {
        Ok(n) => n as i64,
        Err(e) => errno::neg(e),
    }
}

fn sys_openat<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    dirfd: i32,
    path_addr: u64,
    flags: i32,
    mode: u32,
) -> i64 {
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let snap = kernel.proc_snapshot();
    let umask = kernel.umask;
    match kernel
        .fs
        .openat_with_mode(dirfd, &path, flags, mode, umask, &snap)
    {
        Ok(fd) => i64::from(fd),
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
            if mem.write_bytes(stat_addr, &st.to_bytes()).is_err() {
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
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let snap = kernel.proc_snapshot();
    let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
    let res = if path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
        kernel.fs.fstat(dirfd)
    } else {
        kernel.fs.stat_path_ex(dirfd, &path, nofollow, &snap)
    };
    match res {
        Ok(st) => {
            if mem.write_bytes(stat_addr, &st.to_bytes()).is_err() {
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
    statx_addr: u64,
) -> i64 {
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let snap = kernel.proc_snapshot();
    let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
    let res = if path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
        kernel.fs.fstat(dirfd)
    } else {
        kernel.fs.stat_path_ex(dirfd, &path, nofollow, &snap)
    };
    match res {
        Ok(st) => {
            if mem.write_bytes(statx_addr, &st.to_statx_bytes()).is_err() {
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
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let snap = kernel.proc_snapshot();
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
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let snap = kernel.proc_snapshot();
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
) -> i64 {
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let snap = kernel.proc_snapshot();
    match kernel.fs.stat_path_ex(dirfd, &path, false, &snap) {
        Ok(_) => 0,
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

    if (flags & MAP_ANONYMOUS) != 0 {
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
    if (flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0 && !kernel.fs.fd_is_writable(fd) {
        return errno::neg(EACCES);
    }
    let label = kernel.fs.fd_virtual_path(fd);
    let read_len = (len as usize).min(MAX_MMAP_FILE_READ);
    match kernel.fs.read_file_at(fd, offset, read_len) {
        Ok(data) => kernel
            .vma
            .mmap(mem, addr, len, prot, flags, Some(&data), label.as_deref()),
        Err(e) => errno::neg(e),
    }
}

/// Enforce unprivileged UID/GID immutability: identity changes (e.g. `setuid(0)` /
/// `setresuid(0, 0, 0)`) are rejected with `-EPERM` and recorded in audit telemetry.
fn sys_set_id<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    nr: u64,
    current_id: u32,
    requested: &[u32],
    allow_unchanged_sentinel: bool,
) -> i64 {
    for &id in requested {
        if allow_unchanged_sentinel && id == u32::MAX {
            continue;
        }
        if id != current_id {
            kernel.stats.record_denied(nr);
            return errno::neg(EPERM);
        }
    }
    0
}

fn sys_clock_gettime<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    mem: &mut M,
    clk_id: i32,
    tp_addr: u64,
) -> i64 {
    let ts = match clk_id {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE => {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            LinuxTimespec {
                tv_sec: dur.as_secs() as i64,
                tv_nsec: i64::from(dur.subsec_nanos()),
            }
        }
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE => {
            let dur = kernel.start_instant.elapsed();
            LinuxTimespec {
                tv_sec: dur.as_secs() as i64,
                tv_nsec: i64::from(dur.subsec_nanos()),
            }
        }
        _ => return errno::neg(EINVAL),
    };
    if mem.write_bytes(tp_addr, &ts.to_bytes()).is_err() {
        errno::neg(EFAULT)
    } else {
        0
    }
}

fn sys_gettimeofday<M: GuestMemory>(mem: &mut M, tv_addr: u64) -> i64 {
    if tv_addr == 0 {
        return 0;
    }
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let tv = LinuxTimespec {
        tv_sec: dur.as_secs() as i64,
        tv_nsec: i64::from(dur.subsec_micros()),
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
) -> i64 {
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

fn sys_arch_prctl<M: GuestMemory>(mem: &mut M, code: u64, addr: u64) -> i64 {
    match code {
        ARCH_SET_FS => match mem.set_fs_base(addr) {
            Ok(()) => 0,
            Err(_) => errno::neg(EINVAL),
        },
        ARCH_GET_FS => match mem.write_u64(addr, mem.fs_base()) {
            Ok(()) => 0,
            Err(_) => errno::neg(EFAULT),
        },
        _ => errno::neg(EINVAL),
    }
}

fn sys_prlimit64<M: GuestMemory>(mem: &mut M, resource: u32, old_limit_addr: u64) -> i64 {
    if old_limit_addr != 0 {
        let lim = match resource {
            3 => LinuxRlimit {
                // RLIMIT_STACK
                rlim_cur: 8 * 1024 * 1024,
                rlim_max: 8 * 1024 * 1024,
            },
            7 => LinuxRlimit {
                // RLIMIT_NOFILE
                rlim_cur: 1024,
                rlim_max: 1024,
            },
            _ => LinuxRlimit {
                rlim_cur: u64::MAX,
                rlim_max: u64::MAX,
            },
        };
        if mem.write_bytes(old_limit_addr, &lim.to_bytes()).is_err() {
            return errno::neg(EFAULT);
        }
    }
    0
}

fn sys_ioctl<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    fd: i32,
    req: u64,
    arg: u64,
) -> i64 {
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
    if let Some(res) = kernel.fs.ioctl_char_dev(fd, req, arg) {
        return match res {
            Ok(v) => v,
            Err(e) => errno::neg(e),
        };
    }
    match req {
        TCGETS => errno::neg(ENOTTY),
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
        FIONBIO => 0,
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

fn sys_rt_sigaction<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    signum: u32,
    act_addr: u64,
    oldact_addr: u64,
) -> i64 {
    if signum == 0 || signum > 64 {
        return errno::neg(EINVAL);
    }
    if oldact_addr != 0 {
        let old = kernel.sigactions.get(&signum).copied().unwrap_or([0u8; 32]);
        if mem.write_bytes(oldact_addr, &old).is_err() {
            return errno::neg(EFAULT);
        }
    }
    if act_addr != 0 {
        if signum == 9 || signum == 19 {
            return errno::neg(EINVAL); // SIGKILL / SIGSTOP cannot be caught
        }
        let mut new_act = [0u8; 32];
        if mem.read_bytes(act_addr, &mut new_act).is_err() {
            return errno::neg(EFAULT);
        }
        kernel.sigactions.insert(signum, new_act);
    }
    0
}

fn sys_rt_sigprocmask<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    how: u32,
    set_addr: u64,
    oldset_addr: u64,
) -> i64 {
    if oldset_addr != 0 && mem.write_u64(oldset_addr, kernel.sigmask).is_err() {
        return errno::neg(EFAULT);
    }
    if set_addr != 0 {
        let Ok(mask) = mem.read_u64(set_addr) else {
            return errno::neg(EFAULT);
        };
        match how {
            0 => kernel.sigmask |= mask,  // SIG_BLOCK
            1 => kernel.sigmask &= !mask, // SIG_UNBLOCK
            2 => kernel.sigmask = mask,   // SIG_SETMASK
            _ => return errno::neg(EINVAL),
        }
    }
    0
}

fn sys_futex<M: GuestMemory>(mem: &M, uaddr: u64, op: u32, val: u32) -> i64 {
    let cmd = op & 0x7F; // strip FUTEX_PRIVATE_FLAG (128) & FUTEX_CLOCK_REALTIME (256)
    match cmd {
        0 => {
            // FUTEX_WAIT
            match mem.read_u32(uaddr) {
                Ok(cur) if cur != val => errno::neg(EAGAIN),
                Ok(_) => 0,
                Err(_) => errno::neg(EFAULT),
            }
        }
        1 => 0, // FUTEX_WAKE
        _ => 0,
    }
}

fn sys_prctl<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>, args: [u64; 6]) -> i64 {
    match args[0] {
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
        PR_GET_NO_NEW_PRIVS => i64::from(kernel.guest_no_new_privs),
        PR_CAPBSET_READ => {
            let cap = args[1];
            if cap >= 64 {
                errno::neg(EINVAL)
            } else {
                i64::from((kernel.cap_bounding & (1u64 << cap)) != 0)
            }
        }
        PR_CAPBSET_DROP => {
            let cap = args[1];
            if cap >= 64 {
                return errno::neg(EINVAL);
            }
            kernel.cap_bounding &= !(1u64 << cap);
            if let Err(e) = kernel.ratchet.drop_capabilities(
                kernel.cap_effective,
                kernel.cap_permitted,
                kernel.cap_inheritable,
                &[cap as u32],
            ) {
                return errno::neg(e);
            }
            0
        }
        PR_GET_SECCOMP => i64::from(kernel.guest_seccomp_mode),
        PR_SET_SECCOMP => {
            if args[1] == SECCOMP_MODE_STRICT {
                sys_seccomp(kernel, SECCOMP_SET_MODE_STRICT, 0, 0)
            } else if args[1] == SECCOMP_MODE_FILTER {
                sys_seccomp(kernel, SECCOMP_SET_MODE_FILTER, 0, args[2])
            } else {
                errno::neg(EINVAL)
            }
        }
        _ => errno::neg(EINVAL),
    }
}

fn sys_capget<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    hdr_addr: u64,
    data_addr: u64,
) -> i64 {
    let mut raw_hdr = [0u8; CapUserHeader::SIZE];
    if mem.read_bytes(hdr_addr, &mut raw_hdr).is_err() {
        return errno::neg(EFAULT);
    }
    let mut hdr = CapUserHeader::from_bytes(&raw_hdr);
    if hdr.version != LINUX_CAPABILITY_VERSION_3 {
        hdr.version = LINUX_CAPABILITY_VERSION_3;
        let _ = mem.write_bytes(hdr_addr, &hdr.to_bytes());
        return errno::neg(EINVAL);
    }
    if data_addr != 0 {
        let d0 = CapUserData {
            effective: kernel.cap_effective as u32,
            permitted: kernel.cap_permitted as u32,
            inheritable: kernel.cap_inheritable as u32,
        };
        let d1 = CapUserData {
            effective: (kernel.cap_effective >> 32) as u32,
            permitted: (kernel.cap_permitted >> 32) as u32,
            inheritable: (kernel.cap_inheritable >> 32) as u32,
        };
        if mem.write_bytes(data_addr, &d0.to_bytes()).is_err()
            || mem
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
    let mut raw_hdr = [0u8; CapUserHeader::SIZE];
    if mem.read_bytes(hdr_addr, &mut raw_hdr).is_err() {
        return errno::neg(EFAULT);
    }
    let hdr = CapUserHeader::from_bytes(&raw_hdr);
    if hdr.version != LINUX_CAPABILITY_VERSION_3 {
        return errno::neg(EINVAL);
    }
    let mut raw0 = [0u8; CapUserData::SIZE];
    let mut raw1 = [0u8; CapUserData::SIZE];
    if mem.read_bytes(data_addr, &mut raw0).is_err()
        || mem
            .read_bytes(data_addr + CapUserData::SIZE as u64, &mut raw1)
            .is_err()
    {
        return errno::neg(EFAULT);
    }
    let d0 = CapUserData::from_bytes(&raw0);
    let d1 = CapUserData::from_bytes(&raw1);
    let req_eff = u64::from(d0.effective) | (u64::from(d1.effective) << 32);
    let req_prm = u64::from(d0.permitted) | (u64::from(d1.permitted) << 32);
    let req_inh = u64::from(d0.inheritable) | (u64::from(d1.inheritable) << 32);

    // Reject attempts to raise privileges beyond current permitted mask.
    if (req_eff & !kernel.cap_permitted) != 0 || (req_prm & !kernel.cap_permitted) != 0 {
        return errno::neg(EPERM);
    }

    kernel.cap_effective &= req_eff;
    kernel.cap_permitted &= req_prm;
    kernel.cap_inheritable &= req_inh;

    if let Err(e) = kernel.ratchet.drop_capabilities(
        kernel.cap_effective,
        kernel.cap_permitted,
        kernel.cap_inheritable,
        &[],
    ) {
        return errno::neg(e);
    }
    0
}

fn sys_landlock_create_ruleset<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    attr_addr: u64,
    size: usize,
    flags: u32,
) -> i64 {
    if flags == LANDLOCK_CREATE_RULESET_VERSION && attr_addr == 0 && size == 0 {
        return 5; // Report Landlock ABI v5 support.
    }
    if flags != 0 || attr_addr == 0 || !(8..=24).contains(&size) {
        return errno::neg(EINVAL);
    }
    let mut buf = vec![0u8; size];
    if mem.read_bytes(attr_addr, &mut buf).is_err() {
        return errno::neg(EFAULT);
    }
    let Some(attr) = LandlockRulesetAttr::from_slice(&buf) else {
        return errno::neg(EINVAL);
    };
    match kernel
        .fs
        .create_landlock_ruleset_ex(attr.handled_access_fs, attr.handled_access_net)
    {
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
    if flags != 0 || rule_type != LANDLOCK_RULE_PATH_BENEATH {
        return errno::neg(EINVAL);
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

fn sys_landlock_restrict_self<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    ruleset_fd: i32,
    flags: u32,
) -> i64 {
    if flags != 0 {
        return errno::neg(EINVAL);
    }
    if !kernel.guest_no_new_privs {
        return errno::neg(EPERM);
    }
    let (handled_fs, handled_net, host_rules) = match kernel.fs.enforce_landlock_ruleset_ex(ruleset_fd) {
        Ok(v) => v,
        Err(e) => return errno::neg(e),
    };
    // Co-permission dropping: mirror Landlock filesystem restriction onto outer host VMM.
    if handled_fs != 0 {
        if let Err(e) = kernel.ratchet.restrict_filesystem(&host_rules, handled_fs) {
            return errno::neg(e);
        }
    }
    // Monotonically tighten virtual network firewall when guest restricts network via Landlock!
    if handled_net != 0 {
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

fn sys_seccomp<R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    op: u64,
    flags: u64,
    _args_ptr: u64,
) -> i64 {
    if flags != 0 {
        return errno::neg(EINVAL);
    }
    match op {
        SECCOMP_SET_MODE_STRICT => {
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
            0
        }
        SECCOMP_SET_MODE_FILTER => {
            if !kernel.guest_no_new_privs {
                return errno::neg(EACCES);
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
            kernel.guest_seccomp_filters += 1;
            0
        }
        _ => errno::neg(EINVAL),
    }
}

fn sys_chroot<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    path_addr: u64,
) -> i64 {
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let rule = match kernel.fs.chroot(&path) {
        Ok(r) => r,
        Err(e) => return errno::neg(e),
    };
    let handled = LANDLOCK_ACCESS_FS_ALL_READ
        | LANDLOCK_ACCESS_FS_ALL_WRITE
        | LANDLOCK_ACCESS_FS_EXECUTE;
    if let Err(e) = kernel.ratchet.restrict_filesystem(&[rule], handled) {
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
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let umask = kernel.umask;
    match kernel.fs.mkdirat(dirfd, &path, mode, umask) {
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
    let Ok(path) = mem.read_cstr(path_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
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
    let Ok(old_path) = mem.read_cstr(old_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let Ok(new_path) = mem.read_cstr(new_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    match kernel
        .fs
        .renameat2(olddirfd, &old_path, newdirfd, &new_path, flags)
    {
        Ok(()) => 0,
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
    let Ok(target) = mem.read_cstr(target_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let Ok(link) = mem.read_cstr(link_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    match kernel.fs.symlinkat(&target, newdirfd, &link) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_mount<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    _source_addr: u64,
    target_addr: u64,
    fstype_addr: u64,
    _flags: u64,
    data_addr: u64,
) -> i64 {
    if kernel.fs.fuse_broker().is_none() {
        kernel.stats.record_denied(SYS_MOUNT);
        return errno::neg(ENOSYS);
    }
    let Ok(target) = mem.read_cstr(target_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    let Ok(fstype) = mem.read_cstr(fstype_addr, 256) else {
        return errno::neg(EFAULT);
    };
    if fstype != "fuse" && !fstype.starts_with("fuse.") {
        kernel.stats.record_denied(SYS_MOUNT);
        return errno::neg(ENOSYS);
    }
    let opts = if data_addr == 0 {
        String::new()
    } else {
        match mem.read_cstr(data_addr, MAX_PATH_LEN) {
            Ok(s) => s,
            Err(_) => return errno::neg(EFAULT),
        }
    };
    match kernel.fs.mount_fuse(&target, &opts) {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_umount2<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    target_addr: u64,
    _flags: i32,
) -> i64 {
    if kernel.fs.fuse_broker().is_none() {
        kernel.stats.record_denied(SYS_UMOUNT2);
        return errno::neg(ENOSYS);
    }
    let Ok(target) = mem.read_cstr(target_addr, MAX_PATH_LEN) else {
        return errno::neg(EFAULT);
    };
    match kernel.fs.umount_fuse(&target) {
        Ok(()) => 0,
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
        kernel.umask,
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

fn sys_bind<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    sockfd: i32,
    addr_ptr: u64,
    addrlen: u32,
) -> i64 {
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
    let res = net.router.lock().unwrap().bind(sock_id, addr);
    match res {
        Ok(()) => 0,
        Err(e) => errno::neg(e),
    }
}

fn sys_listen<R: PrivilegeRatchet>(kernel: &mut GuestKernel<R>, sockfd: i32, backlog: i32) -> i64 {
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
        Ok(()) => 0,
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
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_ACCEPT4);
    };
    let Some((sock_id, nonblocking)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let (child_id, peer_addr) = match net.accept_wait(sock_id, nonblocking) {
        Ok(pair) => pair,
        Err(e) => return errno::neg(e),
    };
    if let Err(e) = write_guest_sockaddr(mem, peer_addr, addr_ptr, addrlen_ptr) {
        let _ = net.router.lock().unwrap().close(child_id);
        return errno::neg(e);
    }
    let child_nb = (flags & SOCK_NONBLOCK) != 0;
    let child_cloexec = (flags & SOCK_CLOEXEC) != 0;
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

fn sys_connect<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &M,
    sockfd: i32,
    addr_ptr: u64,
    addrlen: u32,
) -> i64 {
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_CONNECT);
    };
    let Some((sock_id, _)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let remote = match read_guest_sockaddr(mem, addr_ptr, addrlen) {
        Ok(a) => a,
        Err(e) => return errno::neg(e),
    };
    let res = net.router.lock().unwrap().connect(sock_id, remote);
    match res {
        Ok(()) => {
            net.wake_all();
            0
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
    _flags: u32,
    dest_addr_ptr: u64,
    addrlen: u32,
) -> i64 {
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_SENDTO);
    };
    let Some((sock_id, _)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let n = (len as usize).min(MAX_IO_CHUNK);
    let mut tmp = vec![0u8; n];
    if n > 0 && mem.read_bytes(buf_addr, &mut tmp).is_err() {
        return errno::neg(EFAULT);
    }
    let dest = if dest_addr_ptr != 0 && addrlen > 0 {
        match read_guest_sockaddr(mem, dest_addr_ptr, addrlen) {
            Ok(a) => Some(a),
            Err(e) => return errno::neg(e),
        }
    } else {
        None
    };
    let res = net.router.lock().unwrap().sendto(sock_id, &tmp, dest);
    match res {
        Ok(sent) => {
            net.wake_all();
            sent as i64
        }
        Err(e) => {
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
    let Some(net) = kernel.fs.virt_net() else {
        return deny_net_fallback(kernel, SYS_RECVFROM);
    };
    let Some((sock_id, sock_nb)) = kernel.fs.virt_socket_info(sockfd) else {
        return errno::neg(EBADF);
    };
    let max_len = (len as usize).min(MAX_IO_CHUNK);
    let nonblocking = sock_nb || (flags & MSG_DONTWAIT) != 0;
    let (data, peer) = match net.recvfrom_wait(sock_id, max_len, nonblocking) {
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

fn sys_getsockname<M: GuestMemory, R: PrivilegeRatchet>(
    kernel: &mut GuestKernel<R>,
    mem: &mut M,
    sockfd: i32,
    addr_ptr: u64,
    addrlen_ptr: u64,
) -> i64 {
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
