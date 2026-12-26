//! Linux x86_64 system call numbers and ABI flags.

pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_OPEN: u64 = 2;
pub const SYS_CLOSE: u64 = 3;
pub const SYS_STAT: u64 = 4;
pub const SYS_FSTAT: u64 = 5;
pub const SYS_LSTAT: u64 = 6;
pub const SYS_POLL: u64 = 7;
pub const SYS_LSEEK: u64 = 8;
pub const SYS_MMAP: u64 = 9;
pub const SYS_MPROTECT: u64 = 10;
pub const SYS_MUNMAP: u64 = 11;
pub const SYS_BRK: u64 = 12;
pub const SYS_RT_SIGACTION: u64 = 13;
pub const SYS_RT_SIGPROCMASK: u64 = 14;
pub const SYS_RT_SIGRETURN: u64 = 15;
pub const SYS_IOCTL: u64 = 16;
pub const SYS_PREAD64: u64 = 17;
pub const SYS_PWRITE64: u64 = 18;
pub const SYS_READV: u64 = 19;
pub const SYS_WRITEV: u64 = 20;
pub const SYS_ACCESS: u64 = 21;
pub const SYS_PIPE: u64 = 22;
pub const SYS_SELECT: u64 = 23;
pub const SYS_SCHED_YIELD: u64 = 24;
pub const SYS_MREMAP: u64 = 25;
pub const SYS_MSYNC: u64 = 26;
pub const SYS_MADVISE: u64 = 28;
pub const SYS_DUP: u64 = 32;
pub const SYS_DUP2: u64 = 33;
pub const SYS_NANOSLEEP: u64 = 35;
pub const SYS_GETPID: u64 = 39;
pub const SYS_SENDFILE: u64 = 40;
pub const SYS_SOCKET: u64 = 41;
pub const SYS_CONNECT: u64 = 42;
pub const SYS_ACCEPT: u64 = 43;
pub const SYS_SENDTO: u64 = 44;
pub const SYS_RECVFROM: u64 = 45;
pub const SYS_SENDMSG: u64 = 46;
pub const SYS_RECVMSG: u64 = 47;
pub const SYS_SHUTDOWN: u64 = 48;
pub const SYS_BIND: u64 = 49;
pub const SYS_LISTEN: u64 = 50;
pub const SYS_GETSOCKNAME: u64 = 51;
pub const SYS_GETPEERNAME: u64 = 52;
pub const SYS_SOCKETPAIR: u64 = 53;
pub const SYS_SETSOCKOPT: u64 = 54;
pub const SYS_GETSOCKOPT: u64 = 55;
pub const SYS_CLONE: u64 = 56;
pub const SYS_FORK: u64 = 57;
pub const SYS_VFORK: u64 = 58;
pub const SYS_EXECVE: u64 = 59;
pub const SYS_EXIT: u64 = 60;
pub const SYS_WAIT4: u64 = 61;
pub const SYS_KILL: u64 = 62;
pub const SYS_UNAME: u64 = 63;
pub const SYS_FCNTL: u64 = 72;
pub const SYS_FLOCK: u64 = 73;
pub const SYS_FSYNC: u64 = 74;
pub const SYS_FDATASYNC: u64 = 75;
pub const SYS_TRUNCATE: u64 = 76;
pub const SYS_FTRUNCATE: u64 = 77;
pub const SYS_GETCWD: u64 = 79;
pub const SYS_CHDIR: u64 = 80;
pub const SYS_FCHDIR: u64 = 81;
pub const SYS_RENAME: u64 = 82;
pub const SYS_MKDIR: u64 = 83;
pub const SYS_RMDIR: u64 = 84;
pub const SYS_CREAT: u64 = 85;
pub const SYS_LINK: u64 = 86;
pub const SYS_UNLINK: u64 = 87;
pub const SYS_SYMLINK: u64 = 88;
pub const SYS_READLINK: u64 = 89;
pub const SYS_CHMOD: u64 = 90;
pub const SYS_FCHMOD: u64 = 91;
pub const SYS_CHOWN: u64 = 92;
pub const SYS_FCHOWN: u64 = 93;
pub const SYS_LCHOWN: u64 = 94;
pub const SYS_UMASK: u64 = 95;
pub const SYS_GETTIMEOFDAY: u64 = 96;
pub const SYS_GETRLIMIT: u64 = 97;
pub const SYS_GETRUSAGE: u64 = 98;
pub const SYS_SYSINFO: u64 = 99;
pub const SYS_PTRACE: u64 = 101;
pub const SYS_GETUID: u64 = 102;
pub const SYS_GETGID: u64 = 104;
pub const SYS_SETUID: u64 = 105;
pub const SYS_SETGID: u64 = 106;
pub const SYS_GETEUID: u64 = 107;
pub const SYS_GETEGID: u64 = 108;
pub const SYS_SETPGID: u64 = 109;
pub const SYS_GETPPID: u64 = 110;
pub const SYS_GETPGRP: u64 = 111;
pub const SYS_SETSID: u64 = 112;
pub const SYS_SETREUID: u64 = 113;
pub const SYS_SETREGID: u64 = 114;
pub const SYS_GETGROUPS: u64 = 115;
pub const SYS_SETRESUID: u64 = 117;
pub const SYS_GETRESUID: u64 = 118;
pub const SYS_SETRESGID: u64 = 119;
pub const SYS_GETRESGID: u64 = 120;
pub const SYS_GETPGID: u64 = 121;
pub const SYS_GETSID: u64 = 124;
pub const SYS_CAPGET: u64 = 125;
pub const SYS_CAPSET: u64 = 126;
pub const SYS_RT_SIGPENDING: u64 = 127;
pub const SYS_RT_SIGTIMEDWAIT: u64 = 128;
pub const SYS_RT_SIGSUSPEND: u64 = 130;
pub const SYS_SIGALTSTACK: u64 = 131;
pub const SYS_MKNOD: u64 = 133;
pub const SYS_STATFS: u64 = 137;
pub const SYS_FSTATFS: u64 = 138;
pub const SYS_SCHED_GETPARAM: u64 = 143;
pub const SYS_SCHED_GETSCHEDULER: u64 = 145;
pub const SYS_SCHED_GET_PRIORITY_MAX: u64 = 146;
pub const SYS_SCHED_GET_PRIORITY_MIN: u64 = 147;
pub const SYS_PRCTL: u64 = 157;
pub const SYS_ARCH_PRCTL: u64 = 158;
pub const SYS_ADJTIMEX: u64 = 159;
pub const SYS_SETRLIMIT: u64 = 160;
pub const SYS_CHROOT: u64 = 161;
pub const SYS_MOUNT: u64 = 165;
pub const SYS_UMOUNT2: u64 = 166;
pub const SYS_INIT_MODULE: u64 = 175;
pub const SYS_GETTID: u64 = 186;
pub const SYS_TKILL: u64 = 200;
pub const SYS_TIME: u64 = 201;
pub const SYS_FUTEX: u64 = 202;
pub const SYS_SCHED_GETAFFINITY: u64 = 204;
pub const SYS_EPOLL_CREATE: u64 = 213;
pub const SYS_REMAP_FILE_PAGES: u64 = 216;
pub const SYS_GETDENTS64: u64 = 217;
pub const SYS_SET_TID_ADDRESS: u64 = 218;
pub const SYS_FADVISE64: u64 = 221;
pub const SYS_CLOCK_GETTIME: u64 = 228;
pub const SYS_CLOCK_GETRES: u64 = 229;
pub const SYS_CLOCK_NANOSLEEP: u64 = 230;
pub const SYS_EXIT_GROUP: u64 = 231;
pub const SYS_EPOLL_WAIT: u64 = 232;
pub const SYS_EPOLL_CTL: u64 = 233;
pub const SYS_TGKILL: u64 = 234;
pub const SYS_KEXEC_LOAD: u64 = 246;
pub const SYS_WAITID: u64 = 247;
pub const SYS_ADD_KEY: u64 = 248;
pub const SYS_REQUEST_KEY: u64 = 249;
pub const SYS_KEYCTL: u64 = 250;
pub const SYS_INOTIFY_INIT: u64 = 253;
pub const SYS_INOTIFY_ADD_WATCH: u64 = 254;
pub const SYS_INOTIFY_RM_WATCH: u64 = 255;
pub const SYS_OPENAT: u64 = 257;
pub const SYS_MKDIRAT: u64 = 258;
pub const SYS_MKNODAT: u64 = 259;
pub const SYS_FCHOWNAT: u64 = 260;
pub const SYS_NEWFSTATAT: u64 = 262;
pub const SYS_UNLINKAT: u64 = 263;
pub const SYS_RENAMEAT: u64 = 264;
pub const SYS_LINKAT: u64 = 265;
pub const SYS_SYMLINKAT: u64 = 266;
pub const SYS_READLINKAT: u64 = 267;
pub const SYS_FCHMODAT: u64 = 268;
pub const SYS_FACCESSAT: u64 = 269;
pub const SYS_PSELECT6: u64 = 270;
pub const SYS_PPOLL: u64 = 271;
pub const SYS_SET_ROBUST_LIST: u64 = 273;
pub const SYS_SPLICE: u64 = 275;
pub const SYS_TEE: u64 = 276;
pub const SYS_VMSPLICE: u64 = 278;
pub const SYS_UTIMENSAT: u64 = 280;
pub const SYS_EPOLL_PWAIT: u64 = 281;
pub const SYS_SIGNALFD: u64 = 282;
pub const SYS_TIMERFD_CREATE: u64 = 283;
pub const SYS_EVENTFD: u64 = 284;
pub const SYS_FALLOCATE: u64 = 285;
pub const SYS_TIMERFD_SETTIME: u64 = 286;
pub const SYS_TIMERFD_GETTIME: u64 = 287;
pub const SYS_ACCEPT4: u64 = 288;
pub const SYS_SIGNALFD4: u64 = 289;
pub const SYS_EVENTFD2: u64 = 290;
pub const SYS_EPOLL_CREATE1: u64 = 291;
pub const SYS_DUP3: u64 = 292;
pub const SYS_PIPE2: u64 = 293;
pub const SYS_INOTIFY_INIT1: u64 = 294;
pub const SYS_PREADV: u64 = 295;
pub const SYS_PWRITEV: u64 = 296;
pub const SYS_PERF_EVENT_OPEN: u64 = 298;
pub const SYS_PRLIMIT64: u64 = 302;
pub const SYS_OPEN_BY_HANDLE_AT: u64 = 304;
pub const SYS_GETCPU: u64 = 309;
pub const SYS_PROCESS_VM_READV: u64 = 310;
pub const SYS_PROCESS_VM_WRITEV: u64 = 311;
pub const SYS_FINIT_MODULE: u64 = 313;
pub const SYS_RENAMEAT2: u64 = 316;
pub const SYS_SECCOMP: u64 = 317;
pub const SYS_GETRANDOM: u64 = 318;
pub const SYS_MEMFD_CREATE: u64 = 319;
pub const SYS_KEXEC_FILE_LOAD: u64 = 320;
pub const SYS_BPF: u64 = 321;
pub const SYS_EXECVEAT: u64 = 322;
pub const SYS_USERFAULTFD: u64 = 323;
pub const SYS_COPY_FILE_RANGE: u64 = 326;
pub const SYS_PREADV2: u64 = 327;
pub const SYS_PWRITEV2: u64 = 328;
pub const SYS_PKEY_MPROTECT: u64 = 329;
pub const SYS_PKEY_ALLOC: u64 = 330;
pub const SYS_PKEY_FREE: u64 = 331;
pub const SYS_STATX: u64 = 332;
pub const SYS_RSEQ: u64 = 334;
pub const SYS_PIDFD_SEND_SIGNAL: u64 = 424;
pub const SYS_IO_URING_SETUP: u64 = 425;
pub const SYS_IO_URING_ENTER: u64 = 426;
pub const SYS_IO_URING_REGISTER: u64 = 427;
pub const SYS_PIDFD_OPEN: u64 = 434;
pub const SYS_CLONE3: u64 = 435;
pub const SYS_CLOSE_RANGE: u64 = 436;
pub const SYS_OPENAT2: u64 = 437;
pub const SYS_FACCESSAT2: u64 = 439;
pub const SYS_EPOLL_PWAIT2: u64 = 441;
pub const SYS_MOUNT_SETATTR: u64 = 442;
pub const SYS_LANDLOCK_CREATE_RULESET: u64 = 444;
pub const SYS_LANDLOCK_ADD_RULE: u64 = 445;
pub const SYS_LANDLOCK_RESTRICT_SELF: u64 = 446;
pub const SYS_FCHMODAT2: u64 = 452;

// open / openat flags
pub const S_IFMT: u32 = 0o170000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFSOCK: u32 = 0o140000;
pub const AT_FDCWD: i32 = -100;
pub const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
pub const AT_REMOVEDIR: i32 = 0x200;
pub const AT_EMPTY_PATH: i32 = 0x1000;
pub const O_RDONLY: i32 = 0;
pub const O_WRONLY: i32 = 1;
pub const O_RDWR: i32 = 2;
pub const O_ACCMODE: i32 = 3;
pub const O_CREAT: i32 = 0o100;
pub const O_EXCL: i32 = 0o200;
pub const O_TRUNC: i32 = 0o1000;
pub const O_APPEND: i32 = 0o2000;
pub const O_NONBLOCK: i32 = 0o4000;
pub const O_DIRECTORY: i32 = 0o200000;
pub const O_NOFOLLOW: i32 = 0o400000;
pub const O_CLOEXEC: i32 = 0o2000000;
pub const O_PATH: i32 = 0o10000000;

// lseek whence
pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

// mmap / mprotect flags
pub const PROT_NONE: u32 = 0;
pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;
pub const MAP_SHARED: u32 = 0x01;
pub const MAP_PRIVATE: u32 = 0x02;
pub const MAP_FIXED: u32 = 0x10;
pub const MAP_ANONYMOUS: u32 = 0x20;
pub const MAP_DENYWRITE: u32 = 0x0800;
pub const MAP_NORESERVE: u32 = 0x4000;
pub const MAP_FIXED_NOREPLACE: u32 = 0x0010_0000;

// mremap / msync / madvise flags
pub const MREMAP_MAYMOVE: u32 = 1;
pub const MREMAP_FIXED: u32 = 2;
pub const MREMAP_DONTUNMAP: u32 = 4;
pub const MS_ASYNC: u32 = 1;
pub const MS_INVALIDATE: u32 = 2;
pub const MS_SYNC: u32 = 4;
pub const MADV_DONTNEED: i32 = 4;
pub const MADV_FREE: i32 = 8;
pub const MADV_GUARD_INSTALL: i32 = 102;
pub const MADV_GUARD_REMOVE: i32 = 103;

// clock_nanosleep / getrandom flags
pub const TIMER_ABSTIME: i32 = 1;
pub const GRND_NONBLOCK: u32 = 0x0001;
pub const GRND_RANDOM: u32 = 0x0002;
pub const GRND_INSECURE: u32 = 0x0004;

// clone / wait4 flags
pub const CLONE_VM: u64 = 0x0000_0100;
pub const CLONE_FS: u64 = 0x0000_0200;
pub const CLONE_FILES: u64 = 0x0000_0400;
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
pub const CLONE_VFORK: u64 = 0x0000_4000;
pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_SETTLS: u64 = 0x0008_0000;
pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
pub const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
pub const WNOHANG: i32 = 1;
pub const WUNTRACED: i32 = 2;
pub const WSTOPPED: i32 = 2;
pub const WEXITED: i32 = 4;
pub const WCONTINUED: i32 = 8;
pub const WNOWAIT: i32 = 0x0100_0000;

// waitid idtype constants & siginfo si_code values
pub const P_ALL: i32 = 0;
pub const P_PID: i32 = 1;
pub const P_PGID: i32 = 2;
pub const P_PIDFD: i32 = 3;
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;

// openat2 resolve flags
pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
pub const RESOLVE_IN_ROOT: u64 = 0x10;
pub const RESOLVE_CACHED: u64 = 0x20;

// close_range flags
pub const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;
pub const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;

// memfd_create & seal constants
pub const MFD_CLOEXEC: u32 = 0x0001;
pub const MFD_ALLOW_SEALING: u32 = 0x0002;
pub const MFD_NOEXEC_SEAL: u32 = 0x0008;
pub const MFD_EXEC: u32 = 0x0010;
pub const F_ADD_SEALS: u64 = 1033;
pub const F_GET_SEALS: u64 = 1034;
pub const F_SEAL_SEAL: u32 = 0x0001;
pub const F_SEAL_SHRINK: u32 = 0x0002;
pub const F_SEAL_GROW: u32 = 0x0004;
pub const F_SEAL_WRITE: u32 = 0x0008;
pub const F_SEAL_FUTURE_WRITE: u32 = 0x0010;

// fallocate flags
pub const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;
pub const FALLOC_FL_ZERO_RANGE: i32 = 0x10;

// pidfd flags
pub const PIDFD_NONBLOCK: u32 = O_NONBLOCK as u32;

// access / faccessat mode bits
pub const F_OK: i32 = 0;
pub const X_OK: i32 = 1;
pub const W_OK: i32 = 2;
pub const R_OK: i32 = 4;

// utimensat special tv_nsec values
pub const UTIME_NOW: i64 = 0x3FFF_FFFF;
pub const UTIME_OMIT: i64 = 0x3FFF_FFFE;

// Futex operations and flags
pub const FUTEX_WAIT: u32 = 0;
pub const FUTEX_WAKE: u32 = 1;
pub const FUTEX_FD: u32 = 2;
pub const FUTEX_REQUEUE: u32 = 3;
pub const FUTEX_CMP_REQUEUE: u32 = 4;
pub const FUTEX_WAIT_BITSET: u32 = 9;
pub const FUTEX_WAKE_BITSET: u32 = 10;
pub const FUTEX_PRIVATE_FLAG: u32 = 128;
pub const FUTEX_CLOCK_REALTIME: u32 = 256;
pub const FUTEX_CMD_MASK: u32 = !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
pub const FUTEX_BITSET_MATCH_ANY: u32 = 0xFFFF_FFFF;

// POSIX signals & rt_sigaction flags
pub const SIGHUP: u32 = 1;
pub const SIGINT: u32 = 2;
pub const SIGQUIT: u32 = 3;
pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGABRT: u32 = 6;
pub const SIGBUS: u32 = 7;
pub const SIGFPE: u32 = 8;
pub const SIGKILL: u32 = 9;
pub const SIGUSR1: u32 = 10;
pub const SIGSEGV: u32 = 11;
pub const SIGUSR2: u32 = 12;
pub const SIGPIPE: u32 = 13;
pub const SIGALRM: u32 = 14;
pub const SIGTERM: u32 = 15;
pub const SIGCHLD: u32 = 17;
pub const SIGCONT: u32 = 18;
pub const SIGSTOP: u32 = 19;
pub const SIGURG: u32 = 23;
pub const SIGWINCH: u32 = 28;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;
pub const SIG_BLOCK: u32 = 0;
pub const SIG_UNBLOCK: u32 = 1;
pub const SIG_SETMASK: u32 = 2;

pub const SA_SIGINFO: u64 = 0x0000_0004;
pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;

pub const SI_USER: i32 = 0;
pub const SI_TKILL: i32 = -6;
pub const SEGV_MAPERR: i32 = 1;
pub const SEGV_ACCERR: i32 = 2;
pub const SS_ONSTACK: u32 = 1;
pub const SS_DISABLE: u32 = 2;

// poll / epoll constants
pub const POLLIN: u32 = 0x0001;
pub const POLLPRI: u32 = 0x0002;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;
pub const POLLNVAL: u32 = 0x0020;
pub const POLLRDHUP: u32 = 0x2000;

pub const EPOLL_CLOEXEC: i32 = 0o2000000;
pub const EPOLL_CTL_ADD: i32 = 1;
pub const EPOLL_CTL_DEL: i32 = 2;
pub const EPOLL_CTL_MOD: i32 = 3;
pub const EPOLLIN: u32 = 0x0000_0001;
pub const EPOLLPRI: u32 = 0x0000_0002;
pub const EPOLLOUT: u32 = 0x0000_0004;
pub const EPOLLERR: u32 = 0x0000_0008;
pub const EPOLLHUP: u32 = 0x0000_0010;
pub const EPOLLRDHUP: u32 = 0x0000_2000;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

// eventfd / timerfd / signalfd / inotify flags
pub const EFD_SEMAPHORE: i32 = 1;
pub const EFD_NONBLOCK: i32 = 0o4000;
pub const EFD_CLOEXEC: i32 = 0o2000000;

pub const TFD_NONBLOCK: i32 = 0o4000;
pub const TFD_CLOEXEC: i32 = 0o2000000;
pub const TFD_TIMER_ABSTIME: i32 = 1;

pub const SFD_NONBLOCK: i32 = 0o4000;
pub const SFD_CLOEXEC: i32 = 0o2000000;

pub const IN_NONBLOCK: i32 = 0o4000;
pub const IN_CLOEXEC: i32 = 0o2000000;
pub const IN_ACCESS: u32 = 0x0000_0001;
pub const IN_MODIFY: u32 = 0x0000_0002;
pub const IN_ATTRIB: u32 = 0x0000_0004;
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
pub const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
pub const IN_OPEN: u32 = 0x0000_0020;
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
pub const IN_MOVED_TO: u32 = 0x0000_0080;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE: u32 = 0x0000_0200;
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
pub const IN_ISDIR: u32 = 0x4000_0000;
pub const IN_ALL_EVENTS: u32 = 0x0000_0FFF;

// fcntl commands
pub const F_DUPFD: u64 = 0;
pub const F_GETFD: u64 = 1;
pub const F_SETFD: u64 = 2;
pub const F_GETFL: u64 = 3;
pub const F_SETFL: u64 = 4;
pub const F_GETLK: u64 = 5;
pub const F_SETLK: u64 = 6;
pub const F_SETLKW: u64 = 7;
pub const F_OFD_GETLK: u64 = 36;
pub const F_OFD_SETLK: u64 = 37;
pub const F_OFD_SETLKW: u64 = 38;
pub const F_DUPFD_CLOEXEC: u64 = 1030;
pub const FD_CLOEXEC: u32 = 1;

// fcntl lock types
pub const F_RDLCK: i16 = 0;
pub const F_WRLCK: i16 = 1;
pub const F_UNLCK: i16 = 2;

// flock(2) operations
pub const LOCK_SH: u32 = 1;
pub const LOCK_EX: u32 = 2;
pub const LOCK_NB: u32 = 4;
pub const LOCK_UN: u32 = 8;

// rlimit resource IDs
pub const RLIMIT_CPU: u32 = 0;
pub const RLIMIT_FSIZE: u32 = 1;
pub const RLIMIT_DATA: u32 = 2;
pub const RLIMIT_STACK: u32 = 3;
pub const RLIMIT_CORE: u32 = 4;
pub const RLIMIT_RSS: u32 = 5;
pub const RLIMIT_NPROC: u32 = 6;
pub const RLIMIT_NOFILE: u32 = 7;
pub const RLIMIT_MEMLOCK: u32 = 8;
pub const RLIMIT_AS: u32 = 9;
pub const RLIMIT_LOCKS: u32 = 10;
pub const RLIMIT_SIGPENDING: u32 = 11;
pub const RLIMIT_MSGQUEUE: u32 = 12;
pub const RLIMIT_NICE: u32 = 13;
pub const RLIMIT_RTPRIO: u32 = 14;
pub const RLIMIT_RTTIME: u32 = 15;
pub const RLIM_NLIMITS: usize = 16;

// capabilities bits
pub const CAP_SYS_RESOURCE: u32 = 24;

// statx masks
pub const STATX_BASIC_STATS: u32 = 0x07FF;

// renameat2 flags
pub const RENAME_NOREPLACE: u32 = 1 << 0;
pub const RENAME_EXCHANGE: u32 = 1 << 1;
pub const RENAME_WHITEOUT: u32 = 1 << 2;

// socket send/recv flags
pub const MSG_NOSIGNAL: i32 = 0x4000;

// arch_prctl
pub const ARCH_SET_GS: u64 = 0x1001;
pub const ARCH_SET_FS: u64 = 0x1002;
pub const ARCH_GET_FS: u64 = 0x1003;
pub const ARCH_GET_GS: u64 = 0x1004;

// prctl
pub const PR_SET_PDEATHSIG: u64 = 1;
pub const PR_GET_PDEATHSIG: u64 = 2;
pub const PR_GET_DUMPABLE: u64 = 3;
pub const PR_SET_DUMPABLE: u64 = 4;
pub const PR_SET_NAME: u64 = 15;
pub const PR_GET_NAME: u64 = 16;
pub const PR_CAPBSET_READ: u64 = 23;
pub const PR_CAPBSET_DROP: u64 = 24;
pub const PR_SET_NO_NEW_PRIVS: u64 = 38;
pub const PR_GET_NO_NEW_PRIVS: u64 = 39;
pub const PR_SET_SECCOMP: u64 = 22;
pub const PR_GET_SECCOMP: u64 = 21;

// seccomp
pub const SECCOMP_SET_MODE_STRICT: u64 = 0;
pub const SECCOMP_SET_MODE_FILTER: u64 = 1;
pub const SECCOMP_MODE_STRICT: u64 = 1;
pub const SECCOMP_MODE_FILTER: u64 = 2;

// capabilities
pub const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

// ioctl
pub const TCGETS: u64 = 0x5401;
pub const TIOCGPGRP: u64 = 0x540F;
pub const TIOCSPGRP: u64 = 0x5410;
pub const TIOCGWINSZ: u64 = 0x5413;
pub const FIONREAD: u64 = 0x541B;
pub const FIONBIO: u64 = 0x5421;
pub const FIONCLEX: u64 = 0x5450;
pub const FIOCLEX: u64 = 0x5451;

// clock_gettime
pub const CLOCK_REALTIME: i32 = 0;
pub const CLOCK_MONOTONIC: i32 = 1;
pub const CLOCK_MONOTONIC_RAW: i32 = 4;
pub const CLOCK_REALTIME_COARSE: i32 = 5;
pub const CLOCK_MONOTONIC_COARSE: i32 = 6;

// Landlock constants (Linux UAPI)
pub const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
pub const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
pub const LANDLOCK_RULE_NET_PORT: u32 = 2;

pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

pub const LANDLOCK_ACCESS_FS_ALL_READ: u64 =
    LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
pub const LANDLOCK_ACCESS_FS_ALL_WRITE: u64 = LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_TRUNCATE;

pub const LANDLOCK_ACCESS_FS_ABI_V1: u64 = (1 << 13) - 1;
pub const LANDLOCK_ACCESS_FS_ABI_V2: u64 = LANDLOCK_ACCESS_FS_ABI_V1 | LANDLOCK_ACCESS_FS_REFER;
pub const LANDLOCK_ACCESS_FS_ABI_V3: u64 = LANDLOCK_ACCESS_FS_ABI_V2 | LANDLOCK_ACCESS_FS_TRUNCATE;
pub const LANDLOCK_ACCESS_FS_ABI_V5: u64 = LANDLOCK_ACCESS_FS_ABI_V3 | LANDLOCK_ACCESS_FS_IOCTL_DEV;

// Landlock network access rights (ABI v4+)
pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

// Linux socket constants
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_SEQPACKET: i32 = 5;
pub const SOCK_NONBLOCK: i32 = 0o4000;
pub const SOCK_CLOEXEC: i32 = 0o2000000;
pub const SOL_SOCKET: i32 = 1;
pub const SO_PEERCRED: i32 = 17;
pub const SCM_RIGHTS: i32 = 1;
pub const MSG_PEEK: u32 = 0x02;
pub const MSG_CTRUNC: u32 = 0x08;
pub const MSG_TRUNC: u32 = 0x20;
pub const MSG_DONTWAIT: u32 = 0x40;
pub const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;

// Linux io_uring UAPI constants (for FUSE_OVER_IO_URING)
pub const IORING_OP_URING_CMD: u8 = 46;
pub const IOSQE_FIXED_FILE: u8 = 1 << 0;
pub const IORING_OFF_SQ_RING: u64 = 0;
pub const IORING_OFF_CQ_RING: u64 = 0x8000_0000;
pub const IORING_OFF_SQES: u64 = 0x1000_0000;
pub const IORING_SETUP_SQE128: u32 = 1 << 10;
pub const IORING_SETUP_CQE32: u32 = 1 << 11;
pub const IORING_REGISTER_BUFFERS: u32 = 0;
pub const IORING_UNREGISTER_BUFFERS: u32 = 1;
pub const IORING_REGISTER_FILES: u32 = 2;
pub const IORING_UNREGISTER_FILES: u32 = 3;

// ELF auxv keys
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_HWCAP: u64 = 16;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
pub const AT_HWCAP2: u64 = 26;
pub const AT_EXECFN: u64 = 31;
pub const AT_SYSINFO_EHDR: u64 = 33;

/// Human-readable name for a Linux x86_64 syscall number (for audit & stats).
pub fn syscall_name(nr: u64) -> &'static str {
    match nr {
        SYS_READ => "read",
        SYS_WRITE => "write",
        SYS_OPEN => "open",
        SYS_CLOSE => "close",
        SYS_STAT => "stat",
        SYS_FSTAT => "fstat",
        SYS_LSTAT => "lstat",
        SYS_POLL => "poll",
        SYS_LSEEK => "lseek",
        SYS_MMAP => "mmap",
        SYS_MPROTECT => "mprotect",
        SYS_MUNMAP => "munmap",
        SYS_BRK => "brk",
        SYS_RT_SIGACTION => "rt_sigaction",
        SYS_RT_SIGPROCMASK => "rt_sigprocmask",
        SYS_RT_SIGRETURN => "rt_sigreturn",
        SYS_IOCTL => "ioctl",
        SYS_PREAD64 => "pread64",
        SYS_PWRITE64 => "pwrite64",
        SYS_READV => "readv",
        SYS_WRITEV => "writev",
        SYS_ACCESS => "access",
        SYS_PIPE => "pipe",
        SYS_SCHED_YIELD => "sched_yield",
        SYS_MADVISE => "madvise",
        SYS_DUP => "dup",
        SYS_DUP2 => "dup2",
        SYS_GETPID => "getpid",
        SYS_SOCKET => "socket",
        SYS_CONNECT => "connect",
        SYS_ACCEPT => "accept",
        SYS_SENDTO => "sendto",
        SYS_RECVFROM => "recvfrom",
        SYS_SENDMSG => "sendmsg",
        SYS_RECVMSG => "recvmsg",
        SYS_SHUTDOWN => "shutdown",
        SYS_BIND => "bind",
        SYS_LISTEN => "listen",
        SYS_GETSOCKNAME => "getsockname",
        SYS_GETPEERNAME => "getpeername",
        SYS_SOCKETPAIR => "socketpair",
        SYS_SETSOCKOPT => "setsockopt",
        SYS_GETSOCKOPT => "getsockopt",
        SYS_CLONE => "clone",
        SYS_FORK => "fork",
        SYS_VFORK => "vfork",
        SYS_EXECVE => "execve",
        SYS_EXIT => "exit",
        SYS_WAIT4 => "wait4",
        SYS_KILL => "kill",
        SYS_UNAME => "uname",
        SYS_FCNTL => "fcntl",
        SYS_FSYNC => "fsync",
        SYS_FDATASYNC => "fdatasync",
        SYS_TRUNCATE => "truncate",
        SYS_FTRUNCATE => "ftruncate",
        SYS_GETCWD => "getcwd",
        SYS_CHDIR => "chdir",
        SYS_FCHDIR => "fchdir",
        SYS_RENAME => "rename",
        SYS_MKDIR => "mkdir",
        SYS_RMDIR => "rmdir",
        SYS_CREAT => "creat",
        SYS_UNLINK => "unlink",
        SYS_SYMLINK => "symlink",
        SYS_READLINK => "readlink",
        SYS_CHMOD => "chmod",
        SYS_FCHMOD => "fchmod",
        SYS_GETTIMEOFDAY => "gettimeofday",
        SYS_PTRACE => "ptrace",
        SYS_GETUID => "getuid",
        SYS_GETGID => "getgid",
        SYS_SETUID => "setuid",
        SYS_SETGID => "setgid",
        SYS_GETEUID => "geteuid",
        SYS_GETEGID => "getegid",
        SYS_SETPGID => "setpgid",
        SYS_GETPPID => "getppid",
        SYS_GETPGRP => "getpgrp",
        SYS_SETSID => "setsid",
        SYS_SETREUID => "setreuid",
        SYS_SETREGID => "setregid",
        SYS_SETRESUID => "setresuid",
        SYS_SETRESGID => "setresgid",
        SYS_GETPGID => "getpgid",
        SYS_GETSID => "getsid",
        SYS_CAPGET => "capget",
        SYS_CAPSET => "capset",
        SYS_RT_SIGPENDING => "rt_sigpending",
        SYS_RT_SIGTIMEDWAIT => "rt_sigtimedwait",
        SYS_RT_SIGSUSPEND => "rt_sigsuspend",
        SYS_SIGALTSTACK => "sigaltstack",
        SYS_MKNOD => "mknod",
        SYS_PRCTL => "prctl",
        SYS_ARCH_PRCTL => "arch_prctl",
        SYS_ADJTIMEX => "adjtimex",
        SYS_CHROOT => "chroot",
        SYS_MOUNT => "mount",
        SYS_UMOUNT2 => "umount2",
        SYS_INIT_MODULE => "init_module",
        SYS_GETTID => "gettid",
        SYS_TKILL => "tkill",
        SYS_FUTEX => "futex",
        SYS_EPOLL_CREATE => "epoll_create",
        SYS_REMAP_FILE_PAGES => "remap_file_pages",
        SYS_GETDENTS64 => "getdents64",
        SYS_SET_TID_ADDRESS => "set_tid_address",
        SYS_CLOCK_GETTIME => "clock_gettime",
        SYS_CLOCK_GETRES => "clock_getres",
        SYS_EXIT_GROUP => "exit_group",
        SYS_EPOLL_WAIT => "epoll_wait",
        SYS_EPOLL_CTL => "epoll_ctl",
        SYS_TGKILL => "tgkill",
        SYS_KEXEC_LOAD => "kexec_load",
        SYS_WAITID => "waitid",
        SYS_ADD_KEY => "add_key",
        SYS_REQUEST_KEY => "request_key",
        SYS_KEYCTL => "keyctl",
        SYS_INOTIFY_INIT => "inotify_init",
        SYS_INOTIFY_ADD_WATCH => "inotify_add_watch",
        SYS_INOTIFY_RM_WATCH => "inotify_rm_watch",
        SYS_OPENAT => "openat",
        SYS_MKDIRAT => "mkdirat",
        SYS_MKNODAT => "mknodat",
        SYS_NEWFSTATAT => "newfstatat",
        SYS_UNLINKAT => "unlinkat",
        SYS_RENAMEAT => "renameat",
        SYS_SYMLINKAT => "symlinkat",
        SYS_READLINKAT => "readlinkat",
        SYS_FCHMODAT => "fchmodat",
        SYS_FACCESSAT => "faccessat",
        SYS_PPOLL => "ppoll",
        SYS_SET_ROBUST_LIST => "set_robust_list",
        SYS_SPLICE => "splice",
        SYS_TEE => "tee",
        SYS_VMSPLICE => "vmsplice",
        SYS_UTIMENSAT => "utimensat",
        SYS_EPOLL_PWAIT => "epoll_pwait",
        SYS_SIGNALFD => "signalfd",
        SYS_TIMERFD_CREATE => "timerfd_create",
        SYS_EVENTFD => "eventfd",
        SYS_FALLOCATE => "fallocate",
        SYS_TIMERFD_SETTIME => "timerfd_settime",
        SYS_TIMERFD_GETTIME => "timerfd_gettime",
        SYS_ACCEPT4 => "accept4",
        SYS_SIGNALFD4 => "signalfd4",
        SYS_EVENTFD2 => "eventfd2",
        SYS_EPOLL_CREATE1 => "epoll_create1",
        SYS_DUP3 => "dup3",
        SYS_PIPE2 => "pipe2",
        SYS_INOTIFY_INIT1 => "inotify_init1",
        SYS_PERF_EVENT_OPEN => "perf_event_open",
        SYS_PRLIMIT64 => "prlimit64",
        SYS_OPEN_BY_HANDLE_AT => "open_by_handle_at",
        SYS_PROCESS_VM_READV => "process_vm_readv",
        SYS_PROCESS_VM_WRITEV => "process_vm_writev",
        SYS_FINIT_MODULE => "finit_module",
        SYS_RENAMEAT2 => "renameat2",
        SYS_SECCOMP => "seccomp",
        SYS_GETRANDOM => "getrandom",
        SYS_MEMFD_CREATE => "memfd_create",
        SYS_KEXEC_FILE_LOAD => "kexec_file_load",
        SYS_BPF => "bpf",
        SYS_EXECVEAT => "execveat",
        SYS_USERFAULTFD => "userfaultfd",
        SYS_RSEQ => "rseq",
        SYS_STATX => "statx",
        SYS_PIDFD_SEND_SIGNAL => "pidfd_send_signal",
        SYS_IO_URING_SETUP => "io_uring_setup",
        SYS_IO_URING_ENTER => "io_uring_enter",
        SYS_IO_URING_REGISTER => "io_uring_register",
        SYS_PIDFD_OPEN => "pidfd_open",
        SYS_CLONE3 => "clone3",
        SYS_CLOSE_RANGE => "close_range",
        SYS_OPENAT2 => "openat2",
        SYS_FACCESSAT2 => "faccessat2",
        SYS_EPOLL_PWAIT2 => "epoll_pwait2",
        SYS_MOUNT_SETATTR => "mount_setattr",
        SYS_TIME => "time",
        SYS_GETCPU => "getcpu",
        SYS_UMASK => "umask",
        SYS_GETGROUPS => "getgroups",
        SYS_GETRESUID => "getresuid",
        SYS_GETRESGID => "getresgid",
        SYS_STATFS => "statfs",
        SYS_FSTATFS => "fstatfs",
        SYS_SCHED_GETPARAM => "sched_getparam",
        SYS_SCHED_GETSCHEDULER => "sched_getscheduler",
        SYS_SCHED_GET_PRIORITY_MAX => "sched_get_priority_max",
        SYS_SCHED_GET_PRIORITY_MIN => "sched_get_priority_min",
        SYS_FADVISE64 => "fadvise64",
        SYS_LANDLOCK_CREATE_RULESET => "landlock_create_ruleset",
        SYS_LANDLOCK_ADD_RULE => "landlock_add_rule",
        SYS_LANDLOCK_RESTRICT_SELF => "landlock_restrict_self",
        SYS_FCHMODAT2 => "fchmodat2",
        SYS_SELECT => "select",
        SYS_MREMAP => "mremap",
        SYS_MSYNC => "msync",
        SYS_NANOSLEEP => "nanosleep",
        SYS_SENDFILE => "sendfile",
        SYS_FLOCK => "flock",
        SYS_LINK => "link",
        SYS_CHOWN => "chown",
        SYS_FCHOWN => "fchown",
        SYS_LCHOWN => "lchown",
        SYS_GETRLIMIT => "getrlimit",
        SYS_GETRUSAGE => "getrusage",
        SYS_SYSINFO => "sysinfo",
        SYS_SETRLIMIT => "setrlimit",
        SYS_SCHED_GETAFFINITY => "sched_getaffinity",
        SYS_CLOCK_NANOSLEEP => "clock_nanosleep",
        SYS_FCHOWNAT => "fchownat",
        SYS_LINKAT => "linkat",
        SYS_PSELECT6 => "pselect6",
        SYS_PREADV => "preadv",
        SYS_PWRITEV => "pwritev",
        SYS_COPY_FILE_RANGE => "copy_file_range",
        SYS_PREADV2 => "preadv2",
        SYS_PWRITEV2 => "pwritev2",
        SYS_PKEY_MPROTECT => "pkey_mprotect",
        SYS_PKEY_ALLOC => "pkey_alloc",
        SYS_PKEY_FREE => "pkey_free",
        _ => "unknown",
    }
}

/// Translate a Linux AArch64 (`asm-generic/unistd.h`) syscall number (`X8`)
/// into the canonical HyperCage Linux x86_64 syscall number so `hypercage-hvf`
/// and `hypercage-kvm` share the exact same safe-Rust `hypercage-kernel`.
pub const fn aarch64_to_x86_64(nr: u64) -> Option<u64> {
    match nr {
        17 => Some(SYS_GETCWD),
        19 => Some(SYS_EVENTFD2),
        20 => Some(SYS_EPOLL_CREATE1),
        21 => Some(SYS_EPOLL_CTL),
        22 => Some(SYS_EPOLL_PWAIT),
        23 => Some(SYS_DUP),
        24 => Some(SYS_DUP3),
        25 => Some(SYS_FCNTL),
        26 => Some(SYS_INOTIFY_INIT1),
        27 => Some(SYS_INOTIFY_ADD_WATCH),
        28 => Some(SYS_INOTIFY_RM_WATCH),
        29 => Some(SYS_IOCTL),
        32 => Some(SYS_FLOCK),
        33 => Some(SYS_MKNODAT),
        34 => Some(SYS_MKDIRAT),
        35 => Some(SYS_UNLINKAT),
        36 => Some(SYS_SYMLINKAT),
        37 => Some(SYS_LINKAT),
        39 => Some(SYS_UMOUNT2),
        40 => Some(SYS_MOUNT),
        43 => Some(SYS_STATFS),
        44 => Some(SYS_FSTATFS),
        45 => Some(SYS_TRUNCATE),
        46 => Some(SYS_FTRUNCATE),
        47 => Some(SYS_FALLOCATE),
        48 => Some(SYS_FACCESSAT),
        49 => Some(SYS_CHDIR),
        50 => Some(SYS_FCHDIR),
        51 => Some(SYS_CHROOT),
        52 => Some(SYS_FCHMOD),
        53 => Some(SYS_FCHMODAT),
        54 => Some(SYS_FCHOWNAT),
        55 => Some(SYS_FCHOWN),
        56 => Some(SYS_OPENAT),
        57 => Some(SYS_CLOSE),
        59 => Some(SYS_PIPE2),
        61 => Some(SYS_GETDENTS64),
        62 => Some(SYS_LSEEK),
        63 => Some(SYS_READ),
        64 => Some(SYS_WRITE),
        65 => Some(SYS_READV),
        66 => Some(SYS_WRITEV),
        67 => Some(SYS_PREAD64),
        68 => Some(SYS_PWRITE64),
        69 => Some(SYS_PREADV),
        70 => Some(SYS_PWRITEV),
        71 => Some(SYS_SENDFILE),
        72 => Some(SYS_PSELECT6),
        73 => Some(SYS_PPOLL),
        74 => Some(SYS_SIGNALFD4),
        75 => Some(SYS_VMSPLICE),
        76 => Some(SYS_SPLICE),
        77 => Some(SYS_TEE),
        78 => Some(SYS_READLINKAT),
        79 => Some(SYS_NEWFSTATAT),
        80 => Some(SYS_FSTAT),
        82 => Some(SYS_FSYNC),
        83 => Some(SYS_FDATASYNC),
        85 => Some(SYS_TIMERFD_CREATE),
        86 => Some(SYS_TIMERFD_SETTIME),
        87 => Some(SYS_TIMERFD_GETTIME),
        88 => Some(SYS_UTIMENSAT),
        90 => Some(SYS_CAPGET),
        91 => Some(SYS_CAPSET),
        93 => Some(SYS_EXIT),
        94 => Some(SYS_EXIT_GROUP),
        95 => Some(SYS_WAITID),
        96 => Some(SYS_SET_TID_ADDRESS),
        98 => Some(SYS_FUTEX),
        99 => Some(SYS_SET_ROBUST_LIST),
        101 => Some(SYS_NANOSLEEP),
        104 => Some(SYS_KEXEC_LOAD),
        105 => Some(SYS_INIT_MODULE),
        113 => Some(SYS_CLOCK_GETTIME),
        114 => Some(SYS_CLOCK_GETRES),
        115 => Some(SYS_CLOCK_NANOSLEEP),
        117 => Some(SYS_PTRACE),
        120 => Some(SYS_SCHED_GETSCHEDULER),
        121 => Some(SYS_SCHED_GETPARAM),
        123 => Some(SYS_SCHED_GETAFFINITY),
        124 => Some(SYS_SCHED_YIELD),
        125 => Some(SYS_SCHED_GET_PRIORITY_MAX),
        126 => Some(SYS_SCHED_GET_PRIORITY_MIN),
        129 => Some(SYS_KILL),
        130 => Some(SYS_TKILL),
        131 => Some(SYS_TGKILL),
        132 => Some(SYS_SIGALTSTACK),
        133 => Some(SYS_RT_SIGSUSPEND),
        134 => Some(SYS_RT_SIGACTION),
        135 => Some(SYS_RT_SIGPROCMASK),
        136 => Some(SYS_RT_SIGPENDING),
        137 => Some(SYS_RT_SIGTIMEDWAIT),
        139 => Some(SYS_RT_SIGRETURN),
        143 => Some(SYS_SETREGID),
        144 => Some(SYS_SETGID),
        145 => Some(SYS_SETREUID),
        146 => Some(SYS_SETUID),
        147 => Some(SYS_SETRESUID),
        148 => Some(SYS_GETRESUID),
        149 => Some(SYS_SETRESGID),
        150 => Some(SYS_GETRESGID),
        154 => Some(SYS_SETPGID),
        155 => Some(SYS_GETPGID),
        156 => Some(SYS_GETSID),
        157 => Some(SYS_SETSID),
        158 => Some(SYS_GETGROUPS),
        160 => Some(SYS_UNAME),
        163 => Some(SYS_GETRLIMIT),
        164 => Some(SYS_SETRLIMIT),
        165 => Some(SYS_GETRUSAGE),
        166 => Some(SYS_UMASK),
        167 => Some(SYS_PRCTL),
        168 => Some(SYS_GETCPU),
        169 => Some(SYS_GETTIMEOFDAY),
        171 => Some(SYS_ADJTIMEX),
        172 => Some(SYS_GETPID),
        173 => Some(SYS_GETPPID),
        174 => Some(SYS_GETUID),
        175 => Some(SYS_GETEUID),
        176 => Some(SYS_GETGID),
        177 => Some(SYS_GETEGID),
        178 => Some(SYS_GETTID),
        179 => Some(SYS_SYSINFO),
        198 => Some(SYS_SOCKET),
        199 => Some(SYS_SOCKETPAIR),
        200 => Some(SYS_BIND),
        201 => Some(SYS_LISTEN),
        202 => Some(SYS_ACCEPT),
        203 => Some(SYS_CONNECT),
        204 => Some(SYS_GETSOCKNAME),
        205 => Some(SYS_GETPEERNAME),
        206 => Some(SYS_SENDTO),
        207 => Some(SYS_RECVFROM),
        208 => Some(SYS_SETSOCKOPT),
        209 => Some(SYS_GETSOCKOPT),
        210 => Some(SYS_SHUTDOWN),
        211 => Some(SYS_SENDMSG),
        212 => Some(SYS_RECVMSG),
        214 => Some(SYS_BRK),
        215 => Some(SYS_MUNMAP),
        216 => Some(SYS_MREMAP),
        217 => Some(SYS_ADD_KEY),
        218 => Some(SYS_REQUEST_KEY),
        219 => Some(SYS_KEYCTL),
        220 => Some(SYS_CLONE),
        221 => Some(SYS_EXECVE),
        222 => Some(SYS_MMAP),
        223 => Some(SYS_FADVISE64),
        226 => Some(SYS_MPROTECT),
        227 => Some(SYS_MSYNC),
        233 => Some(SYS_MADVISE),
        234 => Some(SYS_REMAP_FILE_PAGES),
        241 => Some(SYS_PERF_EVENT_OPEN),
        242 => Some(SYS_ACCEPT4),
        260 => Some(SYS_WAIT4),
        261 => Some(SYS_PRLIMIT64),
        265 => Some(SYS_OPEN_BY_HANDLE_AT),
        270 => Some(SYS_PROCESS_VM_READV),
        271 => Some(SYS_PROCESS_VM_WRITEV),
        273 => Some(SYS_FINIT_MODULE),
        276 => Some(SYS_RENAMEAT2),
        277 => Some(SYS_SECCOMP),
        278 => Some(SYS_GETRANDOM),
        279 => Some(SYS_MEMFD_CREATE),
        280 => Some(SYS_BPF),
        281 => Some(SYS_EXECVEAT),
        282 => Some(SYS_USERFAULTFD),
        285 => Some(SYS_COPY_FILE_RANGE),
        286 => Some(SYS_PREADV2),
        287 => Some(SYS_PWRITEV2),
        288 => Some(SYS_PKEY_MPROTECT),
        289 => Some(SYS_PKEY_ALLOC),
        290 => Some(SYS_PKEY_FREE),
        291 => Some(SYS_STATX),
        293 => Some(SYS_RSEQ),
        294 => Some(SYS_KEXEC_FILE_LOAD),
        424 => Some(SYS_PIDFD_SEND_SIGNAL),
        425 => Some(SYS_IO_URING_SETUP),
        426 => Some(SYS_IO_URING_ENTER),
        427 => Some(SYS_IO_URING_REGISTER),
        434 => Some(SYS_PIDFD_OPEN),
        435 => Some(SYS_CLONE3),
        436 => Some(SYS_CLOSE_RANGE),
        437 => Some(SYS_OPENAT2),
        439 => Some(SYS_FACCESSAT2),
        441 => Some(SYS_EPOLL_PWAIT2),
        442 => Some(SYS_MOUNT_SETATTR),
        444 => Some(SYS_LANDLOCK_CREATE_RULESET),
        445 => Some(SYS_LANDLOCK_ADD_RULE),
        446 => Some(SYS_LANDLOCK_RESTRICT_SELF),
        452 => Some(SYS_FCHMODAT2),
        _ => None,
    }
}
