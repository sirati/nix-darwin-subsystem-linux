#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

//! Tier 1 confined-`unsafe` host OS syscall boundary for HyperCage and
//! HyperLinux.
//!
//! Centralizes all generic host OS FFI so Tier 2 and Tier 3 crates (including
//! `hypercage-uring`, `hypercage-kernel`, and `hypercage`) can enforce
//! `#![forbid(unsafe_code)]`, and `hypercage-kvm` / `hypercage-hvf` contain
//! only hypervisor ioctl / guest RAM `unsafe`.

pub mod darwin;
pub mod fs;
pub mod mmap;
pub mod process;
pub mod reactor;

pub use darwin::{
    apfs_clone_file, iosurface_id_for_fd, posix_spawn_fork_child, query_vm_region,
    recv_fork_bootstrap, send_fork_bootstrap, sysctl_hv_support, validate_stage2_region,
    ForkBootstrapHeader, RoMirrorCache, RoMirrorEntry, FORK_BOOTSTRAP_MAGIC,
    FORK_BOOTSTRAP_VERSION,
};
pub use fs::{
    chmod_beneath_root, fchmod_fd, fstat_fd, futimens_fd, link_beneath_root,
    mkdir_all_beneath_root, mkdir_beneath_root, open_beneath_root, open_beneath_root_fallback,
    open_dir_anchor, open_file_anchor, open_mount_anchor, readdir_beneath_root,
    readlink_beneath_root, rename_beneath_root, stat_beneath_root, symlink_beneath_root,
    truncate_beneath_root, unlink_beneath_root, utimens_beneath_root, HostDirEntry,
    HostFileAnchor, HostMountAnchor, HostStat, HostTimeSpec,
};

#[cfg(unix)]
pub use mmap::MmapRegion;
pub use process::{
    create_fifo, create_memfd, exit_child_process_now, fcntl_lock_raw, flock_file,
    fork_child_process, host_clock_monotonic, host_clock_process_cputime, host_clock_realtime,
    host_clock_thread_cputime, host_clock_tid_cputime, host_euid_egid, host_gettid,
    host_nofile_limits, host_set_thread_nice, inspect_fd_kind,
    kill_host_process, lseek_data_hole, poll_raw_fd, poll_raw_fd_timeout, raise_nofile_limit,
    reap_host_pids_nonblocking,
    set_unix_socket_buf_size, unix_get_peercred, unix_recvmsg_ancillary, unix_sendmsg_fds,
    unix_set_passcred, unix_socket_outq_bytes, unix_socketpair_seqpacket, wait_any_child,
    waitpid_status_nonblocking, ChildSignalReceiver, ChildStatusReader, ChildStatusWriter,
    ForkOutcome, ParentSignalSender, RawPosixFlock,
};
pub use reactor::{OsReactor, ReactorEvent, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI};
