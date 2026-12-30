#![forbid(unsafe_code)]

//! Tier 3 pure-safe (`#![forbid(unsafe_code)]`) container runtime subsystems for
//! HyperCage and HyperLinux.
//!
//! Zero external crate dependencies (`std` + internal `hypercage-*` crates only):
//! - [`manager_ipc`]: Byte-exact `wc-hl-manager` (`HL_CONTAINER_SOCKET`) Unix-socket RPC client.
//! - [`vcred`]: Virtual root / multi-UID credentials and `com.waycompose.hl.*` xattr ownership store.
//! - [`overlay`]: Multi-layer userspace `overlayfs` with immediate copy-up, APFS `fclonefileat` CoW,
//!   `0755` root permissions, opaque directory handling, and `metacopy=on` rejection.
//! - [`namespaces`]: Cross-process namespaces, `/proc/<numeric_pid>/{uid_map,gid_map,setgroups}`,
//!   and `/run/netns/*` `NSFS_MAGIC` bind-mount registry.
//! - [`bpf_keyring`]: Virtual `/sys/fs/bpf` (`BPF_FS_MAGIC`), `SYS_BPF` (`BPF_MAP_TYPE_RINGBUF` on
//!   quiet wait-pipes, `BPF_OBJ_PIN`/`GET`, prog load/attach/test_run), and Linux session/user/process
//!   keyrings (`add_key`, `request_key`, `keyctl`).
//! - [`quiet_poll`]: Zero-CPU quiet wait-pipes for `/proc/mounts`, `/proc/self/mountinfo`,
//!   `cgroup.events`, and `BPF_MAP_TYPE_RINGBUF` on Linux `epoll` and Darwin `kqueue`.
//! - [`memfd_seals`]: Stateful `F_ADD_SEALS`/`F_GET_SEALS` enforcement for Darwin `memfd_create`.
//! - [`unix_compat`]: Pure-safe `SOCK_SEQPACKET` stream framing, per-netns abstract `AF_UNIX`
//!   socket mapping, `NOTIFY_SOCKET` `SCM_CREDENTIALS`, and `SO_PEERCRED` virtual-cred adaptation.

pub mod bpf_keyring;
pub mod manager_ipc;
pub mod memfd_seals;
pub mod namespaces;
pub mod overlay;
pub mod quiet_poll;
pub mod unix_compat;
pub mod vcred;

pub use hypercage_sys::{
    fs, host_euid_egid, host_nofile_limits, raise_nofile_limit, unix_get_peercred,
};
pub use bpf_keyring::{
    BpfMapInfo, BpfMapType, BpfSubsystem, KeyringSubsystem, BPF_FS_MAGIC, BPF_MAP_CREATE,
    BPF_MAP_DELETE_BATCH, BPF_MAP_DELETE_ELEM, BPF_MAP_GET_NEXT_KEY, BPF_MAP_LOOKUP_BATCH,
    BPF_MAP_LOOKUP_ELEM, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_RINGBUF,
    BPF_MAP_UPDATE_BATCH, BPF_MAP_UPDATE_ELEM, BPF_OBJ_GET, BPF_OBJ_GET_INFO_BY_FD, BPF_OBJ_PIN,
    BPF_PROG_ATTACH, BPF_PROG_DETACH, BPF_PROG_LOAD, BPF_PROG_TEST_RUN, KEYCTL_CAPABILITIES,
    KEYCTL_CHOWN, KEYCTL_CLEAR, KEYCTL_DESCRIBE, KEYCTL_DH_COMPUTE, KEYCTL_GET_KEYRING_ID,
    KEYCTL_GET_SECURITY,
    KEYCTL_INVALIDATE, KEYCTL_JOIN_SESSION_KEYRING, KEYCTL_LINK, KEYCTL_MOVE, KEYCTL_READ,
    KEYCTL_RESTRICT_KEYRING, KEYCTL_REVOKE, KEYCTL_SEARCH, KEYCTL_SESSION_TO_PARENT,
    KEYCTL_SETPERM, KEYCTL_SET_REQKEY_KEYRING, KEYCTL_SET_TIMEOUT, KEYCTL_UNLINK, KEYCTL_UPDATE,
    KEY_SPEC_PROCESS_KEYRING, KEY_SPEC_SESSION_KEYRING, KEY_SPEC_THREAD_KEYRING,
    KEY_SPEC_USER_KEYRING, KEY_SPEC_USER_SESSION_KEYRING,
};
pub use manager_ipc::{
    recv_frame, recv_frame_with_max_fds, send_frame, verify_peer_uid, Decoder, Encoder,
    ManagerClient, VfsDirEntry,
    VfsEntryKind, VfsStat, MAX_FDS_PER_MSG, MAX_FRAME_LEN, MAX_LIST_BINDS, OP_CGROUP_MKDIR, OP_CGROUP_READ,
    OP_CGROUP_READDIR,
    OP_CGROUP_RMDIR, OP_CGROUP_STAT, OP_CGROUP_WATCH, OP_CGROUP_WRITE, OP_EXEC, OP_EXIT,
    OP_GET_PEER_CRED, OP_GET_SUBREAPER, OP_LIST_BINDS, OP_MOUNT, OP_PING, OP_PROC_READ,
    OP_PROC_READDIR, OP_PROC_READLINK, OP_PROC_WRITE, OP_REGISTER, OP_RESOLVE_PID, OP_SET_CRED,
    OP_SETHOSTNAME, OP_SET_SUBREAPER, OP_UMOUNT, OP_UNSHARE, OP_WAIT_CHILD,
};
pub use memfd_seals::{
    MemfdSealState, F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE,
};
pub use namespaces::{
    NamespaceKind, NamespaceSet, NetnsRegistry, ProcPidNamespaceMap, NSFS_MAGIC,
};
pub use overlay::{OverlayFs, OverlayMountOptions, OverlayNodeMeta};
pub use quiet_poll::{is_proc_mounts_poll_path, QuietWaitPipe};
pub use unix_compat::{
    AbstractUnixMapper, NotifySocketCreds, PeerCredAdapter, SeqpacketFramer, SeqpacketPacket,
};
pub use vcred::{
    VcredXattrStore, VirtualCreds, VirtualOwnership, XATTR_HL_OWNER, XATTR_HL_RDEV,
};
