//! Pure-safe (`#![forbid(unsafe_code)]`) cross-process fork snapshot serializer,
//! child waiter state, and `--fork-child <fd>` bootstrap runner for Apple Silicon
//! `Hypervisor.framework` (`HvfVm`).
//!
//! Because macOS `Hypervisor.framework` allows one `hv_vm_create()` per host process
//! and forbids inheriting a live VM across raw `fork()`, `hl-rust` spawns a fresh
//! `hl-rust --fork-child <sock_fd>` process via `posix_spawn_fork_child` and transfers
//! a sparse guest RAM + VMA snapshot memfd, status notification socket, and live OS
//! pipe/file descriptors over `SCM_RIGHTS`.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hypercage_abi::errno::{self, ECHILD, EFAULT, EINVAL, EIO, ENOSYS, EPERM, ESRCH};
use hypercage_abi::hypervisor::{Aarch64Regs, Arch, HypervisorVcpu, VcpuRegs};
use hypercage_abi::memory::{GuestMemory, PagePerms, SharedGuestMemory};
use hypercage_host_security::{HostPrivilegeRatchet, SeatbeltPolicy};
use hypercage_abi::structs::{GuestRegs, LinuxSigAction, LinuxSigInfo};
use hypercage_abi::syscall::{
    CLD_CONTINUED, CLD_DUMPED, CLD_EXITED, CLD_KILLED, CLD_STOPPED, FUTEX_BITSET_MATCH_ANY,
    PTRACE_ATTACH, PTRACE_CONT, PTRACE_DETACH, PTRACE_GETEVENTMSG, PTRACE_GETFPREGS,
    PTRACE_GETREGS, PTRACE_GETREGSET, PTRACE_GETSIGINFO, PTRACE_INTERRUPT, PTRACE_KILL,
    PTRACE_LISTEN, PTRACE_PEEKDATA, PTRACE_PEEKTEXT, PTRACE_PEEKUSER, PTRACE_POKEDATA,
    PTRACE_POKETEXT, PTRACE_POKEUSER, PTRACE_SEIZE, PTRACE_SETFPREGS, PTRACE_SETOPTIONS,
    PTRACE_SETREGS, PTRACE_SETREGSET, PTRACE_SETSIGINFO, PTRACE_SINGLESTEP, PTRACE_SYSCALL, P_ALL,
    P_PGID, P_PID, P_PIDFD, RLIMIT_CORE, SIGCHLD, SIGCONT, SIGKILL, SIGSTOP, SIGTRAP, SI_USER,
    WCONTINUED, WEXITED, WNOHANG, WNOWAIT, WSTOPPED, WUNTRACED,
};
use hypercage_abi::HostFileLockBackend;
use hypercage_hvf::{DarwinUserX86Vm, HvfConfig, HvfVcpuKicker, HvfVm};
use hypercage_kernel::{
    EventBus, ForkBindMount, ForkFdKind, ForkFdSpec, ForkRequest, ForkTmpfsEntry, ForkTmpfsMount,
    FutexTable, GuestKernel, IdMapExtent, InitialMapping, KernelConfig, KillRequest, LoadedImage,
    PendingSignal, ProcWritableKind, ProcessControlHooks, SetgroupsState, SignalState, StdioMode,
    UserNsState, VirtNetContext, Wait4Request, WaitIdRequest,
};
use hypercage_kvm::process::LinuxHostFileLockBackend;
use hypercage_sys::{
    kill_host_process, posix_spawn_fork_child, recv_fork_bootstrap, send_fork_bootstrap,
    waitpid_status_nonblocking, ForkBootstrapHeader,
};

use crate::backend::{
    populate_vcpu_vvar, run_darwin_x86_loop_internal, run_hvf_aarch64_loop_internal,
};
use crate::{SandboxConfig, SandboxError};

const SNAP_MAGIC: [u8; 4] = *b"HVFS";
const PAGE_SIZE: u64 = 4096;

/// 16-byte framed control message tags exchanged over the bidirectional parent<->child
/// `UnixStream` socket (pure-safe cross-process Linux signal, pgid, futex, and exit IPC).
const CTRL_EXIT: u32 = 0;
const CTRL_SIGNAL: u32 = 1;
const CTRL_PGID: u32 = 2;
const CTRL_FUTEX_WAKE: u32 = 3;
const CTRL_FUTEX_ACK: u32 = 4;
const CTRL_SIGNAL_PID: u32 = 5;
const CTRL_STOP: u32 = 6;
const CTRL_CONT: u32 = 7;
const CTRL_PID_MAP: u32 = 8;
const CTRL_FUTEX_REQUEUE_1: u32 = 9;
const CTRL_FUTEX_REQUEUE_2: u32 = 10;
const CTRL_FUTEX_REQUEUE_ACK: u32 = 11;
const CTRL_SIGNAL_ACK: u32 = 12;
const CTRL_EXECED: u32 = 13;
const CTRL_STATE: u32 = 14;
const CTRL_INOTIFY: u32 = 15;
const CTRL_ADOPT_CHILD: u32 = 16;
const CTRL_ADOPT_EXIT: u32 = 17;
const CTRL_MOUNT_GEN: u32 = 18;
const CTRL_DESCENDANT: u32 = 19;
const CTRL_SHM_NATTCH: u32 = 20;
const CTRL_EXEC_PATH: u32 = 21;
const CTRL_WRITABLE_OPEN: u32 = 22;
const CTRL_PTRACE_TRACEME: u32 = 23;
const CTRL_PTRACE_ATTACH: u32 = 24;
const CTRL_PTRACE_CONT: u32 = 25;
const CTRL_PTRACE_DETACH: u32 = 26;
const CTRL_PTRACE_OP: u32 = 27;
const CTRL_PTRACE_REPLY: u32 = 28;
const CTRL_PIPE_WRITE: u32 = 29;
const CTRL_EPOLL_CLAIM: u32 = 30;
const CTRL_EPOLL_CLAIM_REPLY: u32 = 31;
const CTRL_CHILD_USERNS: u32 = 32;

fn sigchld_si_code_from_wstatus(wstatus: i32) -> i32 {
    if (wstatus & 0x7F) == 0 {
        CLD_EXITED
    } else if (wstatus & 0x80) != 0 {
        CLD_DUMPED
    } else {
        CLD_KILLED
    }
}

fn guest_regs_to_linux_user_regs(r: &GuestRegs, fs_base: u64) -> [u8; 216] {
    let words: [u64; 27] = [
        r.r15, r.r14, r.r13, r.r12, r.rbp, r.rbx, r.r11, r.r10, r.r9, r.r8, r.rax, r.rcx, r.rdx,
        r.rsi, r.rdi, r.rax, // orig_rax
        r.rip, 0x33,  // cs
        r.rflags, r.rsp, 0x2b, // ss
        fs_base, 0, // gs_base
        0, 0, 0, 0, // ds, es, fs, gs
    ];
    let mut out = [0u8; 216];
    for (i, w) in words.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn apply_linux_user_regs(dst: &mut GuestRegs, raw: &[u8]) {
    if raw.len() < 216 {
        return;
    }
    let w = |idx: usize| -> u64 {
        u64::from_le_bytes(raw[idx * 8..(idx + 1) * 8].try_into().unwrap())
    };
    dst.r15 = w(0);
    dst.r14 = w(1);
    dst.r13 = w(2);
    dst.r12 = w(3);
    dst.rbp = w(4);
    dst.rbx = w(5);
    dst.r11 = w(6);
    dst.r10 = w(7);
    dst.r9 = w(8);
    dst.r8 = w(9);
    dst.rax = w(10);
    dst.rcx = w(11);
    dst.rdx = w(12);
    dst.rsi = w(13);
    dst.rdi = w(14);
    dst.rip = w(16);
    dst.rflags = (w(18) & 0x0003_F7FF) | 0x202;
    dst.rsp = w(19);
}

fn encode_ctrl(tag: u32, a: u32, b: u32, c: u32) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0..4].copy_from_slice(&tag.to_le_bytes());
    buf[4..8].copy_from_slice(&a.to_le_bytes());
    buf[8..12].copy_from_slice(&b.to_le_bytes());
    buf[12..16].copy_from_slice(&c.to_le_bytes());
    buf
}

fn decode_ctrl(buf: &[u8; 16]) -> (u32, u32, u32, u32) {
    (
        u32::from_le_bytes(buf[0..4].try_into().unwrap()),
        u32::from_le_bytes(buf[4..8].try_into().unwrap()),
        u32::from_le_bytes(buf[8..12].try_into().unwrap()),
        u32::from_le_bytes(buf[12..16].try_into().unwrap()),
    )
}

/// Wake a local shared futex waiter, retrying briefly (up to 25 ms) when 0 waiters are
/// found immediately so cross-process `futex_wake` does not race with a peer entering
/// `futex_wait` right after `fork()`.
fn wake_local_futex_with_grace(futex: &FutexTable, uaddr: u64, count: u32) -> u32 {
    let n = futex.wake(uaddr, count, FUTEX_BITSET_MATCH_ANY);
    if n > 0 {
        return n as u32;
    }
    let deadline = Instant::now() + Duration::from_millis(25);
    while Instant::now() < deadline && !futex.is_exiting() {
        std::thread::sleep(Duration::from_millis(1));
        let retry = futex.wake(uaddr, count, FUTEX_BITSET_MATCH_ANY);
        if retry > 0 {
            return retry as u32;
        }
    }
    0
}

/// Local runtime handles for delivering incoming cross-process signals, pgid updates,
/// and shared futex wakes into the current HVF process.
pub struct HvfLocalRuntime {
    pub pid: u32,
    pub ppid: Arc<AtomicU32>,
    pub subreaper_pid: u32,
    pub uid: u32,
    pub pgid: Arc<AtomicU32>,
    pub signals: Arc<SignalState>,
    pub event_bus: Arc<EventBus>,
    pub futex: Arc<FutexTable>,
    pub kicker: HvfVcpuKicker,
    pub lock_backend: Option<Arc<dyn HostFileLockBackend>>,
    pub fs: Option<hypercage_kernel::JailedFs>,
    pub child_wstatus: Option<Arc<Mutex<std::collections::BTreeMap<i32, i32>>>>,
    pub sysvipc: Option<Arc<hypercage_kernel::sysvipc::SysvIpcState>>,
}

impl HvfLocalRuntime {
    pub fn queue_incoming_signal(&self, signum: u32, sender_pid: i32) {
        self.queue_incoming_signal_with_code(signum, sender_pid, SI_USER);
    }

    pub fn queue_incoming_signal_with_code(&self, signum: u32, sender_pid: i32, si_code: i32) {
        if signum == 0 || signum > 64 {
            return;
        }
        let _ = self.signals.queue_to_process(PendingSignal {
            signum,
            si_code,
            si_pid: sender_pid,
            si_uid: self.uid,
            si_value: None,
            si_sigsys: None,
        });
        self.event_bus.notify();
        self.futex.notify_signals();
        self.kicker.kick();
    }
}

/// Bidirectional parent-control socket link held by a `--fork-child` HVF process.
pub struct ParentCtrlLink {
    tx: Mutex<UnixStream>,
    futex_ack: (Mutex<Option<u32>>, Condvar),
    requeue_ack: (Mutex<Option<(u32, u32)>>, Condvar),
    signal_ack: (Mutex<Option<u32>>, Condvar),
    epoll_claim_ack: (Mutex<Option<u32>>, Condvar),
    stopped_regs: Mutex<Option<(GuestRegs, u64, u32, bool)>>, // (regs, fs_base, stop_sig, modified)
    shared_mem: Mutex<Option<Arc<dyn SharedGuestMemory>>>,
    debug_regs: Mutex<[u64; 8]>,
}

impl ParentCtrlLink {
    pub fn start(
        status_file: File,
        runtime: Arc<HvfLocalRuntime>,
        children: Arc<HvfChildrenState>,
    ) -> Option<Arc<Self>> {
        Self::start_with_ancestor(status_file, None, runtime, children)
    }

    pub fn start_with_ancestor(
        status_file: File,
        ancestor_file: Option<File>,
        runtime: Arc<HvfLocalRuntime>,
        children: Arc<HvfChildrenState>,
    ) -> Option<Arc<Self>> {
        let trace = std::env::var_os("HYPERCAGE_TRACE_SYSCALLS").is_some();
        let raw_fd = status_file.as_raw_fd();
        let sock = UnixStream::from(OwnedFd::from(status_file));
        if trace {
            let local = sock.local_addr().ok();
            let peer = sock.peer_addr().ok();
            eprintln!("[ctrl pid={}] ParentCtrlLink::start fd={raw_fd} local={local:?} peer={peer:?}", runtime.pid);
        }
        let write_half = match sock.try_clone() {
            Ok(s) => s,
            Err(e) => {
                if trace {
                    eprintln!("[ctrl pid={}] ParentCtrlLink try_clone failed: {e}", runtime.pid);
                }
                return None;
            }
        };
        let link = Arc::new(Self {
            tx: Mutex::new(write_half),
            futex_ack: (Mutex::new(None), Condvar::new()),
            requeue_ack: (Mutex::new(None), Condvar::new()),
            signal_ack: (Mutex::new(None), Condvar::new()),
            epoll_claim_ack: (Mutex::new(None), Condvar::new()),
            stopped_regs: Mutex::new(None),
            shared_mem: Mutex::new(None),
            debug_regs: Mutex::new([0u64; 8]),
        });
        let link_reader = Arc::clone(&link);
        let mut read_half = sock;
        let mut ancestor_opt = ancestor_file;
        let _ = std::thread::Builder::new()
            .name("hl-parent-ctrl".to_string())
            .spawn(move || {
                let mut buf = [0u8; 16];
                loop {
                    match read_half.read_exact(&mut buf) {
                        Ok(()) => {}
                        Err(e) => {
                            if trace {
                                eprintln!(
                                    "[ctrl pid={}] hl-parent-ctrl read_exact ended: {e}",
                                    runtime.pid
                                );
                            }
                            if runtime.subreaper_pid != 0 {
                                runtime.ppid.store(runtime.subreaper_pid, Ordering::Release);
                            }
                            if let Some(anc_file) = ancestor_opt.take() {
                                let anc_sock = UnixStream::from(OwnedFd::from(anc_file));
                                if let Ok(anc_tx) = anc_sock.try_clone() {
                                    if let Ok(mut tx_g) = link_reader.tx.lock() {
                                        *tx_g = anc_tx;
                                    }
                                    read_half = anc_sock;
                                    continue;
                                }
                            }
                            break;
                        }
                    }
                    let (tag, a, b, c) = decode_ctrl(&buf);
                    if trace {
                        eprintln!(
                            "[ctrl pid={}] recv from parent tag={tag} a={a:#x} b={b:#x} c={c:#x}",
                            runtime.pid
                        );
                    }
                    match tag {
                        CTRL_SIGNAL => {
                            let signum = a;
                            let sender_pid = b as i32;
                            let target_pgid = c;
                            if target_pgid == 0 || runtime.pgid.load(Ordering::Acquire) == target_pgid {
                                runtime.queue_incoming_signal(signum, sender_pid);
                            }
                            if target_pgid != 0 {
                                let _ = children.kill_pgid(target_pgid, signum as i32, sender_pid);
                            }
                            children.notify_waiters();
                        }
                        CTRL_SIGNAL_PID => {
                            let signum = a;
                            let sender_pid = b as i32;
                            let target_pid = c as i32;
                            let found = if runtime.pid as i32 == target_pid {
                                if signum != 0 {
                                    runtime.queue_incoming_signal(signum, sender_pid);
                                    children.notify_waiters();
                                }
                                1u32
                            } else if children
                                .kill_child(target_pid, signum as i32, sender_pid)
                                .is_ok()
                            {
                                1u32
                            } else {
                                0u32
                            };
                            link_reader.send_raw(CTRL_SIGNAL_ACK, found, 0, 0);
                        }
                        CTRL_SIGNAL_ACK => {
                            let (lock, cv) = &link_reader.signal_ack;
                            if let Ok(mut g) = lock.lock() {
                                *g = Some(a);
                                cv.notify_all();
                            }
                        }
                        CTRL_PGID => {
                            runtime.pgid.store(a, Ordering::Release);
                        }
                        CTRL_FUTEX_WAKE => {
                            let va = u64::from(a) | (u64::from(b) << 32);
                            let mut woken = runtime
                                .futex
                                .wake(va, c, FUTEX_BITSET_MATCH_ANY)
                                .max(0) as u32;
                            if woken < c {
                                woken = woken.saturating_add(
                                    children.broadcast_futex_wake_except(va, c - woken, None),
                                );
                            }
                            link_reader.send_raw(CTRL_FUTEX_ACK, woken, 0, 0);
                        }
                        CTRL_FUTEX_ACK => {
                            let (lock, cv) = &link_reader.futex_ack;
                            if let Ok(mut g) = lock.lock() {
                                *g = Some(a);
                                cv.notify_all();
                            }
                        }
                        CTRL_FUTEX_REQUEUE_1 => {
                            let uaddr = u64::from(a) | (u64::from(b) << 32);
                            let nr_wake = c;
                            let mut buf2 = [0u8; 16];
                            if read_half.read_exact(&mut buf2).is_ok() {
                                let (tag2, a2, b2, c2) = decode_ctrl(&buf2);
                                if tag2 == CTRL_FUTEX_REQUEUE_2 {
                                    let uaddr2 = u64::from(a2) | (u64::from(b2) << 32);
                                    let nr_req = c2;
                                    let (mut w, mut r) =
                                        runtime.futex.requeue_counts(uaddr, uaddr2, nr_wake, nr_req);
                                    if w < nr_wake || r < nr_req {
                                        let (cw, cr) = children.broadcast_futex_requeue_except(
                                            uaddr,
                                            uaddr2,
                                            nr_wake.saturating_sub(w),
                                            nr_req.saturating_sub(r),
                                            None,
                                        );
                                        w = w.saturating_add(cw);
                                        r = r.saturating_add(cr);
                                    }
                                    link_reader.send_raw(CTRL_FUTEX_REQUEUE_ACK, w, r, 0);
                                }
                            }
                        }
                        CTRL_FUTEX_REQUEUE_ACK => {
                            let (lock, cv) = &link_reader.requeue_ack;
                            if let Ok(mut g) = lock.lock() {
                                *g = Some((a, b));
                                cv.notify_all();
                            }
                        }
                        CTRL_PID_MAP => {
                            if let Some(ref lb) = runtime.lock_backend {
                                lb.register_pid_mapping(a as i32, b as i32);
                            }
                            children.broadcast_pid_map(a as i32, b as i32);
                        }
                        CTRL_PTRACE_ATTACH => {
                            runtime.signals.set_ptrace_traced(true);
                            if a != 0 {
                                runtime.queue_incoming_signal(SIGSTOP, b as i32);
                            }
                            children.notify_waiters();
                        }
                        CTRL_PTRACE_CONT => {
                            runtime.signals.ptrace_continue(a);
                            runtime.kicker.kick();
                            children.notify_waiters();
                        }
                        CTRL_PTRACE_DETACH => {
                            runtime.signals.set_ptrace_traced(false);
                            if a != 0 {
                                runtime.queue_incoming_signal(a, b as i32);
                            }
                            runtime.kicker.kick();
                            children.notify_waiters();
                        }
                        CTRL_PTRACE_OP => {
                            let req = u64::from(a);
                            let len = b as usize;
                            let is_write = c != 0;
                            let mut addr_buf = [0u8; 8];
                            if read_half.read_exact(&mut addr_buf).is_err() {
                                break;
                            }
                            let addr = u64::from_le_bytes(addr_buf);
                            let mut payload = vec![0u8; if is_write { len.min(4096) } else { 0 }];
                            if !payload.is_empty() && read_half.read_exact(&mut payload).is_err() {
                                break;
                            }
                            let reply: Result<Vec<u8>, i32> = link_reader
                                .handle_local_ptrace_op(req, addr, len, is_write, &payload);
                            if let Ok(mut tx) = link_reader.tx.lock() {
                                match reply {
                                    Ok(bytes) => {
                                        let hdr = encode_ctrl(
                                            CTRL_PTRACE_REPLY,
                                            0,
                                            bytes.len() as u32,
                                            0,
                                        );
                                        let _ = tx.write_all(&hdr);
                                        if !bytes.is_empty() {
                                            let _ = tx.write_all(&bytes);
                                        }
                                    }
                                    Err(err) => {
                                        let hdr = encode_ctrl(CTRL_PTRACE_REPLY, err as u32, 0, 0);
                                        let _ = tx.write_all(&hdr);
                                    }
                                }
                            }
                        }
                        CTRL_EPOLL_CLAIM_REPLY => {
                            let (lock, cv) = &link_reader.epoll_claim_ack;
                            if let Ok(mut g) = lock.lock() {
                                *g = Some(a);
                                cv.notify_all();
                            }
                        }
                        CTRL_CHILD_USERNS => {
                            let kind_code = a as u8;
                            let len = (b as usize).min(4096);
                            let mut payload = vec![0u8; len];
                            if !payload.is_empty() && read_half.read_exact(&mut payload).is_err() {
                                break;
                            }
                            if let Some(ref fs) = runtime.fs {
                                fs.apply_forwarded_userns_write(kind_code, &payload);
                            }
                        }
                        _ => {}
                    }
                }
            });
        Some(link)
    }

    fn send_raw(&self, tag: u32, a: u32, b: u32, c: u32) {
        if let Ok(mut f) = self.tx.lock() {
            let _ = f.write_all(&encode_ctrl(tag, a, b, c));
        }
    }

    pub fn send_pipe_write(&self, pipe_ino: u64) {
        self.send_raw(
            CTRL_PIPE_WRITE,
            pipe_ino as u32,
            (pipe_ino >> 32) as u32,
            0,
        );
    }

    pub fn send_epoll_claim(&self, pipe_ino: u64) -> Option<bool> {
        let (lock, cv) = &self.epoll_claim_ack;
        if let Ok(mut g) = lock.lock() {
            *g = None;
        }
        self.send_raw(
            CTRL_EPOLL_CLAIM,
            pipe_ino as u32,
            (pipe_ino >> 32) as u32,
            0,
        );
        if let Ok(mut g) = lock.lock() {
            let deadline = Instant::now() + Duration::from_millis(80);
            while g.is_none() {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (ng, _) = cv.wait_timeout(g, deadline - now).unwrap();
                g = ng;
            }
            return g.take().map(|v| v != 0);
        }
        None
    }

    pub fn send_signal(&self, signum: u32, sender_pid: i32, target_pgid: u32) {
        self.send_raw(CTRL_SIGNAL, signum, sender_pid as u32, target_pgid);
    }

    pub fn send_signal_to_pid(&self, signum: u32, sender_pid: i32, target_pid: i32) -> bool {
        let (lock, cv) = &self.signal_ack;
        if let Ok(mut g) = lock.lock() {
            *g = None;
        }
        self.send_raw(CTRL_SIGNAL_PID, signum, sender_pid as u32, target_pid as u32);
        if let Ok(mut g) = lock.lock() {
            let deadline = Instant::now() + Duration::from_millis(80);
            while g.is_none() {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (ng, _) = cv.wait_timeout(g, deadline - now).unwrap();
                g = ng;
            }
            return g.take().unwrap_or(0) != 0;
        }
        false
    }

    pub fn send_execed(&self) {
        self.send_raw(CTRL_EXECED, 0, 0, 0);
    }

    pub fn send_proc_state(&self, state: char) {
        self.send_raw(CTRL_STATE, state as u32, 0, 0);
    }

    pub fn send_futex_requeue(
        &self,
        uaddr: u64,
        uaddr2: u64,
        nr_wake: u32,
        nr_requeue: u32,
    ) -> (u32, u32) {
        let (lock, cv) = &self.requeue_ack;
        if let Ok(mut g) = lock.lock() {
            *g = None;
        }
        if let Ok(mut f) = self.tx.lock() {
            let _ = f.write_all(&encode_ctrl(
                CTRL_FUTEX_REQUEUE_1,
                uaddr as u32,
                (uaddr >> 32) as u32,
                nr_wake,
            ));
            let _ = f.write_all(&encode_ctrl(
                CTRL_FUTEX_REQUEUE_2,
                uaddr2 as u32,
                (uaddr2 >> 32) as u32,
                nr_requeue,
            ));
        }
        if let Ok(mut g) = lock.lock() {
            let deadline = Instant::now() + Duration::from_millis(80);
            while g.is_none() {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (ng, _) = cv.wait_timeout(g, deadline - now).unwrap();
                g = ng;
            }
            return g.take().unwrap_or((0, 0));
        }
        (0, 0)
    }

    pub fn send_pgid(&self, new_pgid: u32) {
        self.send_raw(CTRL_PGID, new_pgid, 0, 0);
    }

    pub fn send_futex_wake(&self, uaddr: u64, count: u32) -> u32 {
        let (lock, cv) = &self.futex_ack;
        if let Ok(mut g) = lock.lock() {
            *g = None;
        }
        self.send_raw(
            CTRL_FUTEX_WAKE,
            uaddr as u32,
            (uaddr >> 32) as u32,
            count,
        );
        if let Ok(mut g) = lock.lock() {
            let deadline = Instant::now() + Duration::from_millis(60);
            while g.is_none() {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (ng, _) = cv.wait_timeout(g, deadline - now).unwrap();
                g = ng;
            }
            return g.take().unwrap_or(0);
        }
        0
    }

    pub fn send_exit(&self, gpid: i32, wstatus: i32) {
        self.send_raw(CTRL_EXIT, gpid as u32, wstatus as u32, 0);
    }

    pub fn send_stop(&self, gpid: i32, stop_sig: u32) {
        self.send_raw(CTRL_STOP, gpid as u32, stop_sig, 0);
    }

    pub fn send_cont(&self, gpid: i32, cont_sig: u32) {
        self.send_raw(CTRL_CONT, gpid as u32, cont_sig, 0);
    }

    pub fn send_inotify(&self, vpath: &str, mask: u32, cookie: u32) {
        let bytes = vpath.as_bytes();
        if bytes.len() > 4096 {
            return;
        }
        if let Ok(mut tx) = self.tx.lock() {
            let hdr = encode_ctrl(CTRL_INOTIFY, mask, cookie, bytes.len() as u32);
            let _ = tx.write_all(&hdr);
            if !bytes.is_empty() {
                let _ = tx.write_all(bytes);
            }
        }
    }

    pub fn send_adopt_child(&self, child_pid: i32, child_pgid: u32) {
        self.send_raw(CTRL_ADOPT_CHILD, child_pid as u32, child_pgid, 0);
    }

    pub fn send_mount_gen(&self) {
        self.send_raw(CTRL_MOUNT_GEN, 0, 0, 0);
    }

    pub fn send_descendant(&self, host_pid: i32, guest_pid: i32, pgid: u32) {
        self.send_raw(CTRL_DESCENDANT, host_pid as u32, guest_pid as u32, pgid);
    }

    pub fn send_shm_nattch(&self, shmid: i32, delta: i32, pid: i32) {
        self.send_raw(CTRL_SHM_NATTCH, shmid as u32, delta as u32, pid as u32);
    }

    pub fn send_exec_path(&self, path_hash: u64) {
        self.send_raw(
            CTRL_EXEC_PATH,
            path_hash as u32,
            (path_hash >> 32) as u32,
            0,
        );
    }

    pub fn send_writable_open(&self, path_hash: u64, delta: i32) {
        self.send_raw(
            CTRL_WRITABLE_OPEN,
            path_hash as u32,
            (path_hash >> 32) as u32,
            if delta > 0 { 1 } else { 0 },
        );
    }

    pub fn send_ptrace_traceme(&self) {
        self.send_raw(CTRL_PTRACE_TRACEME, 0, 0, 0);
    }

    pub fn set_shared_mem(&self, mem: Option<Arc<dyn SharedGuestMemory>>) {
        *self.shared_mem.lock().unwrap() = mem;
    }

    pub fn set_stopped_regs(&self, state: Option<(GuestRegs, u64, u32)>) {
        let mut g = self.stopped_regs.lock().unwrap();
        *g = state.map(|(r, fsb, sig)| (r, fsb, sig, false));
    }

    pub fn take_modified_stopped_regs(&self) -> Option<GuestRegs> {
        let mut g = self.stopped_regs.lock().unwrap();
        let out = match *g {
            Some((r, _, _, true)) => Some(r),
            _ => None,
        };
        *g = None;
        out
    }

    fn handle_local_ptrace_op(
        &self,
        req: u64,
        addr: u64,
        len: usize,
        is_write: bool,
        payload: &[u8],
    ) -> Result<Vec<u8>, i32> {
        match req {
            PTRACE_PEEKTEXT | PTRACE_PEEKDATA => {
                let guard = self.shared_mem.lock().unwrap();
                let mem = guard.as_ref().ok_or(EIO)?;
                let mut out = vec![0u8; 8];
                mem.read_bytes(addr, &mut out).map_err(|_| EIO)?;
                Ok(out)
            }
            PTRACE_POKETEXT | PTRACE_POKEDATA => {
                let guard = self.shared_mem.lock().unwrap();
                let mem = guard.as_ref().ok_or(EIO)?;
                if payload.len() < 8 {
                    return Err(EIO);
                }
                mem.write_bytes(addr, &payload[..8])
                    .map_err(|_| EIO)?;
                Ok(Vec::new())
            }
            PTRACE_GETREGS => {
                let g = self.stopped_regs.lock().unwrap();
                let (regs, fsb, _, _) = g.ok_or(ESRCH)?;
                Ok(guest_regs_to_linux_user_regs(&regs, fsb).to_vec())
            }
            PTRACE_SETREGS => {
                let mut g = self.stopped_regs.lock().unwrap();
                let Some((ref mut regs, _, _, ref mut modified)) = *g else {
                    return Err(ESRCH);
                };
                apply_linux_user_regs(regs, payload);
                *modified = true;
                Ok(Vec::new())
            }
            PTRACE_GETFPREGS => Ok(vec![0u8; len.min(512)]),
            PTRACE_SETFPREGS => Ok(Vec::new()),
            PTRACE_GETREGSET => {
                // NT_PRSTATUS = 1, NT_PRFPREG = 2, NT_X86_XSTATE = 0x202
                if addr == 1 {
                    let g = self.stopped_regs.lock().unwrap();
                    let (regs, fsb, _, _) = g.ok_or(ESRCH)?;
                    let raw = guest_regs_to_linux_user_regs(&regs, fsb);
                    let take = raw.len().min(len);
                    Ok(raw[..take].to_vec())
                } else if addr == 2 || addr == 0x202 {
                    Ok(vec![0u8; len.min(2688)])
                } else {
                    Err(EINVAL)
                }
            }
            PTRACE_SETREGSET => {
                if addr == 1 {
                    let mut g = self.stopped_regs.lock().unwrap();
                    let Some((ref mut regs, _, _, ref mut modified)) = *g else {
                        return Err(ESRCH);
                    };
                    apply_linux_user_regs(regs, payload);
                    *modified = true;
                    Ok(Vec::new())
                } else if addr == 2 || addr == 0x202 {
                    Ok(Vec::new())
                } else {
                    Err(EINVAL)
                }
            }
            PTRACE_PEEKUSER => {
                // Linux struct user on x86_64: size 920 bytes, 8-byte aligned.
                if (addr & 7) != 0 || addr >= 920 {
                    return Err(EIO);
                }
                if addr < 216 {
                    let g = self.stopped_regs.lock().unwrap();
                    let (regs, fsb, _, _) = g.ok_or(ESRCH)?;
                    let raw = guest_regs_to_linux_user_regs(&regs, fsb);
                    let off = addr as usize;
                    return Ok(raw[off..off + 8].to_vec());
                }
                if (848..912).contains(&addr) {
                    let idx = ((addr - 848) / 8) as usize;
                    let val = self.debug_regs.lock().unwrap()[idx];
                    return Ok(val.to_le_bytes().to_vec());
                }
                Ok(0u64.to_le_bytes().to_vec())
            }
            PTRACE_POKEUSER => {
                if !is_write || payload.len() < 8 || (addr & 7) != 0 || addr >= 920 {
                    return Err(EIO);
                }
                let val = u64::from_le_bytes(payload[..8].try_into().unwrap());
                if addr < 216 {
                    let mut g = self.stopped_regs.lock().unwrap();
                    let Some((ref mut regs, fsb, _, ref mut modified)) = *g else {
                        return Err(ESRCH);
                    };
                    let mut raw = guest_regs_to_linux_user_regs(regs, fsb);
                    let off = addr as usize;
                    raw[off..off + 8].copy_from_slice(&val.to_le_bytes());
                    apply_linux_user_regs(regs, &raw);
                    *modified = true;
                    return Ok(Vec::new());
                }
                if (848..912).contains(&addr) {
                    let idx = ((addr - 848) / 8) as usize;
                    // Reject kernel-space breakpoint addresses in DR0..DR3 (ptrace08!).
                    if idx < 4 && val >= 0x0000_7FFF_FFFF_F000 {
                        return Err(EINVAL);
                    }
                    if idx == 4 || idx == 5 {
                        return Err(EIO);
                    }
                    self.debug_regs.lock().unwrap()[idx] = val;
                    return Ok(Vec::new());
                }
                Err(EIO)
            }
            PTRACE_GETSIGINFO => {
                let g = self.stopped_regs.lock().unwrap();
                let (_, _, stop_sig, _) = g.ok_or(EINVAL)?;
                let si = LinuxSigInfo {
                    si_signo: stop_sig as i32,
                    si_errno: 0,
                    si_code: SI_USER,
                    si_pid: 0,
                    si_uid: 0,
                    si_status: 0,
                    si_addr: None,
                    si_value: None,
                    si_sigsys: None,
                };
                Ok(si.to_bytes().to_vec())
            }
            PTRACE_SETSIGINFO => Ok(Vec::new()),
            _ => Err(EIO),
        }
    }

    pub fn clone_tx(&self) -> Option<UnixStream> {
        self.tx.lock().ok().and_then(|s| s.try_clone().ok())
    }
}

/// VMM-side `ProcessControlHooks` bridging `setpgid`, `setsid`, and cross-process
/// shared `futex_wake` into `HvfChildrenState` and `ParentCtrlLink`.
pub struct HvfProcessHooks {
    pub self_pid: i32,
    pub local_pgid: Arc<AtomicU32>,
    pub local_ppid: Arc<AtomicU32>,
    pub children: Arc<HvfChildrenState>,
    pub parent_ctrl: Option<Arc<ParentCtrlLink>>,
}

impl ProcessControlHooks for HvfProcessHooks {
    fn on_setpgid(&self, target_pid: i32, new_pgid: u32) {
        if target_pid == self.self_pid {
            self.local_pgid.store(new_pgid, Ordering::Release);
            if let Some(ref p) = self.parent_ctrl {
                p.send_pgid(new_pgid);
            }
        } else {
            self.children.set_child_pgid(target_pid, new_pgid);
        }
    }

    fn on_shared_futex_wake(&self, uaddr: u64, count: u32, _bitset: u32) -> u32 {
        let mut woken = self.children.broadcast_futex_wake(uaddr, count);
        if woken < count {
            if let Some(ref p) = self.parent_ctrl {
                woken = woken.saturating_add(p.send_futex_wake(uaddr, count - woken));
            }
        }
        woken
    }

    fn on_shared_futex_requeue(
        &self,
        uaddr: u64,
        uaddr2: u64,
        nr_wake: u32,
        nr_requeue: u32,
    ) -> (u32, u32) {
        let (mut w, mut r) =
            self.children
                .broadcast_futex_requeue_except(uaddr, uaddr2, nr_wake, nr_requeue, None);
        if w < nr_wake || r < nr_requeue {
            if let Some(ref p) = self.parent_ctrl {
                let (pw, pr) = p.send_futex_requeue(
                    uaddr,
                    uaddr2,
                    nr_wake.saturating_sub(w),
                    nr_requeue.saturating_sub(r),
                );
                w = w.saturating_add(pw);
                r = r.saturating_add(pr);
            }
        }
        (w, r)
    }

    fn has_child_execed(&self, pid: i32) -> bool {
        self.children.has_child_execed(pid)
    }

    fn on_proc_state(&self, state: char) {
        if let Some(ref p) = self.parent_ctrl {
            p.send_proc_state(state);
        }
    }

    fn child_proc_state(&self, pid: i32) -> Option<char> {
        self.children.child_proc_state(pid)
    }

    fn on_inotify_event(&self, vpath: &str, mask: u32, cookie: u32) {
        if let Some(ref p) = self.parent_ctrl {
            p.send_inotify(vpath, mask, cookie);
        }
    }

    fn on_mount_change(&self) {
        if let Some(ref p) = self.parent_ctrl {
            p.send_mount_gen();
        }
    }

    fn has_child_pgid(&self, pgid: u32) -> bool {
        self.children.has_child_pgid(pgid)
    }

    fn on_shm_nattch_change(&self, shmid: i32, delta: i32) {
        if let Some(ref p) = self.parent_ctrl {
            p.send_shm_nattch(shmid, delta, 0);
        }
    }

    fn sync_shm_nattch(&self) {
        let _ = self.children.child_proc_state(-1);
    }

    fn on_exec_path(&self, path_hash: u64) {
        if let Some(ref p) = self.parent_ctrl {
            p.send_exec_path(path_hash);
        }
    }

    fn on_writable_file_open(&self, path_hash: u64, delta: i32) {
        if let Some(ref p) = self.parent_ctrl {
            p.send_writable_open(path_hash, delta);
        }
    }

    fn is_remote_exec_path(&self, path_hash: u64) -> bool {
        self.children.has_remote_exec_path(path_hash)
    }

    fn has_remote_writable_path(&self, path_hash: u64) -> bool {
        self.children.has_remote_writable_path(path_hash)
    }

    fn effective_ppid(&self) -> Option<u32> {
        Some(self.local_ppid.load(Ordering::Acquire))
    }

    fn effective_pgid(&self) -> Option<u32> {
        Some(self.local_pgid.load(Ordering::Acquire))
    }

    fn on_ptrace_traceme(&self) {
        if let Some(ref p) = self.parent_ctrl {
            p.send_ptrace_traceme();
        }
    }

    fn on_ptrace_child(
        &self,
        request: u64,
        pid: i32,
        addr: u64,
        data: u64,
    ) -> Result<i64, i32> {
        self.children.ptrace_child(request, pid, addr, data, self.self_pid)
    }

    fn on_ptrace_read(
        &self,
        request: u64,
        pid: i32,
        addr: u64,
        len: usize,
    ) -> Result<Vec<u8>, i32> {
        self.children.ptrace_read(request, pid, addr, len)
    }

    fn on_ptrace_write(
        &self,
        request: u64,
        pid: i32,
        addr: u64,
        bytes: &[u8],
    ) -> Result<(), i32> {
        self.children.ptrace_write(request, pid, addr, bytes)
    }

    fn on_async_io_signal(&self, owner_pid: i32, owner_type: i32, signum: u32) {
        if owner_type == 2 || owner_pid < 0 {
            let pgrp = owner_pid.unsigned_abs();
            let _ = self.children.kill_pgid(pgrp, signum as i32, self.self_pid);
            if let Some(ref p) = self.parent_ctrl {
                p.send_signal(signum, self.self_pid, pgrp);
            }
        } else if owner_pid > 0 {
            if self
                .children
                .kill_child(owner_pid, signum as i32, self.self_pid)
                .is_err()
            {
                if let Some(ref p) = self.parent_ctrl {
                    let _ = p.send_signal_to_pid(signum, self.self_pid, owner_pid);
                }
            }
        }
    }

    fn on_pipe_write(&self, pipe_ino: u64) {
        self.children.record_pipe_write(pipe_ino);
        if let Some(ref p) = self.parent_ctrl {
            p.send_pipe_write(pipe_ino);
        }
    }

    fn try_claim_epoll_exclusive(&self, pipe_ino: u64) -> Option<bool> {
        if let Some(ref p) = self.parent_ctrl {
            p.send_epoll_claim(pipe_ino)
        } else {
            Some(self.children.try_claim_epoll_exclusive(pipe_ino))
        }
    }

    fn on_child_userns_write(&self, pid: u32, kind: ProcWritableKind, data: &[u8]) {
        let kind_code: u8 = match kind {
            ProcWritableKind::PidSetgroups(_) => 1,
            ProcWritableKind::PidUidMap(_) => 2,
            ProcWritableKind::PidGidMap(_) => 3,
            _ => return,
        };
        self.children
            .forward_child_userns_write(pid as i32, kind_code, data);
    }
}

/// Container namespace, mount table, capability, and PID-namespace state
/// serialized across Darwin `posix_spawn("--fork-child")` so Podman / Nix
/// sandbox flows (`unshare(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET)`,
/// File-backed `MAP_SHARED` VMA descriptor transferred across Darwin `posix_spawn`
/// `fork()` so parent and child share the same underlying physical host pages
/// (e.g. `LTP_IPC_PATH`, Wayland SHM buffers, SQLite WAL `-shm`).
#[derive(Debug, Clone)]
pub struct ForkSharedVma {
    pub start: u64,
    pub len: u64,
    pub perms: PagePerms,
    pub file_offset: u64,
    pub writable: bool,
    pub host_path: String,
}

/// Serializable per-mount decentralized FUSE `DaemonSocket` descriptor propagated
/// across `HvfForkSnapshot` so forked / multi-process children directly dial the
/// daemon's `AF_UNIX` endpoint and receive passthrough FDs via `SCM_RIGHTS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkFuseDaemonMount {
    pub mountpoint: String,
    pub socket_path: String,
    pub flags: u32,
}

/// `mount(MS_BIND)`, `mount("tmpfs")`, `pivot_root`, `chroot`, `capset`) achieve
/// full parity with Linux KVM.
#[derive(Debug, Clone)]
pub struct HvfForkContainerState {
    pub parent_view_pid: u32,
    pub in_user_ns: bool,
    pub user_ns: UserNsState,
    pub cap_effective: u64,
    pub cap_permitted: u64,
    pub cap_inheritable: u64,
    pub cap_bounding: u64,
    pub guest_no_new_privs: bool,
    pub dumpable: u8,
    pub umask: u32,
    pub bind_mounts: Vec<ForkBindMount>,
    pub tmpfs_mounts: Vec<ForkTmpfsMount>,
    pub shared_vmas: Vec<ForkSharedVma>,
    pub timer_slack_ns: u64,
    pub remaining_timeout_ms: u64,
    pub rlim_core_cur: u64,
    pub rlim_core_max: u64,
    pub pipe_max_size: u64,
    pub nr_open: u64,
    pub subreaper_pid: u32,
    pub has_ancestor_ctrl: bool,
    pub virt_net_enabled: bool,
    pub virt_net_bridge_dir: String,
    pub sysvipc_blob: Vec<u8>,
    pub sysvipc_fd_count: u32,
    pub growsdown_vmas: Vec<u64>,
    pub tsc_mode: u32,
    pub has_fuse_broker: bool,
    pub allow_wayland: bool,
    pub ratchet_policy: Option<SeatbeltPolicy>,
    pub fuse_daemon_socket_dir: String,
    pub fuse_daemon_mounts: Vec<ForkFuseDaemonMount>,
}

impl Default for HvfForkContainerState {
    fn default() -> Self {
        Self {
            parent_view_pid: 0,
            in_user_ns: false,
            user_ns: UserNsState::default(),
            cap_effective: 0,
            cap_permitted: 0,
            cap_inheritable: 0,
            cap_bounding: (1u64 << (hypercage_abi::syscall::CAP_LAST_CAP + 1)) - 1,
            guest_no_new_privs: false,
            dumpable: 1,
            umask: 0o022,
            bind_mounts: Vec::new(),
            tmpfs_mounts: Vec::new(),
            shared_vmas: Vec::new(),
            timer_slack_ns: 50_000,
            remaining_timeout_ms: 0,
            rlim_core_cur: u64::MAX,
            rlim_core_max: u64::MAX,
            pipe_max_size: 1_048_576,
            nr_open: 1_048_576,
            subreaper_pid: 0,
            has_ancestor_ctrl: false,
            virt_net_enabled: false,
            virt_net_bridge_dir: String::new(),
            sysvipc_blob: Vec::new(),
            sysvipc_fd_count: 0,
            growsdown_vmas: Vec::new(),
            tsc_mode: 1,
            has_fuse_broker: false,
            allow_wayland: false,
            ratchet_policy: None,
            fuse_daemon_socket_dir: String::new(),
            fuse_daemon_mounts: Vec::new(),
        }
    }
}

/// Serializable process + memory snapshot written into the fork memfd.
pub struct HvfForkSnapshot {
    pub regs: Aarch64Regs,
    pub child_pid: u32,
    pub parent_pid: u32,
    pub parent_host_pid: i32,
    pub pgid: u32,
    pub sid: u32,
    pub uid: u32,
    pub gid: u32,
    pub ram_size: u64,
    pub brk_start: u64,
    pub brk_current: u64,
    pub mmap_top: u64,
    pub vdso_rt_sigreturn_addr: u64,
    pub vvar_addr: u64,
    pub child_tid_ptr: u64,
    pub set_child_tid: bool,
    pub clear_child_tid: bool,
    pub transparent_root: bool,
    pub root_writable: bool,
    pub allow_io_uring: bool,
    pub allow_container_bpf_keyring: bool,
    pub root_dir: String,
    pub cwd: String,
    pub exe_path: String,
    pub vmas: Vec<(u64, u64, PagePerms, bool)>,
    pub pages: Vec<(u64, u8, Vec<u8>)>,
    pub fds: Vec<ForkFdSpec>,
    pub sigactions: Vec<(u32, LinuxSigAction)>,
    pub x86_regs: Option<GuestRegs>,
    pub fs_base: u64,
    pub container: HvfForkContainerState,
}

fn perms_to_u8(p: PagePerms) -> u8 {
    let mut b = 0u8;
    if p.read {
        b |= 1;
    }
    if p.write {
        b |= 2;
    }
    if p.exec {
        b |= 4;
    }
    if p.user {
        b |= 8;
    }
    b
}

fn perms_from_u8(b: u8) -> PagePerms {
    PagePerms {
        read: (b & 1) != 0,
        write: (b & 2) != 0,
        exec: (b & 4) != 0,
        user: (b & 8) != 0,
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn read_u32(cur: &mut &[u8]) -> Result<u32, i32> {
    if cur.len() < 4 {
        return Err(EINVAL);
    }
    let v = u32::from_le_bytes(cur[..4].try_into().unwrap());
    *cur = &cur[4..];
    Ok(v)
}

fn read_u64(cur: &mut &[u8]) -> Result<u64, i32> {
    if cur.len() < 8 {
        return Err(EINVAL);
    }
    let v = u64::from_le_bytes(cur[..8].try_into().unwrap());
    *cur = &cur[8..];
    Ok(v)
}

fn read_u8(cur: &mut &[u8]) -> Result<u8, i32> {
    if cur.is_empty() {
        return Err(EINVAL);
    }
    let v = cur[0];
    *cur = &cur[1..];
    Ok(v)
}

fn read_str(cur: &mut &[u8]) -> Result<String, i32> {
    let len = read_u32(cur)? as usize;
    if cur.len() < len {
        return Err(EINVAL);
    }
    let s = std::str::from_utf8(&cur[..len]).map_err(|_| EINVAL)?.to_string();
    *cur = &cur[len..];
    Ok(s)
}

impl HvfForkSnapshot {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 * 1024);
        out.extend_from_slice(&SNAP_MAGIC);
        for &x in &self.regs.x {
            out.extend_from_slice(&x.to_le_bytes());
        }
        out.extend_from_slice(&self.regs.sp.to_le_bytes());
        out.extend_from_slice(&self.regs.pc.to_le_bytes());
        out.extend_from_slice(&self.regs.pstate.to_le_bytes());
        out.extend_from_slice(&self.regs.tpidr_el0.to_le_bytes());
        out.extend_from_slice(&self.child_pid.to_le_bytes());
        out.extend_from_slice(&self.parent_pid.to_le_bytes());
        out.extend_from_slice(&self.parent_host_pid.to_le_bytes());
        out.extend_from_slice(&self.pgid.to_le_bytes());
        out.extend_from_slice(&self.sid.to_le_bytes());
        out.extend_from_slice(&self.uid.to_le_bytes());
        out.extend_from_slice(&self.gid.to_le_bytes());
        out.extend_from_slice(&self.ram_size.to_le_bytes());
        out.extend_from_slice(&self.brk_start.to_le_bytes());
        out.extend_from_slice(&self.brk_current.to_le_bytes());
        out.extend_from_slice(&self.mmap_top.to_le_bytes());
        out.extend_from_slice(&self.vdso_rt_sigreturn_addr.to_le_bytes());
        out.extend_from_slice(&self.vvar_addr.to_le_bytes());
        out.extend_from_slice(&self.child_tid_ptr.to_le_bytes());
        let flags_byte = u8::from(self.set_child_tid)
            | (u8::from(self.clear_child_tid) << 1)
            | (u8::from(self.transparent_root) << 2)
            | (u8::from(self.root_writable) << 3)
            | (u8::from(self.allow_io_uring) << 4)
            | (u8::from(self.allow_container_bpf_keyring) << 5);
        out.push(flags_byte);
        write_str(&mut out, &self.root_dir);
        write_str(&mut out, &self.cwd);
        write_str(&mut out, &self.exe_path);

        out.extend_from_slice(&(self.vmas.len() as u32).to_le_bytes());
        for &(s, l, p, wof) in &self.vmas {
            out.extend_from_slice(&s.to_le_bytes());
            out.extend_from_slice(&l.to_le_bytes());
            out.push(perms_to_u8(p));
            out.push(u8::from(wof));
        }

        out.extend_from_slice(&(self.pages.len() as u32).to_le_bytes());
        for (va, pb, data) in &self.pages {
            out.extend_from_slice(&va.to_le_bytes());
            out.push(*pb);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
        }

        out.extend_from_slice(&(self.fds.len() as u32).to_le_bytes());
        for fd in &self.fds {
            out.extend_from_slice(&fd.guest_fd.to_le_bytes());
            out.push(fd.kind as u8);
            out.push(u8::from(fd.cloexec) | (u8::from(fd.writable) << 1));
            out.extend_from_slice(&fd.status_flags.to_le_bytes());
            out.extend_from_slice(&fd.scm_index.unwrap_or(u32::MAX).to_le_bytes());
            write_str(&mut out, &fd.vpath);
            write_str(&mut out, &fd.hpath);
        }

        out.extend_from_slice(&(self.sigactions.len() as u32).to_le_bytes());
        for &(sig, act) in &self.sigactions {
            out.extend_from_slice(&sig.to_le_bytes());
            out.extend_from_slice(&act.sa_handler.to_le_bytes());
            out.extend_from_slice(&act.sa_flags.to_le_bytes());
            out.extend_from_slice(&act.sa_restorer.to_le_bytes());
            out.extend_from_slice(&act.sa_mask.to_le_bytes());
        }
        if let Some(ref xr) = self.x86_regs {
            out.extend_from_slice(b"X86R");
            for &val in &[
                xr.rax, xr.rbx, xr.rcx, xr.rdx, xr.rsi, xr.rdi, xr.rsp, xr.rbp, xr.r8, xr.r9,
                xr.r10, xr.r11, xr.r12, xr.r13, xr.r14, xr.r15, xr.rip, xr.rflags, self.fs_base,
            ] {
                out.extend_from_slice(&val.to_le_bytes());
            }
        }
        // Container/namespace extension block (`CONT`).
        out.extend_from_slice(b"CONT");
        let c = &self.container;
        out.extend_from_slice(&c.parent_view_pid.to_le_bytes());
        out.push(
            u8::from(c.in_user_ns)
                | (u8::from(c.user_ns.active) << 1)
                | (u8::from(c.guest_no_new_privs) << 2)
                | (u8::from(c.user_ns.setgroups == SetgroupsState::Deny) << 3)
                | (u8::from(c.has_fuse_broker) << 4)
                | (u8::from(c.allow_wayland) << 5),
        );
        out.push(c.dumpable);
        out.extend_from_slice(&c.umask.to_le_bytes());
        for &v in &[
            c.user_ns.outer_uid,
            c.user_ns.outer_gid,
            c.user_ns.ruid,
            c.user_ns.euid,
            c.user_ns.suid,
            c.user_ns.fsuid,
            c.user_ns.rgid,
            c.user_ns.egid,
            c.user_ns.sgid,
            c.user_ns.fsgid,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for &cap in &[
            c.cap_effective,
            c.cap_permitted,
            c.cap_inheritable,
            c.cap_bounding,
        ] {
            out.extend_from_slice(&cap.to_le_bytes());
        }
        let encode_map = |out: &mut Vec<u8>, m: &Option<Vec<IdMapExtent>>| match m {
            None => out.extend_from_slice(&u32::MAX.to_le_bytes()),
            Some(exts) => {
                out.extend_from_slice(&(exts.len() as u32).to_le_bytes());
                for e in exts {
                    out.extend_from_slice(&e.inside_id.to_le_bytes());
                    out.extend_from_slice(&e.outside_id.to_le_bytes());
                    out.extend_from_slice(&e.length.to_le_bytes());
                }
            }
        };
        encode_map(&mut out, &c.user_ns.uid_map);
        encode_map(&mut out, &c.user_ns.gid_map);
        out.extend_from_slice(&(c.bind_mounts.len() as u32).to_le_bytes());
        for b in &c.bind_mounts {
            write_str(&mut out, &b.host_path);
            write_str(&mut out, &b.guest_path);
            out.push(u8::from(b.writable) | (u8::from(b.is_old_root) << 1));
        }
        out.extend_from_slice(&(c.tmpfs_mounts.len() as u32).to_le_bytes());
        for tm in &c.tmpfs_mounts {
            write_str(&mut out, &tm.mount_point);
            out.push(u8::from(tm.writable));
            out.extend_from_slice(&(tm.entries.len() as u32).to_le_bytes());
            for e in &tm.entries {
                write_str(&mut out, &e.path);
                out.push(e.kind);
                out.extend_from_slice(&e.mode.to_le_bytes());
                out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
                out.extend_from_slice(&e.data);
                write_str(&mut out, &e.symlink_target);
            }
        }
        if !c.shared_vmas.is_empty() {
            out.extend_from_slice(b"SHVM");
            out.extend_from_slice(&(c.shared_vmas.len() as u32).to_le_bytes());
            for sv in &c.shared_vmas {
                out.extend_from_slice(&sv.start.to_le_bytes());
                out.extend_from_slice(&sv.len.to_le_bytes());
                out.push(perms_to_u8(sv.perms));
                out.extend_from_slice(&sv.file_offset.to_le_bytes());
                out.push(u8::from(sv.writable));
                write_str(&mut out, &sv.host_path);
            }
        }
        out.extend_from_slice(b"M5I0");
        out.extend_from_slice(&c.timer_slack_ns.to_le_bytes());
        out.extend_from_slice(&c.remaining_timeout_ms.to_le_bytes());
        out.extend_from_slice(&c.rlim_core_cur.to_le_bytes());
        out.extend_from_slice(&c.rlim_core_max.to_le_bytes());
        out.extend_from_slice(b"M5I1");
        out.extend_from_slice(&c.pipe_max_size.to_le_bytes());
        out.extend_from_slice(&c.nr_open.to_le_bytes());
        out.extend_from_slice(&c.subreaper_pid.to_le_bytes());
        out.push(u8::from(c.has_ancestor_ctrl));
        out.extend_from_slice(b"M5L0");
        out.push(u8::from(c.virt_net_enabled));
        write_str(&mut out, &c.virt_net_bridge_dir);
        out.extend_from_slice(b"M5M0");
        out.extend_from_slice(&(c.sysvipc_blob.len() as u32).to_le_bytes());
        out.extend_from_slice(&c.sysvipc_blob);
        out.extend_from_slice(&c.sysvipc_fd_count.to_le_bytes());
        out.extend_from_slice(b"M5N0");
        out.extend_from_slice(&(c.growsdown_vmas.len() as u32).to_le_bytes());
        for &va in &c.growsdown_vmas {
            out.extend_from_slice(&va.to_le_bytes());
        }
        out.extend_from_slice(&c.tsc_mode.to_le_bytes());
        if let Some(ref pol) = c.ratchet_policy {
            let blob = pol.encode();
            out.extend_from_slice(b"M6B0");
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            out.extend_from_slice(&blob);
        }
        if !c.fuse_daemon_socket_dir.is_empty() || !c.fuse_daemon_mounts.is_empty() {
            out.extend_from_slice(b"M6E0");
            write_str(&mut out, &c.fuse_daemon_socket_dir);
            out.extend_from_slice(&(c.fuse_daemon_mounts.len() as u32).to_le_bytes());
            for dm in &c.fuse_daemon_mounts {
                write_str(&mut out, &dm.mountpoint);
                write_str(&mut out, &dm.socket_path);
                out.extend_from_slice(&dm.flags.to_le_bytes());
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, i32> {
        if bytes.len() < 4 || bytes[..4] != SNAP_MAGIC {
            return Err(EINVAL);
        }
        let mut cur = &bytes[4..];
        let mut x = [0u64; 31];
        for slot in &mut x {
            *slot = read_u64(&mut cur)?;
        }
        let sp = read_u64(&mut cur)?;
        let pc = read_u64(&mut cur)?;
        let pstate = read_u64(&mut cur)?;
        let tpidr_el0 = read_u64(&mut cur)?;
        let child_pid = read_u32(&mut cur)?;
        let parent_pid = read_u32(&mut cur)?;
        let parent_host_pid = read_u32(&mut cur)? as i32;
        let pgid = read_u32(&mut cur)?;
        let sid = read_u32(&mut cur)?;
        let uid = read_u32(&mut cur)?;
        let gid = read_u32(&mut cur)?;
        let ram_size = read_u64(&mut cur)?;
        let brk_start = read_u64(&mut cur)?;
        let brk_current = read_u64(&mut cur)?;
        let mmap_top = read_u64(&mut cur)?;
        let vdso_rt_sigreturn_addr = read_u64(&mut cur)?;
        let vvar_addr = read_u64(&mut cur)?;
        let child_tid_ptr = read_u64(&mut cur)?;
        let fb = read_u8(&mut cur)?;
        let root_dir = read_str(&mut cur)?;
        let cwd = read_str(&mut cur)?;
        let exe_path = read_str(&mut cur)?;

        let n_vmas = read_u32(&mut cur)? as usize;
        let mut vmas = Vec::with_capacity(n_vmas);
        for _ in 0..n_vmas {
            let s = read_u64(&mut cur)?;
            let l = read_u64(&mut cur)?;
            let pb = read_u8(&mut cur)?;
            let wof = read_u8(&mut cur)? != 0;
            vmas.push((s, l, perms_from_u8(pb), wof));
        }

        let n_pages = read_u32(&mut cur)? as usize;
        let mut pages = Vec::with_capacity(n_pages);
        for _ in 0..n_pages {
            let va = read_u64(&mut cur)?;
            let pb = read_u8(&mut cur)?;
            let plen = read_u32(&mut cur)? as usize;
            if cur.len() < plen {
                return Err(EINVAL);
            }
            let data = cur[..plen].to_vec();
            cur = &cur[plen..];
            pages.push((va, pb, data));
        }

        let n_fds = read_u32(&mut cur)? as usize;
        let mut fds = Vec::with_capacity(n_fds);
        for _ in 0..n_fds {
            let guest_fd = read_u32(&mut cur)? as i32;
            let kind = ForkFdKind::from_u8(read_u8(&mut cur)?).ok_or(EINVAL)?;
            let fl = read_u8(&mut cur)?;
            let status_flags = read_u32(&mut cur)? as i32;
            let scm_raw = read_u32(&mut cur)?;
            let vpath = read_str(&mut cur)?;
            let hpath = read_str(&mut cur)?;
            fds.push(ForkFdSpec {
                guest_fd,
                kind,
                cloexec: (fl & 1) != 0,
                writable: (fl & 2) != 0,
                status_flags,
                vpath,
                hpath,
                scm_index: if scm_raw == u32::MAX {
                    None
                } else {
                    Some(scm_raw)
                },
            });
        }

        let n_sigs = read_u32(&mut cur)? as usize;
        let mut sigactions = Vec::with_capacity(n_sigs);
        for _ in 0..n_sigs {
            let sig = read_u32(&mut cur)?;
            let sa_handler = read_u64(&mut cur)?;
            let sa_flags = read_u64(&mut cur)?;
            let sa_restorer = read_u64(&mut cur)?;
            let sa_mask = read_u64(&mut cur)?;
            sigactions.push((
                sig,
                LinuxSigAction {
                    sa_handler,
                    sa_flags,
                    sa_restorer,
                    sa_mask,
                },
            ));
        }

        let (x86_regs, fs_base) = if cur.len() >= 4 && &cur[..4] == b"X86R" {
            cur = &cur[4..];
            let xr = GuestRegs {
                rax: read_u64(&mut cur)?,
                rbx: read_u64(&mut cur)?,
                rcx: read_u64(&mut cur)?,
                rdx: read_u64(&mut cur)?,
                rsi: read_u64(&mut cur)?,
                rdi: read_u64(&mut cur)?,
                rsp: read_u64(&mut cur)?,
                rbp: read_u64(&mut cur)?,
                r8: read_u64(&mut cur)?,
                r9: read_u64(&mut cur)?,
                r10: read_u64(&mut cur)?,
                r11: read_u64(&mut cur)?,
                r12: read_u64(&mut cur)?,
                r13: read_u64(&mut cur)?,
                r14: read_u64(&mut cur)?,
                r15: read_u64(&mut cur)?,
                rip: read_u64(&mut cur)?,
                rflags: read_u64(&mut cur)?,
            };
            let fsb = read_u64(&mut cur)?;
            (Some(xr), fsb)
        } else {
            (None, 0)
        };

        let container = if cur.len() >= 4 && &cur[..4] == b"CONT" {
            cur = &cur[4..];
            let parent_view_pid = read_u32(&mut cur)?;
            let cflags = read_u8(&mut cur)?;
            let dumpable = read_u8(&mut cur)?;
            let umask = read_u32(&mut cur)?;
            let outer_uid = read_u32(&mut cur)?;
            let outer_gid = read_u32(&mut cur)?;
            let ruid = read_u32(&mut cur)?;
            let euid = read_u32(&mut cur)?;
            let suid = read_u32(&mut cur)?;
            let fsuid = read_u32(&mut cur)?;
            let rgid = read_u32(&mut cur)?;
            let egid = read_u32(&mut cur)?;
            let sgid = read_u32(&mut cur)?;
            let fsgid = read_u32(&mut cur)?;
            let cap_effective = read_u64(&mut cur)?;
            let cap_permitted = read_u64(&mut cur)?;
            let cap_inheritable = read_u64(&mut cur)?;
            let cap_bounding = read_u64(&mut cur)?;
            let decode_map = |cur: &mut &[u8]| -> Result<Option<Vec<IdMapExtent>>, i32> {
                let n = read_u32(cur)?;
                if n == u32::MAX {
                    return Ok(None);
                }
                let mut exts = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    let inside_id = read_u32(cur)?;
                    let outside_id = read_u32(cur)?;
                    let length = read_u32(cur)?;
                    exts.push(IdMapExtent {
                        inside_id,
                        outside_id,
                        length,
                    });
                }
                Ok(Some(exts))
            };
            let uid_map = decode_map(&mut cur)?;
            let gid_map = decode_map(&mut cur)?;
            let n_binds = read_u32(&mut cur)? as usize;
            let mut bind_mounts = Vec::with_capacity(n_binds);
            for _ in 0..n_binds {
                let host_path = read_str(&mut cur)?;
                let guest_path = read_str(&mut cur)?;
                let bfl = read_u8(&mut cur)?;
                bind_mounts.push(ForkBindMount {
                    host_path,
                    guest_path,
                    writable: (bfl & 1) != 0,
                    is_old_root: (bfl & 2) != 0,
                });
            }
            let n_tmpfs = read_u32(&mut cur)? as usize;
            let mut tmpfs_mounts = Vec::with_capacity(n_tmpfs);
            for _ in 0..n_tmpfs {
                let mount_point = read_str(&mut cur)?;
                let writable = read_u8(&mut cur)? != 0;
                let n_ent = read_u32(&mut cur)? as usize;
                let mut entries = Vec::with_capacity(n_ent);
                for _ in 0..n_ent {
                    let path = read_str(&mut cur)?;
                    let kind = read_u8(&mut cur)?;
                    let mode = read_u32(&mut cur)?;
                    let dlen = read_u32(&mut cur)? as usize;
                    if cur.len() < dlen {
                        return Err(EINVAL);
                    }
                    let data = cur[..dlen].to_vec();
                    cur = &cur[dlen..];
                    let symlink_target = read_str(&mut cur)?;
                    entries.push(ForkTmpfsEntry {
                        path,
                        kind,
                        mode,
                        data,
                        symlink_target,
                    });
                }
                tmpfs_mounts.push(ForkTmpfsMount {
                    mount_point,
                    writable,
                    entries,
                });
            }
            let mut container = HvfForkContainerState {
                parent_view_pid,
                in_user_ns: (cflags & 1) != 0,
                user_ns: UserNsState {
                    active: (cflags & 2) != 0,
                    outer_uid,
                    outer_gid,
                    ruid,
                    euid,
                    suid,
                    fsuid,
                    rgid,
                    egid,
                    sgid,
                    fsgid,
                    uid_map,
                    gid_map,
                    setgroups: if (cflags & 8) != 0 {
                        SetgroupsState::Deny
                    } else {
                        SetgroupsState::Allow
                    },
                    parent_caps: 0,
                },
                cap_effective,
                cap_permitted,
                cap_inheritable,
                cap_bounding,
                guest_no_new_privs: (cflags & 4) != 0,
                dumpable,
                umask,
                bind_mounts,
                tmpfs_mounts,
                shared_vmas: if cur.len() >= 4 && &cur[..4] == b"SHVM" {
                    cur = &cur[4..];
                    let n_sv = read_u32(&mut cur)? as usize;
                    let mut svs = Vec::with_capacity(n_sv);
                    for _ in 0..n_sv {
                        let start = read_u64(&mut cur)?;
                        let len = read_u64(&mut cur)?;
                        let perms = perms_from_u8(read_u8(&mut cur)?);
                        let file_offset = read_u64(&mut cur)?;
                        let writable = read_u8(&mut cur)? != 0;
                        let host_path = read_str(&mut cur)?;
                        svs.push(ForkSharedVma {
                            start,
                            len,
                            perms,
                            file_offset,
                            writable,
                            host_path,
                        });
                    }
                    svs
                } else {
                    Vec::new()
                },
                timer_slack_ns: if cur.len() >= 4 + 32 && &cur[..4] == b"M5I0" {
                    cur = &cur[4..];
                    read_u64(&mut cur)?
                } else {
                    50_000
                },
                remaining_timeout_ms: if cur.len() >= 24 {
                    read_u64(&mut cur)?
                } else {
                    0
                },
                rlim_core_cur: if cur.len() >= 16 {
                    read_u64(&mut cur)?
                } else {
                    u64::MAX
                },
                rlim_core_max: if cur.len() >= 8 {
                    read_u64(&mut cur)?
                } else {
                    u64::MAX
                },
                pipe_max_size: if cur.len() >= 4 + 21 && &cur[..4] == b"M5I1" {
                    cur = &cur[4..];
                    read_u64(&mut cur)?
                } else {
                    1_048_576
                },
                nr_open: if cur.len() >= 13 {
                    read_u64(&mut cur)?
                } else {
                    1_048_576
                },
                subreaper_pid: if cur.len() >= 5 {
                    read_u32(&mut cur)?
                } else {
                    0
                },
                has_ancestor_ctrl: if !cur.is_empty() {
                    read_u8(&mut cur)? != 0
                } else {
                    false
                },
                virt_net_enabled: if cur.len() >= 5 && &cur[..4] == b"M5L0" {
                    cur = &cur[4..];
                    read_u8(&mut cur)? != 0
                } else {
                    false
                },
                virt_net_bridge_dir: if cur.len() >= 4 {
                    read_str(&mut cur)?
                } else {
                    String::new()
                },
                sysvipc_blob: if cur.len() >= 8 && &cur[..4] == b"M5M0" {
                    cur = &cur[4..];
                    let blen = read_u32(&mut cur)? as usize;
                    if cur.len() < blen {
                        return Err(EINVAL);
                    }
                    let b = cur[..blen].to_vec();
                    cur = &cur[blen..];
                    b
                } else {
                    Vec::new()
                },
                sysvipc_fd_count: if cur.len() >= 4 {
                    read_u32(&mut cur)?
                } else {
                    0
                },
                growsdown_vmas: if cur.len() >= 8 && &cur[..4] == b"M5N0" {
                    cur = &cur[4..];
                    let n = read_u32(&mut cur)? as usize;
                    let mut v = Vec::with_capacity(n);
                    for _ in 0..n {
                        v.push(read_u64(&mut cur)?);
                    }
                    v
                } else {
                    Vec::new()
                },
                tsc_mode: if cur.len() >= 4 {
                    read_u32(&mut cur)?
                } else {
                    1
                },
                has_fuse_broker: (cflags & 16) != 0,
                allow_wayland: (cflags & 32) != 0,
                ratchet_policy: if cur.len() >= 8 && &cur[..4] == b"M6B0" {
                    cur = &cur[4..];
                    let plen = read_u32(&mut cur)? as usize;
                    if cur.len() < plen {
                        return Err(EINVAL);
                    }
                    let pol = SeatbeltPolicy::decode(&cur[..plen])?;
                    cur = &cur[plen..];
                    Some(pol)
                } else {
                    None
                },
                fuse_daemon_socket_dir: String::new(),
                fuse_daemon_mounts: Vec::new(),
            };
            if cur.len() >= 8 && &cur[..4] == b"M6E0" {
                cur = &cur[4..];
                container.fuse_daemon_socket_dir = read_str(&mut cur)?;
                let n_dm = read_u32(&mut cur)? as usize;
                let mut dms = Vec::with_capacity(n_dm);
                for _ in 0..n_dm {
                    let mountpoint = read_str(&mut cur)?;
                    let socket_path = read_str(&mut cur)?;
                    let flags = read_u32(&mut cur)?;
                    dms.push(ForkFuseDaemonMount {
                        mountpoint,
                        socket_path,
                        flags,
                    });
                }
                container.fuse_daemon_mounts = dms;
            }
            container
        } else {
            HvfForkContainerState {
                parent_view_pid: child_pid,
                user_ns: UserNsState::new(uid, gid),
                ..HvfForkContainerState::default()
            }
        };

        Ok(Self {
            regs: Aarch64Regs {
                x,
                sp,
                pc,
                pstate,
                tpidr_el0,
            },
            child_pid,
            parent_pid,
            parent_host_pid,
            pgid,
            sid,
            uid,
            gid,
            ram_size,
            brk_start,
            brk_current,
            mmap_top,
            vdso_rt_sigreturn_addr,
            vvar_addr,
            child_tid_ptr,
            set_child_tid: (fb & 1) != 0,
            clear_child_tid: (fb & 2) != 0,
            transparent_root: (fb & 4) != 0,
            root_writable: (fb & 8) != 0,
            allow_io_uring: (fb & 16) != 0,
            allow_container_bpf_keyring: (fb & 32) != 0,
            root_dir,
            cwd,
            exe_path,
            vmas,
            pages,
            fds,
            sigactions,
            x86_regs,
            fs_base,
            container,
        })
    }
}

struct RunningHvfChild {
    guest_pid: i32,
    host_pid: i32, // 0 for in-VM `clone(CLONE_VM)` waitable child threads
    pgid: u32,
    last_signal: i32,
    stopped_sig: Option<i32>,
    is_currently_stopped: bool,
    ptraced: bool,
    ptrace_options: u64,
    ptrace_event_msg: u64,
    continued: bool,
    has_execed: bool,
    proc_state: char,
    exec_path_hash: u64,
    writable_path_hashes: std::collections::BTreeMap<u64, u32>,
    ctrl_tx: Option<Arc<Mutex<UnixStream>>>,
    futex_ack: Arc<(Mutex<Option<u32>>, Condvar)>,
    requeue_ack: Arc<(Mutex<Option<(u32, u32)>>, Condvar)>,
    ptrace_reply: Arc<(Mutex<Option<Result<Vec<u8>, i32>>>, Condvar)>,
}

#[derive(Default)]
struct HvfChildrenInner {
    running: Vec<RunningHvfChild>,
    exited: Vec<(i32, i32, u32)>, // (guest_pid, wstatus, pgid)
    pending_reap: Vec<i32>,
    descendants: Vec<(i32, i32, u32)>, // (host_pid, guest_pid, pgid)
}

/// Pure-safe child process tracker for Darwin `posix_spawn("--fork-child")` children
/// and in-VM `clone(CLONE_VM)` waitable children.
#[derive(Default)]
pub struct HvfChildrenState {
    inner: Mutex<HvfChildrenInner>,
    cvar: Condvar,
    local_runtime: Mutex<Option<Arc<HvfLocalRuntime>>>,
    parent_ctrl: Mutex<Option<Arc<ParentCtrlLink>>>,
    /// Cross-process `EPOLLEXCLUSIVE` coordination keyed by shared `pipe_ino`:
    /// `(write_gen, claimed_gen)`.
    pipe_epoll_gen: Mutex<std::collections::HashMap<u64, (u64, u64)>>,
}

impl Drop for HvfChildrenState {
    fn drop(&mut self) {
        if let Ok(mut g) = self.inner.lock() {
            let drained: Vec<RunningHvfChild> = g.running.drain(..).collect();
            for ch in drained {
                if ch.host_pid > 0 {
                    let _ = kill_host_process(ch.host_pid, 9);
                    g.pending_reap.push(ch.host_pid);
                }
            }
            hypercage_sys::reap_host_pids_nonblocking(&mut g.pending_reap);
        }
    }
}

impl HvfChildrenState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn attach_runtime(
        &self,
        runtime: Arc<HvfLocalRuntime>,
        parent_ctrl: Option<Arc<ParentCtrlLink>>,
    ) {
        *self.local_runtime.lock().unwrap() = Some(runtime);
        *self.parent_ctrl.lock().unwrap() = parent_ctrl;
    }

    pub fn notify_waiters(&self) {
        self.cvar.notify_all();
    }

    pub fn push_inproc_child(&self, guest_pid: i32, pgid: u32) {
        self.push_adopted_child(
            guest_pid,
            pgid,
            None,
            Arc::new((Mutex::new(None), Condvar::new())),
            Arc::new((Mutex::new(None), Condvar::new())),
        );
    }

    pub fn push_adopted_child(
        &self,
        guest_pid: i32,
        pgid: u32,
        ctrl_tx: Option<Arc<Mutex<UnixStream>>>,
        futex_ack: Arc<(Mutex<Option<u32>>, Condvar)>,
        requeue_ack: Arc<(Mutex<Option<(u32, u32)>>, Condvar)>,
    ) {
        let mut g = self.inner.lock().unwrap();
        g.running.push(RunningHvfChild {
            guest_pid,
            host_pid: 0,
            pgid,
            last_signal: 0,
            stopped_sig: None,
            is_currently_stopped: false,
            ptraced: false,
            ptrace_options: 0,
            ptrace_event_msg: 0,
            continued: false,
            has_execed: false,
            proc_state: 'R',
            exec_path_hash: 0,
            writable_path_hashes: std::collections::BTreeMap::new(),
            ctrl_tx,
            futex_ack,
            requeue_ack,
            ptrace_reply: Arc::new((Mutex::new(None), Condvar::new())),
        });
        self.cvar.notify_all();
    }

    pub fn remove_inproc_child(&self, guest_pid: i32) {
        let mut g = self.inner.lock().unwrap();
        if let Some(pos) = g
            .running
            .iter()
            .position(|c| c.guest_pid == guest_pid && c.host_pid == 0)
        {
            g.running.remove(pos);
        }
        self.cvar.notify_all();
    }

    pub fn finish_inproc_child(&self, guest_pid: i32, wstatus: i32) {
        let mut g = self.inner.lock().unwrap();
        if let Some(pos) = g.running.iter().position(|c| c.guest_pid == guest_pid) {
            let ch = g.running.remove(pos);
            g.exited.push((ch.guest_pid, wstatus, ch.pgid));
        }
        drop(g);
        let rt = self.local_runtime.lock().unwrap().clone();
        if let Some(ref r) = rt {
            r.queue_incoming_signal_with_code(
                SIGCHLD,
                guest_pid,
                sigchld_si_code_from_wstatus(wstatus),
            );
        }
        self.cvar.notify_all();
    }

    pub fn forward_child_userns_write(&self, guest_pid: i32, kind_code: u8, data: &[u8]) {
        if data.len() > 4096 {
            return;
        }
        let tx = {
            let g = self.inner.lock().unwrap();
            g.running
                .iter()
                .find(|c| c.guest_pid == guest_pid)
                .and_then(|c| c.ctrl_tx.clone())
        };
        if let Some(tx_arc) = tx {
            if let Ok(mut s) = tx_arc.lock() {
                let hdr = encode_ctrl(
                    CTRL_CHILD_USERNS,
                    u32::from(kind_code),
                    data.len() as u32,
                    0,
                );
                let _ = s.write_all(&hdr);
                if !data.is_empty() {
                    let _ = s.write_all(data);
                }
            }
        }
    }

    pub fn record_pipe_write(&self, pipe_ino: u64) {
        let mut g = self.pipe_epoll_gen.lock().unwrap();
        let entry = g.entry(pipe_ino).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
    }

    pub fn try_claim_epoll_exclusive(&self, pipe_ino: u64) -> bool {
        let mut g = self.pipe_epoll_gen.lock().unwrap();
        let entry = g.entry(pipe_ino).or_insert((0, 0));
        if entry.0 == 0 {
            return false;
        }
        if entry.1 < entry.0 {
            entry.1 = entry.1.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn push_child(
        self: &Arc<Self>,
        guest_pid: i32,
        host_pid: i32,
        pgid: u32,
        status_rx: UnixStream,
        exited_flag: Arc<AtomicBool>,
    ) {
        let ctrl_tx = status_rx.try_clone().ok().map(|s| Arc::new(Mutex::new(s)));
        let futex_ack = Arc::new((Mutex::new(None), Condvar::new()));
        let requeue_ack = Arc::new((Mutex::new(None), Condvar::new()));
        let ptrace_reply = Arc::new((Mutex::new(None), Condvar::new()));
        {
            let mut g = self.inner.lock().unwrap();
            g.running.push(RunningHvfChild {
                guest_pid,
                host_pid,
                pgid,
                last_signal: 0,
                stopped_sig: None,
                is_currently_stopped: false,
                ptraced: false,
                ptrace_options: 0,
                ptrace_event_msg: 0,
                continued: false,
                has_execed: false,
                proc_state: 'R',
                exec_path_hash: 0,
                writable_path_hashes: std::collections::BTreeMap::new(),
                ctrl_tx: ctrl_tx.clone(),
                futex_ack: Arc::clone(&futex_ack),
                requeue_ack: Arc::clone(&requeue_ack),
                ptrace_reply: Arc::clone(&ptrace_reply),
            });
        }
        self.cvar.notify_all();

        let this = Arc::clone(self);
        let mut rx = status_rx;
        let _ = std::thread::Builder::new()
            .name(format!("hl-child-{guest_pid}"))
            .spawn(move || {
                let mut buf = [0u8; 16];
                let mut reported_exit: Option<(i32, i32)> = None;
                let mut primary_reaped = false;
                let mut has_adopted = false;
                while rx.read_exact(&mut buf).is_ok() {
                    let (tag, a, b, c) = decode_ctrl(&buf);
                    match tag {
                        CTRL_EXIT => {
                            if primary_reaped {
                                continue;
                            }
                            reported_exit = Some((a as i32, b as i32));
                            let rt_exit = this.local_runtime.lock().unwrap().clone();
                            if let Some(ref r) = rt_exit {
                                if let Some(ref map) = r.child_wstatus {
                                    let gp = if (a as i32) == 0 { guest_pid } else { a as i32 };
                                    map.lock().unwrap().insert(gp, b as i32);
                                }
                            }
                            exited_flag.store(true, Ordering::Release);
                            {
                                let mut g = this.inner.lock().unwrap();
                                if let Some(pos) =
                                    g.running.iter().position(|x| x.guest_pid == guest_pid)
                                {
                                    let ch = g.running.remove(pos);
                                    let gp = if (a as i32) == 0 { ch.guest_pid } else { a as i32 };
                                    g.exited.push((gp, b as i32, ch.pgid));
                                    if ch.host_pid > 0 {
                                        g.pending_reap.push(ch.host_pid);
                                    }
                                }
                                hypercage_sys::reap_host_pids_nonblocking(&mut g.pending_reap);
                            }
                            if let Ok(mut g) = futex_ack.0.lock() {
                                if g.is_none() {
                                    *g = Some(0);
                                    futex_ack.1.notify_all();
                                }
                            }
                            if let Ok(mut g) = requeue_ack.0.lock() {
                                if g.is_none() {
                                    *g = Some((0, 0));
                                    requeue_ack.1.notify_all();
                                }
                            }
                            if let Some(ref r) = rt_exit {
                                r.queue_incoming_signal_with_code(
                                    SIGCHLD,
                                    guest_pid,
                                    sigchld_si_code_from_wstatus(b as i32),
                                );
                            }
                            this.cvar.notify_all();
                            primary_reaped = true;
                            if !has_adopted {
                                break;
                            }
                        }
                        CTRL_ADOPT_CHILD => {
                            has_adopted = true;
                            this.push_adopted_child(
                                a as i32,
                                b,
                                ctrl_tx.clone(),
                                Arc::clone(&futex_ack),
                                Arc::clone(&requeue_ack),
                            );
                        }
                        CTRL_ADOPT_EXIT => {
                            let rt = this.local_runtime.lock().unwrap().clone();
                            if let Some(ref r) = rt {
                                if let Some(ref map) = r.child_wstatus {
                                    map.lock().unwrap().insert(a as i32, b as i32);
                                }
                                r.queue_incoming_signal_with_code(
                                    SIGCHLD,
                                    a as i32,
                                    sigchld_si_code_from_wstatus(b as i32),
                                );
                            }
                            this.finish_inproc_child(a as i32, b as i32);
                            this.cvar.notify_all();
                        }
                        CTRL_DESCENDANT => {
                            let d_host = a as i32;
                            let d_guest = b as i32;
                            let d_pgid = c;
                            {
                                let mut g = this.inner.lock().unwrap();
                                if let Some(slot) =
                                    g.descendants.iter_mut().find(|d| d.1 == d_guest)
                                {
                                    if d_host > 0 {
                                        slot.0 = d_host;
                                    }
                                    slot.2 = d_pgid;
                                } else if d_host > 0 {
                                    g.descendants.push((d_host, d_guest, d_pgid));
                                }
                            }
                            let p_opt = this.parent_ctrl.lock().unwrap().clone();
                            if let Some(ref p) = p_opt {
                                p.send_descendant(d_host, d_guest, d_pgid);
                            }
                        }
                        CTRL_SHM_NATTCH => {
                            let shmid = a as i32;
                            let delta = b as i32;
                            let pid = c as i32;
                            let rt = this.local_runtime.lock().unwrap().clone();
                            if let Some(ref r) = rt {
                                if let Some(ref ipc) = r.sysvipc {
                                    ipc.shm_adjust_nattch(shmid, i64::from(delta), pid);
                                }
                            }
                            let p_opt = this.parent_ctrl.lock().unwrap().clone();
                            if let Some(ref p) = p_opt {
                                p.send_shm_nattch(shmid, delta, pid);
                            }
                        }
                        CTRL_EXEC_PATH => {
                            let path_hash = u64::from(a) | (u64::from(b) << 32);
                            if let Ok(mut g) = this.inner.lock() {
                                if let Some(ch) =
                                    g.running.iter_mut().find(|c| c.guest_pid == guest_pid)
                                {
                                    ch.exec_path_hash = path_hash;
                                }
                            }
                        }
                        CTRL_WRITABLE_OPEN => {
                            let path_hash = u64::from(a) | (u64::from(b) << 32);
                            let open = c != 0;
                            if let Ok(mut g) = this.inner.lock() {
                                if let Some(ch) =
                                    g.running.iter_mut().find(|c| c.guest_pid == guest_pid)
                                {
                                    if open {
                                        *ch.writable_path_hashes.entry(path_hash).or_insert(0) += 1;
                                    } else if let Some(cnt) =
                                        ch.writable_path_hashes.get_mut(&path_hash)
                                    {
                                        *cnt = cnt.saturating_sub(1);
                                        if *cnt == 0 {
                                            ch.writable_path_hashes.remove(&path_hash);
                                        }
                                    }
                                }
                            }
                        }
                        CTRL_MOUNT_GEN => {
                            let rt = this.local_runtime.lock().unwrap().clone();
                            if let Some(ref r) = rt {
                                if let Some(ref fs) = r.fs {
                                    fs.bump_mount_gen();
                                }
                            }
                            let p_opt = this.parent_ctrl.lock().unwrap().clone();
                            if let Some(ref p) = p_opt {
                                p.send_mount_gen();
                            }
                        }
                        CTRL_INOTIFY => {
                            let plen = (c as usize).min(4096);
                            let mut pbuf = vec![0u8; plen];
                            if plen == 0 || rx.read_exact(&mut pbuf).is_ok() {
                                if let Ok(pstr) = std::str::from_utf8(&pbuf) {
                                    let rt = this.local_runtime.lock().unwrap().clone();
                                    if let Some(ref r) = rt {
                                        if let Some(ref fs) = r.fs {
                                            fs.emit_remote_inotify(
                                                std::path::Path::new(pstr),
                                                a,
                                                b,
                                            );
                                        }
                                    }
                                    let p_opt = this.parent_ctrl.lock().unwrap().clone();
                                    if let Some(ref p) = p_opt {
                                        p.send_inotify(pstr, a, b);
                                    }
                                }
                            }
                        }
                        CTRL_SIGNAL => {
                            let signum = a;
                            let sender_pid = b as i32;
                            let target_pgid = c;
                            let rt = this.local_runtime.lock().unwrap().clone();
                            if target_pgid == 0 {
                                if let Some(ref r) = rt {
                                    r.queue_incoming_signal(signum, sender_pid);
                                }
                                this.cvar.notify_all();
                            } else {
                                if let Some(ref r) = rt {
                                    if r.pgid.load(Ordering::Acquire) == target_pgid {
                                        r.queue_incoming_signal(signum, sender_pid);
                                    }
                                }
                                let _ = this.kill_pgid_except(
                                    target_pgid,
                                    signum as i32,
                                    sender_pid,
                                    Some(guest_pid),
                                );
                                this.cvar.notify_all();
                            }
                        }
                        CTRL_SIGNAL_PID => {
                            let signum = a;
                            let sender_pid = b as i32;
                            let target_pid = c as i32;
                            let found = if this
                                .kill_child(target_pid, signum as i32, sender_pid)
                                .is_ok()
                            {
                                1u32
                            } else {
                                let rt = this.local_runtime.lock().unwrap().clone();
                                if let Some(ref r) = rt {
                                    if r.pid as i32 == target_pid {
                                        if signum != 0 {
                                            r.queue_incoming_signal(signum, sender_pid);
                                            this.cvar.notify_all();
                                        }
                                        1u32
                                    } else if let Some(ref p) = *this.parent_ctrl.lock().unwrap() {
                                        u32::from(p.send_signal_to_pid(signum, sender_pid, target_pid))
                                    } else {
                                        0u32
                                    }
                                } else {
                                    0u32
                                }
                            };
                            if let Some(ref tx) = ctrl_tx {
                                if let Ok(mut s) = tx.lock() {
                                    let _ = s.write_all(&encode_ctrl(CTRL_SIGNAL_ACK, found, 0, 0));
                                }
                            }
                        }
                        CTRL_SIGNAL_ACK => {}
                        CTRL_PIPE_WRITE => {
                            let pipe_ino = u64::from(a) | (u64::from(b) << 32);
                            this.record_pipe_write(pipe_ino);
                            let p_opt = this.parent_ctrl.lock().unwrap().clone();
                            if let Some(ref p) = p_opt {
                                p.send_pipe_write(pipe_ino);
                            }
                        }
                        CTRL_EPOLL_CLAIM => {
                            let pipe_ino = u64::from(a) | (u64::from(b) << 32);
                            let won = this.try_claim_epoll_exclusive(pipe_ino);
                            if let Some(ref tx) = ctrl_tx {
                                if let Ok(mut s) = tx.lock() {
                                    let _ = s.write_all(&encode_ctrl(
                                        CTRL_EPOLL_CLAIM_REPLY,
                                        u32::from(won),
                                        0,
                                        0,
                                    ));
                                }
                            }
                        }
                        CTRL_EXECED => {
                            let mut g = this.inner.lock().unwrap();
                            if let Some(ch) = g.running.iter_mut().find(|x| x.guest_pid == guest_pid) {
                                ch.has_execed = true;
                            }
                        }
                        CTRL_STATE => {
                            let st_ch = char::from_u32(a).unwrap_or('S');
                            let mut g = this.inner.lock().unwrap();
                            if let Some(ch) = g.running.iter_mut().find(|x| x.guest_pid == guest_pid) {
                                ch.proc_state = st_ch;
                            }
                        }
                        CTRL_PGID => {
                            {
                                let mut g = this.inner.lock().unwrap();
                                if let Some(ch) =
                                    g.running.iter_mut().find(|x| x.guest_pid == guest_pid)
                                {
                                    ch.pgid = a;
                                }
                            }
                            let p_opt = this.parent_ctrl.lock().unwrap().clone();
                            if let Some(ref p) = p_opt {
                                p.send_descendant(0, guest_pid, a);
                            }
                        }
                        CTRL_FUTEX_WAKE => {
                            let va = u64::from(a) | (u64::from(b) << 32);
                            let rt = this.local_runtime.lock().unwrap().clone();
                            let mut woken = if let Some(ref r) = rt {
                                r.futex.wake(va, c, FUTEX_BITSET_MATCH_ANY).max(0) as u32
                            } else {
                                0
                            };
                            if woken < c {
                                woken = woken.saturating_add(this.broadcast_futex_wake_except(
                                    va,
                                    c - woken,
                                    Some(guest_pid),
                                ));
                            }
                            if woken < c {
                                let p_opt = this.parent_ctrl.lock().unwrap().clone();
                                if let Some(ref p) = p_opt {
                                    woken = woken.saturating_add(p.send_futex_wake(va, c - woken));
                                }
                            }
                            if woken == 0 {
                                if let Some(ref r) = rt {
                                    woken = wake_local_futex_with_grace(&r.futex, va, c);
                                }
                            }
                            if let Some(ref tx) = ctrl_tx {
                                if let Ok(mut s) = tx.lock() {
                                    let _ = s.write_all(&encode_ctrl(CTRL_FUTEX_ACK, woken, 0, 0));
                                }
                            }
                        }
                        CTRL_FUTEX_ACK => {
                            let (lock, cv) = &*futex_ack;
                            if let Ok(mut g) = lock.lock() {
                                *g = Some(a);
                                cv.notify_all();
                            }
                        }
                        CTRL_FUTEX_REQUEUE_1 => {
                            let uaddr = u64::from(a) | (u64::from(b) << 32);
                            let nr_wake = c;
                            let mut buf2 = [0u8; 16];
                            if rx.read_exact(&mut buf2).is_ok() {
                                let (tag2, a2, b2, c2) = decode_ctrl(&buf2);
                                if tag2 == CTRL_FUTEX_REQUEUE_2 {
                                    let uaddr2 = u64::from(a2) | (u64::from(b2) << 32);
                                    let nr_req = c2;
                                    let rt = this.local_runtime.lock().unwrap().clone();
                                    let (mut w, mut r) = if let Some(ref rt) = rt {
                                        rt.futex.requeue_counts(uaddr, uaddr2, nr_wake, nr_req)
                                    } else {
                                        (0, 0)
                                    };
                                    if w < nr_wake || r < nr_req {
                                        let (cw, cr) = this.broadcast_futex_requeue_except(
                                            uaddr,
                                            uaddr2,
                                            nr_wake.saturating_sub(w),
                                            nr_req.saturating_sub(r),
                                            Some(guest_pid),
                                        );
                                        w = w.saturating_add(cw);
                                        r = r.saturating_add(cr);
                                    }
                                    if w < nr_wake || r < nr_req {
                                        let p_opt = this.parent_ctrl.lock().unwrap().clone();
                                        if let Some(ref p) = p_opt {
                                            let (pw, pr) = p.send_futex_requeue(
                                                uaddr,
                                                uaddr2,
                                                nr_wake.saturating_sub(w),
                                                nr_req.saturating_sub(r),
                                            );
                                            w = w.saturating_add(pw);
                                            r = r.saturating_add(pr);
                                        }
                                    }
                                    if let Some(ref tx) = ctrl_tx {
                                        if let Ok(mut s) = tx.lock() {
                                            let _ = s.write_all(&encode_ctrl(
                                                CTRL_FUTEX_REQUEUE_ACK,
                                                w,
                                                r,
                                                0,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        CTRL_FUTEX_REQUEUE_ACK => {
                            let (lock, cv) = &*requeue_ack;
                            if let Ok(mut g) = lock.lock() {
                                *g = Some((a, b));
                                cv.notify_all();
                            }
                        }
                        CTRL_STOP => {
                            {
                                let mut g = this.inner.lock().unwrap();
                                if let Some(ch) =
                                    g.running.iter_mut().find(|x| x.guest_pid == guest_pid)
                                {
                                    ch.stopped_sig = Some(b as i32);
                                    ch.is_currently_stopped = true;
                                    ch.continued = false;
                                }
                            }
                            let rt = this.local_runtime.lock().unwrap().clone();
                            if let Some(ref r) = rt {
                                r.queue_incoming_signal_with_code(SIGCHLD, guest_pid, CLD_STOPPED);
                            }
                            this.cvar.notify_all();
                        }
                        CTRL_CONT => {
                            {
                                let mut g = this.inner.lock().unwrap();
                                if let Some(ch) =
                                    g.running.iter_mut().find(|x| x.guest_pid == guest_pid)
                                {
                                    ch.stopped_sig = None;
                                    ch.is_currently_stopped = false;
                                    ch.continued = true;
                                }
                            }
                            let rt = this.local_runtime.lock().unwrap().clone();
                            if let Some(ref r) = rt {
                                r.queue_incoming_signal_with_code(
                                    SIGCHLD,
                                    guest_pid,
                                    CLD_CONTINUED,
                                );
                            }
                            this.cvar.notify_all();
                        }
                        CTRL_PTRACE_TRACEME => {
                            let mut g = this.inner.lock().unwrap();
                            if let Some(ch) =
                                g.running.iter_mut().find(|x| x.guest_pid == guest_pid)
                            {
                                ch.ptraced = true;
                            }
                            this.cvar.notify_all();
                        }
                        CTRL_PTRACE_REPLY => {
                            let err = a as i32;
                            let rlen = b as usize;
                            let mut body = vec![0u8; rlen.min(4096)];
                            if !body.is_empty() && rx.read_exact(&mut body).is_err() {
                                break;
                            }
                            let (lock, cv) = &*ptrace_reply;
                            if let Ok(mut g) = lock.lock() {
                                *g = Some(if err == 0 { Ok(body) } else { Err(err) });
                                cv.notify_all();
                            }
                        }
                        _ => {}
                    }
                }
                if let Ok(mut g) = futex_ack.0.lock() {
                    if g.is_none() {
                        *g = Some(0);
                        futex_ack.1.notify_all();
                    }
                }
                if let Ok(mut g) = requeue_ack.0.lock() {
                    if g.is_none() {
                        *g = Some((0, 0));
                        requeue_ack.1.notify_all();
                    }
                }
                if let Ok(mut g) = ptrace_reply.0.lock() {
                    if g.is_none() {
                        *g = Some(Err(ESRCH));
                        ptrace_reply.1.notify_all();
                    }
                }
                if !primary_reaped {
                    let mut final_ws = 9i32;
                    let mut final_gp = guest_pid;
                    {
                        let mut g = this.inner.lock().unwrap();
                        if let Some(pos) = g.running.iter().position(|x| x.guest_pid == guest_pid) {
                            let ch = g.running.remove(pos);
                            let (gp, ws) = match reported_exit {
                                Some((rp, w)) => (if rp == 0 { ch.guest_pid } else { rp }, w),
                                None => {
                                    let w = if ch.last_signal == 9 {
                                        9
                                    } else {
                                        waitpid_status_nonblocking(ch.host_pid).unwrap_or_else(|| {
                                            if ch.last_signal > 0 {
                                                ch.last_signal & 0x7F
                                            } else {
                                                9
                                            }
                                        })
                                    };
                                    (ch.guest_pid, w)
                                }
                            };
                            final_gp = gp;
                            final_ws = ws;
                            g.exited.push((gp, ws, ch.pgid));
                            if ch.host_pid > 0 {
                                g.pending_reap.push(ch.host_pid);
                            }
                        }
                        hypercage_sys::reap_host_pids_nonblocking(&mut g.pending_reap);
                    }
                    let rt_eof = this.local_runtime.lock().unwrap().clone();
                    if let Some(ref r) = rt_eof {
                        if let Some(ref map) = r.child_wstatus {
                            map.lock().unwrap().insert(final_gp, final_ws);
                        }
                        r.queue_incoming_signal_with_code(
                            SIGCHLD,
                            final_gp,
                            sigchld_si_code_from_wstatus(final_ws),
                        );
                    }
                    exited_flag.store(true, Ordering::Release);
                    this.cvar.notify_all();
                }
            });
    }

    pub fn set_child_pgid(&self, guest_pid: i32, new_pgid: u32) {
        let tx = {
            let mut g = self.inner.lock().unwrap();
            if let Some(ch) = g.running.iter_mut().find(|c| c.guest_pid == guest_pid) {
                ch.pgid = new_pgid;
                ch.ctrl_tx.clone()
            } else {
                None
            }
        };
        if let Some(tx) = tx {
            if let Ok(mut s) = tx.lock() {
                let _ = s.write_all(&encode_ctrl(CTRL_PGID, new_pgid, 0, 0));
            }
        }
    }

    pub fn has_child_execed(&self, guest_pid: i32) -> bool {
        let g = self.inner.lock().unwrap();
        g.running
            .iter()
            .any(|c| c.guest_pid == guest_pid && c.has_execed)
    }

    /// Block the parent of a `vfork()` / `clone(CLONE_VFORK)` child until the child
    /// either calls `execve()` or exits (bounded by timeout to avoid deadlocks).
    pub fn wait_for_vfork_release(&self, guest_pid: i32, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut g = self.inner.lock().unwrap();
        loop {
            let still_blocking = g
                .running
                .iter()
                .any(|c| c.guest_pid == guest_pid && !c.has_execed);
            if !still_blocking {
                return;
            }
            let now = Instant::now();
            if now >= deadline {
                return;
            }
            let wait_for = (deadline - now).min(Duration::from_millis(20));
            let (ng, _) = self.cvar.wait_timeout(g, wait_for).unwrap();
            g = ng;
        }
    }

    pub fn has_child_pgid(&self, pgid: u32) -> bool {
        let g = self.inner.lock().unwrap();
        g.running.iter().any(|c| c.pgid == pgid)
    }

    pub fn has_remote_exec_path(&self, path_hash: u64) -> bool {
        if path_hash == 0 {
            return false;
        }
        let g = self.inner.lock().unwrap();
        g.running.iter().any(|c| c.exec_path_hash == path_hash)
    }

    pub fn has_remote_writable_path(&self, path_hash: u64) -> bool {
        if path_hash == 0 {
            return false;
        }
        let g = self.inner.lock().unwrap();
        g.running
            .iter()
            .any(|c| c.writable_path_hashes.get(&path_hash).copied().unwrap_or(0) > 0)
    }

    pub fn child_proc_state(&self, guest_pid: i32) -> Option<char> {
        let g = self.inner.lock().unwrap();
        if let Some(ch) = g.running.iter().find(|c| c.guest_pid == guest_pid) {
            if ch.stopped_sig.is_some() {
                return Some('T');
            }
            return Some(ch.proc_state);
        }
        if g.exited.iter().any(|&(gp, _, _)| gp == guest_pid) {
            return Some('Z');
        }
        None
    }

    pub fn broadcast_futex_wake(&self, uaddr: u64, count: u32) -> u32 {
        self.broadcast_futex_wake_except(uaddr, count, None)
    }

    pub fn broadcast_futex_wake_except(
        &self,
        uaddr: u64,
        count: u32,
        exclude_pid: Option<i32>,
    ) -> u32 {
        let trace = std::env::var_os("HYPERCAGE_TRACE_SYSCALLS").is_some();
        let targets: Vec<(i32, Arc<Mutex<UnixStream>>, Arc<(Mutex<Option<u32>>, Condvar)>)> = {
            let g = self.inner.lock().unwrap();
            g.running
                .iter()
                .filter(|c| exclude_pid != Some(c.guest_pid))
                .filter_map(|c| {
                    c.ctrl_tx
                        .as_ref()
                        .map(|tx| (c.guest_pid, Arc::clone(tx), Arc::clone(&c.futex_ack)))
                })
                .collect()
        };
        if trace {
            eprintln!("[ctrl] broadcast_futex_wake va={uaddr:#x} count={count} targets={}", targets.len());
        }
        // Fast parallel fan-out when waking >= all children (e.g. FUTEX_WAKE(INT_MAX) in
        // `futex_cmp_requeue01` with 100 children): sends all wakeups concurrently in <1ms
        // instead of waiting serially on each child's ACK.
        if targets.len() > 1 && (count as usize) >= targets.len() {
            let pkt = encode_ctrl(
                CTRL_FUTEX_WAKE,
                uaddr as u32,
                (uaddr >> 32) as u32,
                count,
            );
            let mut sent_acks = Vec::with_capacity(targets.len());
            for (_child_pid, tx, ack) in targets {
                if let Ok(mut g) = ack.0.lock() {
                    *g = None;
                }
                if let Ok(mut s) = tx.lock() {
                    if s.write_all(&pkt).is_ok() {
                        sent_acks.push(ack);
                    }
                }
            }
            let deadline = Instant::now() + Duration::from_millis(80);
            let mut total = 0u32;
            for ack in sent_acks {
                let (lock, cv) = &*ack;
                if let Ok(mut g) = lock.lock() {
                    while g.is_none() {
                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        let (ng, _) = cv.wait_timeout(g, deadline - now).unwrap();
                        g = ng;
                    }
                    total = total.saturating_add(g.take().unwrap_or(0));
                }
            }
            return total;
        }
        let mut total = 0u32;
        for (child_pid, tx, ack) in targets {
            if total >= count {
                break;
            }
            let rem = count - total;
            let (lock, cv) = &*ack;
            if let Ok(mut g) = lock.lock() {
                *g = None;
            }
            if let Ok(mut s) = tx.lock() {
                if let Err(e) = s.write_all(&encode_ctrl(
                    CTRL_FUTEX_WAKE,
                    uaddr as u32,
                    (uaddr >> 32) as u32,
                    rem,
                )) {
                    if trace {
                        eprintln!("[ctrl] send CTRL_FUTEX_WAKE to {child_pid} failed: {e}");
                    }
                }
            }
            if let Ok(mut g) = lock.lock() {
                let deadline = Instant::now() + Duration::from_millis(60);
                while g.is_none() {
                    let now = Instant::now();
                    if now >= deadline {
                        if trace {
                            eprintln!("[ctrl] wait CTRL_FUTEX_ACK from {child_pid} timed out");
                        }
                        break;
                    }
                    let (ng, _) = cv.wait_timeout(g, deadline - now).unwrap();
                    g = ng;
                }
                let got = g.take().unwrap_or(0);
                if trace {
                    eprintln!("[ctrl] recv CTRL_FUTEX_ACK from {child_pid} woken={got}");
                }
                total = total.saturating_add(got);
            }
        }
        total
    }

    pub fn broadcast_futex_requeue_except(
        &self,
        uaddr: u64,
        uaddr2: u64,
        nr_wake: u32,
        nr_requeue: u32,
        exclude_pid: Option<i32>,
    ) -> (u32, u32) {
        let targets: Vec<(
            i32,
            Arc<Mutex<UnixStream>>,
            Arc<(Mutex<Option<(u32, u32)>>, Condvar)>,
        )> = {
            let g = self.inner.lock().unwrap();
            g.running
                .iter()
                .filter(|c| exclude_pid != Some(c.guest_pid))
                .filter_map(|c| {
                    c.ctrl_tx
                        .as_ref()
                        .map(|tx| (c.guest_pid, Arc::clone(tx), Arc::clone(&c.requeue_ack)))
                })
                .collect()
        };
        let mut total_w = 0u32;
        let mut total_r = 0u32;
        for (_child_pid, tx, ack) in targets {
            if total_w >= nr_wake && total_r >= nr_requeue {
                break;
            }
            let rem_w = nr_wake.saturating_sub(total_w);
            let rem_r = nr_requeue.saturating_sub(total_r);
            let (lock, cv) = &*ack;
            if let Ok(mut g) = lock.lock() {
                *g = None;
            }
            if let Ok(mut s) = tx.lock() {
                let _ = s.write_all(&encode_ctrl(
                    CTRL_FUTEX_REQUEUE_1,
                    uaddr as u32,
                    (uaddr >> 32) as u32,
                    rem_w,
                ));
                let _ = s.write_all(&encode_ctrl(
                    CTRL_FUTEX_REQUEUE_2,
                    uaddr2 as u32,
                    (uaddr2 >> 32) as u32,
                    rem_r,
                ));
            }
            if let Ok(mut g) = lock.lock() {
                let deadline = Instant::now() + Duration::from_millis(60);
                while g.is_none() {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (ng, _) = cv.wait_timeout(g, deadline - now).unwrap();
                    g = ng;
                }
                let (gw, gr) = g.take().unwrap_or((0, 0));
                total_w = total_w.saturating_add(gw);
                total_r = total_r.saturating_add(gr);
            }
        }
        (total_w, total_r)
    }

    pub fn has_child(&self, guest_pid: i32) -> bool {
        let g = self.inner.lock().unwrap();
        g.running.iter().any(|c| c.guest_pid == guest_pid)
            || g.exited.iter().any(|&(p, _, _)| p == guest_pid)
    }

    fn deliver_signal_to_child(
        ch: &mut RunningHvfChild,
        signum: i32,
        sender_pid: i32,
        target_pgid: u32,
    ) -> Result<(), i32> {
        let trace = std::env::var_os("HYPERCAGE_TRACE_SYSCALLS").is_some();
        if signum == 0 {
            return if ch.host_pid > 0 {
                kill_host_process(ch.host_pid, 0)
            } else {
                Ok(())
            };
        }
        if ch.last_signal != 9 {
            ch.last_signal = signum;
        }
        let is_stop_sig = matches!(signum, 19 | 20 | 21 | 22);
        if (!is_stop_sig && ch.proc_state == 'S') || matches!(signum, 9 | 18) {
            ch.proc_state = 'R';
        }
        // SIGKILL (9) terminates the child process immediately on the host when targeting directly.
        if signum == 9 && target_pgid == 0 && ch.host_pid > 0 {
            ch.last_signal = 9;
            return kill_host_process(ch.host_pid, 9);
        }
        if let Some(ref tx) = ch.ctrl_tx {
            if let Ok(mut s) = tx.lock() {
                let res = s.write_all(&encode_ctrl(
                    CTRL_SIGNAL,
                    signum as u32,
                    sender_pid as u32,
                    target_pgid,
                ));
                if trace {
                    eprintln!(
                        "[ctrl] send CTRL_SIGNAL sig={signum} to child={} pgid={target_pgid} res={res:?}",
                        ch.guest_pid
                    );
                }
                res.map_err(|_| ESRCH)?;
                return Ok(());
            }
        }
        Err(ESRCH)
    }

    pub fn kill_child(&self, guest_pid: i32, signum: i32, sender_pid: i32) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap();
        if let Some(ch) = g.running.iter_mut().find(|c| c.guest_pid == guest_pid) {
            if ch.host_pid == 0 && ch.ctrl_tx.is_none() {
                if signum == 0 {
                    return Ok(());
                }
                if ch.last_signal != 9 {
                    ch.last_signal = signum;
                }
                drop(g);
                if let Some(ref rt) = *self.local_runtime.lock().unwrap() {
                    let _ = rt.signals.queue_to_thread(
                        guest_pid as u32,
                        PendingSignal {
                            signum: signum as u32,
                            si_code: SI_USER,
                            si_pid: sender_pid,
                            si_uid: rt.uid,
                            si_value: None,
                            si_sigsys: None,
                        },
                    );
                    rt.event_bus.notify();
                    rt.futex.notify_signals();
                    rt.kicker.kick();
                }
                self.cvar.notify_all();
                return Ok(());
            }
            let res = Self::deliver_signal_to_child(ch, signum, sender_pid, 0);
            self.cvar.notify_all();
            return res;
        }
        if g.exited.iter().any(|&(p, _, _)| p == guest_pid) {
            return Ok(());
        }
        Err(ESRCH)
    }

    pub fn kill_pgid(&self, pgid: u32, signum: i32, sender_pid: i32) -> Result<usize, i32> {
        self.kill_pgid_except(pgid, signum, sender_pid, None)
    }

    fn kill_pgid_except(
        &self,
        pgid: u32,
        signum: i32,
        sender_pid: i32,
        exclude_pid: Option<i32>,
    ) -> Result<usize, i32> {
        let mut g = self.inner.lock().unwrap();
        let mut sent = 0usize;
        // Broadcast with `target_pgid = pgid` to ALL direct children (so grandchildren in
        // `pgid` receive it even if an intermediate child changed its own pgid!).
        for ch in g
            .running
            .iter_mut()
            .filter(|c| exclude_pid != Some(c.guest_pid))
        {
            if Self::deliver_signal_to_child(ch, signum, sender_pid, pgid).is_ok() {
                if ch.pgid == pgid {
                    sent += 1;
                }
            }
        }
        // Also deliver host-level fatal signals (`SIGKILL`/`SIGTERM`) or existence probes (`0`)
        // to orphaned descendants in `pgid` whose direct parent already exited (e.g. LTP
        // `tst_test.c` calling `kill(-child_pgid, SIGKILL)` after `child` exits).
        if signum == 9 || signum == 15 || signum == 0 {
            let live_direct: Vec<i32> = g.running.iter().map(|c| c.guest_pid).collect();
            let mut keep_desc = Vec::with_capacity(g.descendants.len());
            for (d_host, d_guest, d_pgid) in g.descendants.drain(..) {
                let mut alive = true;
                if d_pgid == pgid
                    && exclude_pid != Some(d_guest)
                    && !live_direct.contains(&d_guest)
                    && d_host > 0
                {
                    if kill_host_process(d_host, signum).is_ok() {
                        sent += 1;
                        if signum == 9 {
                            alive = false;
                        }
                    } else {
                        alive = false;
                    }
                }
                if alive {
                    keep_desc.push((d_host, d_guest, d_pgid));
                }
            }
            g.descendants = keep_desc;
        }
        if sent > 0 {
            self.cvar.notify_all();
        }
        Ok(sent)
    }

    pub fn kill_all(&self, signum: i32, sender_pid: i32) -> Result<usize, i32> {
        let mut g = self.inner.lock().unwrap();
        let mut sent = 0usize;
        for ch in g.running.iter_mut() {
            if Self::deliver_signal_to_child(ch, signum, sender_pid, 0).is_ok() {
                sent += 1;
            }
        }
        if sent > 0 {
            self.cvar.notify_all();
        }
        Ok(sent)
    }

    pub fn broadcast_pid_map(&self, host_pid: i32, guest_pid: i32) {
        if host_pid <= 0 || guest_pid <= 0 {
            return;
        }
        let targets: Vec<Arc<Mutex<UnixStream>>> = {
            let g = self.inner.lock().unwrap();
            g.running
                .iter()
                .filter_map(|c| c.ctrl_tx.as_ref().map(Arc::clone))
                .collect()
        };
        let pkt = encode_ctrl(CTRL_PID_MAP, host_pid as u32, guest_pid as u32, 0);
        for tx in targets {
            if let Ok(mut s) = tx.lock() {
                let _ = s.write_all(&pkt);
            }
        }
    }

    pub fn send_pid_map_to_child(&self, target_guest_pid: i32, host_pid: i32, guest_pid: i32) {
        if host_pid <= 0 || guest_pid <= 0 {
            return;
        }
        let tx = {
            let g = self.inner.lock().unwrap();
            g.running
                .iter()
                .find(|c| c.guest_pid == target_guest_pid)
                .and_then(|c| c.ctrl_tx.as_ref().map(Arc::clone))
        };
        if let Some(tx) = tx {
            if let Ok(mut s) = tx.lock() {
                let _ = s.write_all(&encode_ctrl(
                    CTRL_PID_MAP,
                    host_pid as u32,
                    guest_pid as u32,
                    0,
                ));
            }
        }
    }

    pub fn wait_for(
        &self,
        want_pid: Option<i32>,
        want_pgid: Option<u32>,
        nonblocking: bool,
        nowait: bool,
        want_exited: bool,
        want_stopped: bool,
        want_continued: bool,
        should_abort: impl Fn() -> bool,
    ) -> Result<Option<(i32, i32)>, i32> {
        let matches = |gpid: i32, pg: u32| -> bool {
            if let Some(wp) = want_pid {
                gpid == wp
            } else if let Some(wpg) = want_pgid {
                pg == wpg
            } else {
                true
            }
        };
        let mut g = self.inner.lock().unwrap();
        loop {
            hypercage_sys::reap_host_pids_nonblocking(&mut g.pending_reap);
            if want_exited {
                if let Some(pos) = g.exited.iter().position(|&(gp, _, pg)| matches(gp, pg)) {
                    let (gp, ws, _) = if nowait {
                        g.exited[pos]
                    } else {
                        g.exited.remove(pos)
                    };
                    return Ok(Some((gp, ws)));
                }
            }
            if let Some(ch) = g.running.iter_mut().find(|c| {
                c.stopped_sig.is_some()
                    && (want_stopped || c.ptraced)
                    && matches(c.guest_pid, c.pgid)
            }) {
                let sig = ch.stopped_sig.unwrap();
                if !nowait {
                    ch.stopped_sig = None;
                }
                return Ok(Some((ch.guest_pid, ((sig & 0xFF) << 8) | 0x7F)));
            }
            if want_continued {
                if let Some(ch) = g
                    .running
                    .iter_mut()
                    .find(|c| c.continued && matches(c.guest_pid, c.pgid))
                {
                    if !nowait {
                        ch.continued = false;
                    }
                    return Ok(Some((ch.guest_pid, 0xFFFF)));
                }
            }
            let has_any = g.running.iter().any(|c| matches(c.guest_pid, c.pgid))
                || g.exited.iter().any(|&(gp, _, pg)| matches(gp, pg));
            if !has_any {
                return Err(ECHILD);
            }
            if nonblocking {
                return Ok(None);
            }
            if should_abort() {
                return Err(hypercage_abi::errno::EINTR);
            }
            let (ng, _) = self
                .cvar
                .wait_timeout(g, Duration::from_millis(5))
                .unwrap();
            g = ng;
        }
    }

    pub fn ptrace_child(
        &self,
        request: u64,
        pid: i32,
        _addr: u64,
        data: u64,
        sender_pid: i32,
    ) -> Result<i64, i32> {
        let mut g = self.inner.lock().unwrap();
        let Some(ch) = g.running.iter_mut().find(|c| c.guest_pid == pid) else {
            return Err(ESRCH);
        };
        let Some(tx) = ch.ctrl_tx.clone() else {
            return Err(ESRCH);
        };
        match request {
            PTRACE_ATTACH | PTRACE_SEIZE => {
                if ch.ptraced {
                    return Err(EPERM);
                }
                ch.ptraced = true;
                let send_stop = u32::from(request == PTRACE_ATTACH);
                drop(g);
                if let Ok(mut s) = tx.lock() {
                    let _ = s.write_all(&encode_ctrl(
                        CTRL_PTRACE_ATTACH,
                        send_stop,
                        sender_pid as u32,
                        0,
                    ));
                }
                Ok(0)
            }
            PTRACE_CONT | PTRACE_SYSCALL | PTRACE_SINGLESTEP => {
                if !ch.ptraced || !ch.is_currently_stopped {
                    return Err(ESRCH);
                }
                ch.stopped_sig = None;
                ch.is_currently_stopped = false;
                drop(g);
                if let Ok(mut s) = tx.lock() {
                    let _ = s.write_all(&encode_ctrl(
                        CTRL_PTRACE_CONT,
                        data as u32,
                        sender_pid as u32,
                        0,
                    ));
                }
                Ok(0)
            }
            PTRACE_DETACH => {
                if !ch.ptraced {
                    return Err(ESRCH);
                }
                ch.ptraced = false;
                ch.stopped_sig = None;
                ch.is_currently_stopped = false;
                drop(g);
                if let Ok(mut s) = tx.lock() {
                    let _ = s.write_all(&encode_ctrl(
                        CTRL_PTRACE_DETACH,
                        data as u32,
                        sender_pid as u32,
                        0,
                    ));
                }
                Ok(0)
            }
            PTRACE_KILL => {
                if !ch.ptraced {
                    return Err(ESRCH);
                }
                ch.last_signal = SIGKILL as i32;
                ch.stopped_sig = None;
                ch.is_currently_stopped = false;
                drop(g);
                if let Ok(mut s) = tx.lock() {
                    let _ = s.write_all(&encode_ctrl(CTRL_SIGNAL, SIGKILL, sender_pid as u32, 0));
                }
                Ok(0)
            }
            PTRACE_SETOPTIONS => {
                if !ch.ptraced || !ch.is_currently_stopped {
                    return Err(ESRCH);
                }
                if (data & !0x001F_FFFF) != 0 {
                    return Err(EINVAL);
                }
                ch.ptrace_options = data;
                Ok(0)
            }
            PTRACE_INTERRUPT => {
                if !ch.ptraced {
                    return Err(ESRCH);
                }
                drop(g);
                if let Ok(mut s) = tx.lock() {
                    let _ = s.write_all(&encode_ctrl(CTRL_SIGNAL, SIGTRAP, sender_pid as u32, 0));
                }
                Ok(0)
            }
            PTRACE_LISTEN => {
                if !ch.ptraced {
                    return Err(ESRCH);
                }
                Ok(0)
            }
            _ => Err(EIO),
        }
    }

    pub fn ptrace_read(
        &self,
        request: u64,
        pid: i32,
        addr: u64,
        len: usize,
    ) -> Result<Vec<u8>, i32> {
        let (tx, reply_slot, event_msg) = {
            let g = self.inner.lock().unwrap();
            let Some(ch) = g.running.iter().find(|c| c.guest_pid == pid) else {
                return Err(ESRCH);
            };
            if !ch.ptraced || !ch.is_currently_stopped {
                return Err(ESRCH);
            }
            if request == PTRACE_GETEVENTMSG {
                return Ok(ch.ptrace_event_msg.to_le_bytes().to_vec());
            }
            let Some(tx) = ch.ctrl_tx.clone() else {
                return Err(ESRCH);
            };
            (tx, Arc::clone(&ch.ptrace_reply), ch.ptrace_event_msg)
        };
        let _ = event_msg;
        {
            let mut rg = reply_slot.0.lock().unwrap();
            *rg = None;
        }
        if let Ok(mut s) = tx.lock() {
            let hdr = encode_ctrl(CTRL_PTRACE_OP, request as u32, len as u32, 0);
            if s.write_all(&hdr).is_err() || s.write_all(&addr.to_le_bytes()).is_err() {
                return Err(ESRCH);
            }
        }
        let mut rg = reply_slot.0.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while rg.is_none() {
            let now = Instant::now();
            if now >= deadline {
                return Err(ESRCH);
            }
            let (ng, _) = reply_slot.1.wait_timeout(rg, deadline - now).unwrap();
            rg = ng;
        }
        rg.take().unwrap_or(Err(ESRCH))
    }

    pub fn ptrace_write(
        &self,
        request: u64,
        pid: i32,
        addr: u64,
        bytes: &[u8],
    ) -> Result<(), i32> {
        let (tx, reply_slot) = {
            let g = self.inner.lock().unwrap();
            let Some(ch) = g.running.iter().find(|c| c.guest_pid == pid) else {
                return Err(ESRCH);
            };
            if !ch.ptraced || !ch.is_currently_stopped {
                return Err(ESRCH);
            }
            let Some(tx) = ch.ctrl_tx.clone() else {
                return Err(ESRCH);
            };
            (tx, Arc::clone(&ch.ptrace_reply))
        };
        {
            let mut rg = reply_slot.0.lock().unwrap();
            *rg = None;
        }
        if let Ok(mut s) = tx.lock() {
            let hdr = encode_ctrl(CTRL_PTRACE_OP, request as u32, bytes.len() as u32, 1);
            if s.write_all(&hdr).is_err()
                || s.write_all(&addr.to_le_bytes()).is_err()
                || (!bytes.is_empty() && s.write_all(bytes).is_err())
            {
                return Err(ESRCH);
            }
        }
        let mut rg = reply_slot.0.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while rg.is_none() {
            let now = Instant::now();
            if now >= deadline {
                return Err(ESRCH);
            }
            let (ng, _) = reply_slot.1.wait_timeout(rg, deadline - now).unwrap();
            rg = ng;
        }
        rg.take().unwrap_or(Err(ESRCH)).map(|_| ())
    }
}

/// Spawn a Darwin HVF child process via `posix_spawn("--fork-child <fd>")` and
/// register it in `children` and `kernel.known_children`.
pub fn spawn_hvf_fork_child<M: GuestMemory, R: hypercage_abi::ratchet::PrivilegeRatchet>(
    mem: &M,
    kernel: &GuestKernel<R>,
    req: &ForkRequest,
    vvar_addr: u64,
    children: &Arc<HvfChildrenState>,
) -> Result<i32, i32> {
    let (child_regs, x86_regs, fs_base, entry_pc, initial_sp) = match req.child_aarch64_regs {
        Some(aregs) => (aregs, None, 0u64, aregs.pc, aregs.sp),
        None if kernel.config.guest_arch == Arch::X86_64 => {
            let xr = req.child_regs;
            (
                Aarch64Regs::default(),
                Some(xr),
                mem.fs_base(),
                xr.rip,
                xr.rsp,
            )
        }
        None => return Err(ENOSYS),
    };
    kernel.vma.flush_all_shared(mem);
    let (brk_start, brk_current, mmap_top, vmas) = kernel.vma.snapshot_vmas();
    let (shared_raw, shared_vma_fds) = kernel.vma.export_shared_vmas();
    let shared_vmas: Vec<ForkSharedVma> = shared_raw
        .into_iter()
        .map(|(start, len, perms, file_offset, writable, host_path)| ForkSharedVma {
            start,
            len,
            perms,
            file_offset,
            writable,
            host_path,
        })
        .collect();
    let mut pages: Vec<(u64, u8, Vec<u8>)> = Vec::new();
    const CHUNK_PAGES: usize = 64;
    let mut chunk_buf = vec![0u8; (PAGE_SIZE as usize) * CHUNK_PAGES];
    for &(start, len, perms, wipe_on_fork) in &vmas {
        if wipe_on_fork || (!perms.read && !perms.write && !perms.exec) {
            continue;
        }
        // Skip dumping raw page bytes for `MAP_SHARED` file-backed VMAs: the child
        // re-maps the same host FD via `map_shared_file` directly (hardware coherent).
        if shared_vmas.iter().any(|sv| sv.start == start && sv.len == len) {
            continue;
        }
        let mut va = start;
        let end = start.saturating_add(len);
        let pbyte = perms_to_u8(perms);
        while va < end {
            let chunk_len = ((end - va) as usize).min(chunk_buf.len());
            if mem.read_bytes(va, &mut chunk_buf[..chunk_len]).is_ok() {
                let mut off = 0usize;
                while off + (PAGE_SIZE as usize) <= chunk_len {
                    let page = &chunk_buf[off..off + (PAGE_SIZE as usize)];
                    // Fast 8-byte word zero-page check (8x faster than byte scan in debug builds).
                    let non_zero = page
                        .chunks_exact(8)
                        .any(|w| u64::from_ne_bytes(w.try_into().unwrap()) != 0);
                    if non_zero {
                        pages.push((va + off as u64, pbyte, page.to_vec()));
                    }
                    off += PAGE_SIZE as usize;
                }
                va += chunk_len as u64;
            } else {
                // Fall back to per-page reads if a chunk spans an unmapped/protected subrange.
                if mem.read_bytes(va, &mut chunk_buf[..PAGE_SIZE as usize]).is_ok() {
                    let page = &chunk_buf[..PAGE_SIZE as usize];
                    let non_zero = page
                        .chunks_exact(8)
                        .any(|w| u64::from_ne_bytes(w.try_into().unwrap()) != 0);
                    if non_zero {
                        pages.push((va, pbyte, page.to_vec()));
                    }
                }
                va += PAGE_SIZE;
            }
        }
    }
    let (fd_specs, guest_raw_fds) = kernel.fs.export_fork_fd_specs();
    let (sysvipc_blob, sysvipc_shm_fds) = if req.clone_newipc {
        (Vec::new(), Vec::new())
    } else {
        for shmid in kernel.sysvipc.shm_attached_ids() {
            kernel
                .sysvipc
                .shm_adjust_nattch(shmid, 1, kernel.config.pid as i32);
            if let Some(ref p) = *children.parent_ctrl.lock().unwrap() {
                p.send_shm_nattch(shmid, 1, kernel.config.pid as i32);
            }
        }
        kernel.sysvipc.export_fork_snapshot()
    };
    let (bind_mounts, tmpfs_mounts) = kernel.fs.export_fork_mounts();
    let sigactions = kernel.signals.snapshot_actions();
    let new_pid_ns = req.clone_newpid || kernel.pid_ns_for_children.load(Ordering::Acquire);
    let live_pgid = kernel
        .process_hooks
        .as_ref()
        .and_then(|h| h.effective_pgid())
        .unwrap_or(kernel.config.pgid);
    let (child_pid, parent_pid, child_pgid, child_sid) = if new_pid_ns {
        (1u32, 0u32, 1u32, 1u32)
    } else {
        (
            req.child_guest_pid as u32,
            if req.clone_parent {
                kernel.config.ppid
            } else {
                kernel.config.pid
            },
            live_pgid,
            kernel.config.sid,
        )
    };
    let live_root_dir = kernel.fs.root_dir();
    let live_root_writable = kernel.fs.root_writable();
    let mut uns_snap = kernel.user_ns.lock().unwrap().clone();
    let child_in_user_ns = req.clone_newuser || kernel.in_user_ns.load(Ordering::Acquire);
    if req.clone_newuser {
        uns_snap.enter_user_ns();
    }
    let rlim_core = kernel.rlimits.lock().unwrap()[RLIMIT_CORE as usize];
    let effective_subreaper = if kernel.child_subreaper.load(Ordering::Acquire) {
        kernel.config.pid
    } else {
        kernel.ancestor_subreaper_pid
    };
    let ancestor_ctrl_stream: Option<UnixStream> = if req.clone_parent || effective_subreaper != 0 {
        let p_opt = children.parent_ctrl.lock().unwrap().clone();
        if let Some(ref p) = p_opt {
            if req.clone_parent || kernel.ancestor_subreaper_pid != 0 {
                p.send_adopt_child(req.child_guest_pid, live_pgid);
                p.clone_tx()
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    let pipe_max_size = kernel.fs.sysctl_pipe_max_size();
    let nr_open = kernel.fs.sysctl_nr_open();
    let (virt_net_enabled, virt_net_bridge_dir) = if let Some(net) = kernel.fs.virt_net() {
        let dir = net.ensure_fork_bridge_dir();
        (true, dir.to_string_lossy().into_owned())
    } else {
        (false, String::new())
    };

    let snap = HvfForkSnapshot {
        regs: child_regs,
        child_pid,
        parent_pid,
        parent_host_pid: std::process::id() as i32,
        pgid: child_pgid,
        sid: child_sid,
        uid: uns_snap.ruid,
        gid: uns_snap.rgid,
        ram_size: kernel.config.ram_size,
        brk_start,
        brk_current,
        mmap_top,
        vdso_rt_sigreturn_addr: kernel.vdso_rt_sigreturn_addr,
        vvar_addr,
        child_tid_ptr: req.child_tid_ptr,
        set_child_tid: req.set_child_tid,
        clear_child_tid: req.clear_child_tid,
        transparent_root: kernel.config.transparent_root
            && live_root_dir == std::path::Path::new("/"),
        root_writable: live_root_writable,
        allow_io_uring: kernel.config.allow_io_uring,
        allow_container_bpf_keyring: kernel.config.allow_container_bpf_keyring,
        root_dir: live_root_dir.to_string_lossy().into_owned(),
        cwd: kernel.fs.cwd().to_string_lossy().into_owned(),
        exe_path: kernel.config.exe_path.clone(),
        vmas,
        pages,
        fds: fd_specs,
        sigactions,
        x86_regs,
        fs_base,
        container: HvfForkContainerState {
            parent_view_pid: req.child_guest_pid as u32,
            in_user_ns: child_in_user_ns,
            user_ns: uns_snap,
            cap_effective: if req.clone_newuser {
                (1u64 << (hypercage_abi::syscall::CAP_LAST_CAP + 1)) - 1
            } else {
                kernel.cap_effective
            },
            cap_permitted: if req.clone_newuser {
                (1u64 << (hypercage_abi::syscall::CAP_LAST_CAP + 1)) - 1
            } else {
                kernel.cap_permitted
            },
            cap_inheritable: if req.clone_newuser {
                0
            } else {
                kernel.cap_inheritable
            },
            cap_bounding: if req.clone_newuser {
                (1u64 << (hypercage_abi::syscall::CAP_LAST_CAP + 1)) - 1
            } else {
                kernel.cap_bounding
            },
            guest_no_new_privs: kernel.guest_no_new_privs,
            dumpable: kernel.dumpable,
            umask: kernel.umask.load(Ordering::Acquire),
            bind_mounts,
            tmpfs_mounts,
            shared_vmas,
            timer_slack_ns: kernel.timer_slack_ns.load(Ordering::Acquire),
            remaining_timeout_ms: kernel
                .execution_deadline
                .map(|dl| dl.saturating_duration_since(Instant::now()).as_millis().max(1) as u64)
                .unwrap_or(0),
            rlim_core_cur: rlim_core.rlim_cur,
            rlim_core_max: rlim_core.rlim_max,
            pipe_max_size,
            nr_open,
            subreaper_pid: effective_subreaper,
            has_ancestor_ctrl: ancestor_ctrl_stream.is_some(),
            virt_net_enabled,
            virt_net_bridge_dir,
            sysvipc_blob,
            sysvipc_fd_count: sysvipc_shm_fds.len() as u32,
            growsdown_vmas: kernel.vma.growsdown_starts(),
            tsc_mode: kernel.tsc_mode.load(Ordering::Acquire),
            has_fuse_broker: kernel.fs.fuse_broker().is_some(),
            allow_wayland: kernel.fs.capability_policy().allow_wayland,
            ratchet_policy: kernel
                .ratchet
                .export_policy_bytes()
                .and_then(|b| SeatbeltPolicy::decode(&b).ok()),
            fuse_daemon_socket_dir: kernel
                .fs
                .fuse_broker()
                .and_then(|b| b.daemon_socket_dir())
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            fuse_daemon_mounts: kernel
                .fs
                .fuse_broker()
                .map(|b| {
                    b.daemon_socket_mounts()
                        .into_iter()
                        .map(|m| ForkFuseDaemonMount {
                            mountpoint: m.mountpoint,
                            socket_path: m.socket_path.to_string_lossy().into_owned(),
                            flags: m.flags,
                        })
                        .collect()
                })
                .unwrap_or_default(),
        },
    };

    // Stream the fork snapshot over an anonymous in-memory `UnixStream::pair()`
    // rather than a temp file so Darwin `fork()` works even after `pivot_root` +
    // `umount2` + `chroot` have tightened Seatbelt filesystem rules!
    let encoded = snap.encode();
    let (mut snap_tx, snap_rx) = UnixStream::pair().map_err(|e| errno::from_io_error(&e))?;

    let (mut boot_parent, boot_child) = UnixStream::pair().map_err(|e| errno::from_io_error(&e))?;
    let (status_rx, status_tx) = UnixStream::pair().map_err(|e| errno::from_io_error(&e))?;

    let mut transfer_fds: Vec<i32> =
        Vec::with_capacity(3 + guest_raw_fds.len() + shared_vma_fds.len() + sysvipc_shm_fds.len());
    transfer_fds.push(snap_rx.as_raw_fd());
    transfer_fds.push(status_tx.as_raw_fd());
    if let Some(ref anc) = ancestor_ctrl_stream {
        transfer_fds.push(anc.as_raw_fd());
    }
    transfer_fds.extend_from_slice(&guest_raw_fds);
    transfer_fds.extend_from_slice(&shared_vma_fds);
    transfer_fds.extend_from_slice(&sysvipc_shm_fds);

    let first_batch = transfer_fds.len().min(64);
    let hdr = ForkBootstrapHeader {
        child_guest_pid: req.child_guest_pid,
        parent_guest_pid: kernel.config.pid as i32,
        ram_size: kernel.config.ram_size,
        entry_pc,
        initial_sp,
        fd_count: transfer_fds.len() as u32,
        flags: 0,
        payload_len: 0,
    };
    send_fork_bootstrap(boot_parent.as_raw_fd(), &hdr, &[], &transfer_fds[..first_batch])?;

    let exe = std::env::current_exe().map_err(|e| errno::from_io_error(&e))?;
    let host_pid = posix_spawn_fork_child(&exe, boot_child.as_raw_fd(), &[])?;
    drop(boot_child);
    // CRITICAL ON MACOS XNU: keep `snap_rx`, `status_tx`, and `boot_parent` open until
    // the child acknowledges `recvmsg(boot_child)` with 1 byte! Otherwise XNU's `unp_gc` /
    // `unp_dispose` sees in-flight `AF_UNIX` FDs inside a closed sender socket and
    // disconnects them, causing immediate EOF!
    let _ = boot_parent.set_read_timeout(Some(Duration::from_secs(15)));
    let mut ack = [0u8; 1];
    let _ = boot_parent.read_exact(&mut ack);
    // Stream any additional FD batches (>64 open FDs, e.g. `fork09`) with per-batch ACKs.
    let mut sent_fds = first_batch;
    while sent_fds < transfer_fds.len() {
        let next_end = (sent_fds + 64).min(transfer_fds.len());
        hypercage_sys::unix_sendmsg_fds(
            boot_parent.as_raw_fd(),
            b"F",
            &transfer_fds[sent_fds..next_end],
            0,
        )?;
        let _ = boot_parent.read_exact(&mut ack);
        sent_fds = next_end;
    }
    drop(ancestor_ctrl_stream);
    drop(status_tx);
    drop(snap_rx);
    drop(boot_parent);
    // Child has ACKed all SCM_RIGHTS FD batches; drop any parent-side `pending_slave`
    // handles transferred to the child so closing the slave in the child immediately
    // triggers master EOF / POLLHUP / -EIO.
    kernel.fs.release_exported_pty_pending_slaves();
    // Now that the child has acknowledged `recvmsg` and is draining `snap_rx` via
    // `read_to_end`, stream the full snapshot synchronously before returning so a
    // parent that exits immediately after `fork()` (e.g. `prctl03` double-fork)
    // can never truncate the snapshot mid-transfer.
    let _ = snap_tx.set_write_timeout(Some(Duration::from_secs(15)));
    snap_tx
        .write_all(&encoded)
        .map_err(|e| errno::from_io_error(&e))?;
    drop(snap_tx);

    let existing_siblings: Vec<(i32, i32)> = kernel
        .known_child_host_pids
        .lock()
        .unwrap()
        .iter()
        .map(|(&gp, &hp)| (hp, gp))
        .collect();
    if let Some(ref lock_backend) = kernel.config.host_lock_backend {
        lock_backend.register_pid_mapping(host_pid, req.child_guest_pid);
    }
    children.broadcast_pid_map(host_pid, req.child_guest_pid);

    if req.clone_newuser {
        kernel
            .proc_pid_maps
            .lock()
            .unwrap()
            .register_user_ns(req.child_guest_pid as u32);
    }
    let exited_flag = Arc::new(AtomicBool::new(false));
    kernel
        .known_children
        .lock()
        .unwrap()
        .insert(req.child_guest_pid, Arc::clone(&exited_flag));
    kernel
        .known_child_host_pids
        .lock()
        .unwrap()
        .insert(req.child_guest_pid, host_pid);

    if let Some(ref p) = *children.parent_ctrl.lock().unwrap() {
        p.send_descendant(host_pid, req.child_guest_pid, live_pgid);
    }

    children.push_child(
        req.child_guest_pid,
        host_pid,
        live_pgid,
        status_rx,
        exited_flag,
    );
    for (sib_hp, sib_gp) in existing_siblings {
        children.send_pid_map_to_child(req.child_guest_pid, sib_hp, sib_gp);
    }
    if req.clone_vfork {
        children.wait_for_vfork_release(req.child_guest_pid, Duration::from_secs(10));
    }
    Ok(req.child_guest_pid)
}

pub fn handle_hvf_wait4<M: GuestMemory, R: hypercage_abi::ratchet::PrivilegeRatchet>(
    mem: &mut M,
    kernel: &GuestKernel<R>,
    children: &HvfChildrenState,
    req: Wait4Request,
) -> i64 {
    let valid_opts =
        WNOHANG | WUNTRACED | WCONTINUED | 0x2000_0000 | 0x4000_0000 | (0x8000_0000u32 as i32);
    if (req.options & !valid_opts) != 0 {
        return errno::neg(EINVAL);
    }
    if req.pid == i32::MIN {
        return errno::neg(ESRCH);
    }
    let nonblocking = (req.options & WNOHANG) != 0;
    let want_stopped = (req.options & WUNTRACED) != 0;
    let want_continued = (req.options & WCONTINUED) != 0;
    let (want_pid, want_pgid) = if req.pid > 0 {
        (Some(req.pid), None)
    } else if req.pid == 0 {
        (None, Some(kernel.config.pgid))
    } else if req.pid == -1 {
        (None, None)
    } else {
        (None, Some((-req.pid) as u32))
    };
    match children.wait_for(
        want_pid,
        want_pgid,
        nonblocking,
        false,
        true,
        want_stopped,
        want_continued,
        || {
            kernel.is_timed_out()
                || kernel.futex.is_exiting()
                || kernel
                    .signals
                    .has_unblocked_pending(kernel.tid, kernel.sigmask)
        },
    ) {
        Ok(Some((gpid, wstatus))) => {
            let is_stop_or_cont = wstatus == 0xFFFF || (wstatus & 0xFF) == 0x7F;
            if !is_stop_or_cont {
                kernel.known_children.lock().unwrap().remove(&gpid);
                kernel.known_child_host_pids.lock().unwrap().remove(&gpid);
                kernel.child_utime_ticks.fetch_add(1, Ordering::AcqRel);
                kernel.child_stime_ticks.fetch_add(1, Ordering::AcqRel);
            }
            if req.wstatus_ptr != 0 && mem.write_u32(req.wstatus_ptr, wstatus as u32).is_err() {
                return errno::neg(EFAULT);
            }
            if req.rusage_ptr != 0 {
                let _ = mem.zero_bytes(req.rusage_ptr, 144);
            }
            i64::from(gpid)
        }
        Ok(None) => 0,
        Err(e) => errno::neg(e),
    }
}

pub fn handle_hvf_waitid<M: GuestMemory, R: hypercage_abi::ratchet::PrivilegeRatchet>(
    mem: &mut M,
    kernel: &GuestKernel<R>,
    children: &HvfChildrenState,
    req: WaitIdRequest,
) -> i64 {
    if (req.options & (WEXITED | WSTOPPED | WCONTINUED)) == 0 {
        return errno::neg(EINVAL);
    }
    let nonblocking = (req.options & WNOHANG) != 0;
    let nowait = (req.options & WNOWAIT) != 0;
    let want_exited = (req.options & WEXITED) != 0;
    let want_stopped = (req.options & WSTOPPED) != 0;
    let want_continued = (req.options & WCONTINUED) != 0;
    let (want_pid, want_pgid) = match req.idtype {
        P_PID => {
            if req.id <= 0 {
                return errno::neg(EINVAL);
            }
            (Some(req.id), None)
        }
        P_PIDFD => match kernel.fs.pidfd_pid(req.id) {
            Ok(p) => (Some(p), None),
            Err(e) => return errno::neg(e),
        },
        P_PGID => {
            if req.id < 0 {
                return errno::neg(EINVAL);
            }
            (
                None,
                Some(if req.id == 0 {
                    kernel.config.pgid
                } else {
                    req.id as u32
                }),
            )
        }
        P_ALL => (None, None),
        _ => return errno::neg(EINVAL),
    };
    match children.wait_for(
        want_pid,
        want_pgid,
        nonblocking,
        nowait,
        want_exited,
        want_stopped,
        want_continued,
        || {
            kernel.is_timed_out()
                || kernel.futex.is_exiting()
                || kernel
                    .signals
                    .has_unblocked_pending(kernel.tid, kernel.sigmask)
        },
    ) {
        Ok(Some((gpid, wstatus))) => {
            if req.infop != 0 {
                let (si_code, si_status) = if wstatus == 0xFFFF {
                    (CLD_CONTINUED, SIGCONT as i32)
                } else if (wstatus & 0xFF) == 0x7F {
                    (CLD_STOPPED, (wstatus >> 8) & 0xFF)
                } else if (wstatus & 0x7F) == 0 {
                    (CLD_EXITED, (wstatus >> 8) & 0xFF)
                } else if (wstatus & 0x80) != 0 {
                    (CLD_DUMPED, wstatus & 0x7F)
                } else {
                    (CLD_KILLED, wstatus & 0x7F)
                };
                let si = LinuxSigInfo {
                    si_signo: SIGCHLD as i32,
                    si_errno: 0,
                    si_code,
                    si_pid: gpid,
                    si_uid: kernel.config.uid,
                    si_status,
                    si_addr: None,
                    si_value: None,
                    si_sigsys: None,
                };
                if mem.write_bytes(req.infop, &si.to_bytes()).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            if req.rusage_ptr != 0 {
                let _ = mem.zero_bytes(req.rusage_ptr, 144);
            }
            0
        }
        Ok(None) => {
            if req.infop != 0 && mem.zero_bytes(req.infop, LinuxSigInfo::SIZE).is_err() {
                return errno::neg(EFAULT);
            }
            0
        }
        Err(e) => errno::neg(e),
    }
}

pub fn handle_hvf_kill<R: hypercage_abi::ratchet::PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    children: &HvfChildrenState,
    parent_ctrl: Option<&Arc<ParentCtrlLink>>,
    is_inproc_waitable_child: bool,
    req: KillRequest,
) -> i64 {
    let self_pid = kernel.config.pid as i32;
    if req.pid == self_pid {
        if req.signum == 0 {
            return 0;
        }
        let _ = kernel.signals.queue_to_process(PendingSignal {
            signum: req.signum,
            si_code: req.si_code,
            si_pid: self_pid,
            si_uid: kernel.config.uid,
            si_value: req.si_value,
            si_sigsys: None,
        });
        return 0;
    }
    if req.pid > 0 && req.pid == kernel.config.ppid as i32 {
        if req.signum == 0 {
            return 0;
        }
        if is_inproc_waitable_child {
            // Deliver specifically to the parent's TID so the child sharing `SignalState`
            // does not steal the signal intended for its parent (e.g. `clone02`).
            let _ = kernel.signals.queue_to_thread(
                kernel.config.ppid,
                PendingSignal {
                    signum: req.signum,
                    si_code: req.si_code,
                    si_pid: self_pid,
                    si_uid: kernel.config.uid,
                    si_value: req.si_value,
                    si_sigsys: None,
                },
            );
            kernel.fs.event_bus().notify();
            children.notify_waiters();
            return 0;
        }
        if let Some(p) = parent_ctrl {
            p.send_signal(req.signum, self_pid, 0);
            return 0;
        }
    }
    let effective_pgid = kernel
        .process_hooks
        .as_ref()
        .and_then(|h| h.effective_pgid())
        .unwrap_or(kernel.config.pgid);
    if req.pid == 0 || req.pid == -(effective_pgid as i32) {
        let _ = children.kill_pgid(effective_pgid, req.signum as i32, self_pid);
        if let Some(p) = parent_ctrl {
            if req.signum != 0 {
                p.send_signal(req.signum, self_pid, effective_pgid);
            }
        }
        if req.signum != 0 {
            kernel.signals.queue_to_process(PendingSignal {
                signum: req.signum,
                si_code: req.si_code,
                si_pid: self_pid,
                si_uid: kernel.config.uid,
                si_value: req.si_value,
                si_sigsys: None,
            });
        }
        return 0;
    }
    if req.pid == -1 {
        let _ = children.kill_all(req.signum as i32, self_pid);
        return 0;
    }
    if req.pid == i32::MIN {
        return errno::neg(ESRCH);
    }
    if req.pid < -1 {
        let pg = req.pid.unsigned_abs();
        return match children.kill_pgid(pg, req.signum as i32, self_pid) {
            Ok(n) if n > 0 => 0,
            _ => {
                if let Some(p) = parent_ctrl {
                    if req.signum != 0 {
                        p.send_signal(req.signum, self_pid, pg);
                        return 0;
                    }
                }
                errno::neg(ESRCH)
            }
        };
    }
    if req.pid > 0 {
        return match children.kill_child(req.pid, req.signum as i32, self_pid) {
            Ok(()) => 0,
            Err(ESRCH) => {
                if let Some(p) = parent_ctrl {
                    if p.send_signal_to_pid(req.signum, self_pid, req.pid) {
                        return 0;
                    }
                }
                errno::neg(ESRCH)
            }
            Err(e) => errno::neg(e),
        };
    }
    errno::neg(ESRCH)
}

fn apply_fork_mounts_to_sandbox_config(
    cfg: &mut SandboxConfig,
    binds: &[ForkBindMount],
    tmpfs: &[ForkTmpfsMount],
) {
    for b in binds {
        if b.is_old_root {
            continue;
        }
        let spec = hypercage_kernel::MountSpec {
            host_path: PathBuf::from(&b.host_path),
            guest_path: PathBuf::from(&b.guest_path),
        };
        if b.writable {
            cfg.rw_binds.push(spec);
        } else {
            cfg.ro_binds.push(spec);
        }
    }
    for t in tmpfs {
        cfg.tmpfs_mounts.push(PathBuf::from(&t.mount_point));
    }
}

/// Entry point for `hl-rust --fork-child <bootstrap_fd>` on macOS Apple Silicon HVF:
/// restores the parent's sparse memory snapshot, Stage-1 PTEs, `Aarch64Regs`, and
/// `SCM_RIGHTS` FD table inside a fresh `HvfVm`, executes to exit/execve, and sends
/// `(guest_pid, wstatus)` to the parent immediately before parallel VM teardown.
pub fn run_hvf_fork_child(bootstrap_fd: i32) -> Result<i32, SandboxError> {
    let (hdr, _payload, mut files) = recv_fork_bootstrap(bootstrap_fd)
        .map_err(|e| SandboxError::Backend(format!("fork-child bootstrap recv failed: errno {e}")))?;
    // Acknowledge receipt of all `SCM_RIGHTS` FDs so the parent can safely close
    // `boot_parent` and `status_tx` without tripping XNU `unp_gc` socket disposal.
    let _ = hypercage_sys::unix_sendmsg_fds(bootstrap_fd, b"A", &[], 0);
    while files.len() < hdr.fd_count as usize {
        let mut fbuf = [0u8; 16];
        match hypercage_sys::unix_recvmsg_ancillary(bootstrap_fd, &mut fbuf, 0) {
            Ok((_n, _trunc, mut more, _cred)) if !more.is_empty() => {
                files.append(&mut more);
                let _ = hypercage_sys::unix_sendmsg_fds(bootstrap_fd, b"A", &[], 0);
            }
            _ => break,
        }
    }
    if files.len() < 2 {
        return Err(SandboxError::Backend(
            "fork-child bootstrap missing snapshot/status FDs".to_string(),
        ));
    }
    let mut snap_file: File = files.remove(0);
    let status_file: File = files.remove(0);
    let mut raw_snap = Vec::new();
    snap_file
        .read_to_end(&mut raw_snap)
        .map_err(|e| SandboxError::Backend(format!("fork-child snapshot read failed: {e}")))?;
    let snap = HvfForkSnapshot::decode(&raw_snap)
        .map_err(|e| SandboxError::Backend(format!("fork-child snapshot decode failed: errno {e}")))?;
    let mut ancestor_ctrl_file: Option<File> =
        if snap.container.has_ancestor_ctrl && !files.is_empty() {
            Some(files.remove(0))
        } else {
            None
        };
    let sysvipc_shm_files: Vec<Option<File>> = if snap.container.sysvipc_fd_count > 0
        && files.len() >= snap.container.sysvipc_fd_count as usize
    {
        files
            .split_off(files.len() - snap.container.sysvipc_fd_count as usize)
            .into_iter()
            .map(Some)
            .collect()
    } else {
        Vec::new()
    };
    let shared_vma_files: Vec<File> =
        if !snap.container.shared_vmas.is_empty() && files.len() >= snap.container.shared_vmas.len()
        {
            files.split_off(files.len() - snap.container.shared_vmas.len())
        } else {
            Vec::new()
        };

    if let Some(xregs) = snap.x86_regs {
        let vm = DarwinUserX86Vm::new(snap.ram_size)
            .map_err(|e| SandboxError::Backend(e.to_string()))?;
        let mut vcpu = vm
            .spawn_vcpu()
            .map_err(|e| SandboxError::Backend(e.to_string()))?;
        // Mark the entire arena `PROT_NONE` before restoring live VMAs so unmapped holes
        // (e.g. `munmap` before `fork` in LTP `munmap01`) fault cleanly with `SIGSEGV`.
        let arena_base = vcpu.user_va_base();
        let _ = vcpu.unmap_pages(arena_base, snap.ram_size);
        let mut init_maps = Vec::with_capacity(snap.vmas.len());
        for (idx, &(start, len, perms, _)) in snap.vmas.iter().enumerate() {
            if perms.read || perms.write || perms.exec {
                vcpu.map_pages(start, len, PagePerms::USER_RW)
                    .map_err(|e| SandboxError::Backend(format!("fork-child map_pages rw: {e}")))?;
            }
            let label = if idx == 0 || start < snap.brk_start {
                snap.exe_path.clone()
            } else {
                "fork-vma".to_string()
            };
            init_maps.push(InitialMapping {
                start,
                len,
                perms,
                label,
            });
        }
        for (va, _pb, data) in &snap.pages {
            vcpu.write_bytes(*va, data)
                .map_err(|e| SandboxError::Backend(format!("fork-child write_bytes: {e}")))?;
        }
        for &(start, len, perms, _) in &snap.vmas {
            if perms.read || perms.write || perms.exec {
                vcpu.map_pages(start, len, perms)
                    .map_err(|e| SandboxError::Backend(format!("fork-child protect: {e}")))?;
            } else {
                let _ = vcpu.unmap_pages(start, len);
            }
        }
        let _ = vcpu.set_fs_base(snap.fs_base);

        let mut cfg = if snap.transparent_root {
            SandboxConfig::transparent()
        } else {
            SandboxConfig::new(PathBuf::from(&snap.root_dir))
        };
        cfg.root_writable = snap.root_writable;
        cfg.initial_cwd = PathBuf::from(&snap.cwd);
        cfg.ram_size = snap.ram_size;
        cfg.stdio = StdioMode::InheritHost;
        apply_fork_mounts_to_sandbox_config(
            &mut cfg,
            &snap.container.bind_mounts,
            &snap.container.tmpfs_mounts,
        );

        let mut kcfg = if snap.transparent_root {
            KernelConfig::transparent()
        } else {
            KernelConfig::new(PathBuf::from(&snap.root_dir))
        };
        kcfg.guest_arch = Arch::X86_64;
        kcfg.root_writable = snap.root_writable;
        kcfg.initial_cwd = PathBuf::from(&snap.cwd);
        kcfg.pid = snap.child_pid;
        kcfg.ppid = snap.parent_pid;
        kcfg.pgid = snap.pgid;
        kcfg.sid = snap.sid;
        kcfg.uid = snap.uid;
        kcfg.gid = snap.gid;
        kcfg.ram_size = snap.ram_size;
        kcfg.exe_path = snap.exe_path.clone();
        kcfg.allow_io_uring = snap.allow_io_uring;
        kcfg.allow_container_bpf_keyring = snap.allow_container_bpf_keyring;
        if snap.container.has_fuse_broker || !snap.container.fuse_daemon_mounts.is_empty() {
            let broker = Arc::new(crate::FuseBroker::new());
            if !snap.container.fuse_daemon_socket_dir.is_empty() {
                broker.set_daemon_socket_dir(PathBuf::from(&snap.container.fuse_daemon_socket_dir));
            }
            for dm in &snap.container.fuse_daemon_mounts {
                let _ = hypercage_kernel::attach_remote_fuse_mount(
                    &broker,
                    &dm.mountpoint,
                    PathBuf::from(&dm.socket_path),
                    dm.flags,
                );
            }
            kcfg.fuse_broker = Some(broker);
        }
        if snap.container.allow_wayland {
            kcfg.capability_policy.allow_wayland = true;
        }
        if snap.allow_io_uring || snap.container.virt_net_enabled {
            kcfg.no_net = false;
            let vnet = VirtNetContext::default_isolated();
            if !snap.container.virt_net_bridge_dir.is_empty() {
                vnet.set_inherited_fork_bridge_dir(std::path::PathBuf::from(
                    &snap.container.virt_net_bridge_dir,
                ));
            }
            kcfg.virt_net = Some(vnet);
        }
        let lock_backend = Arc::new(LinuxHostFileLockBackend::new());
        if snap.parent_host_pid > 0 {
            lock_backend.register_pid_mapping(snap.parent_host_pid, snap.parent_pid as i32);
        }
        kcfg.host_lock_backend = Some(lock_backend);

        let loaded = LoadedImage {
            arch: Arch::X86_64,
            entry_rip: xregs.rip,
            initial_rsp: xregs.rsp,
            brk_start: snap.brk_start,
            mmap_top: snap.mmap_top,
            stack_bottom: xregs.rsp & !0xFFF,
            stack_top: snap.mmap_top,
            vvar_addr: snap.vvar_addr,
            vdso_addr: 0,
            vdso_rt_sigreturn_addr: snap.vdso_rt_sigreturn_addr,
            interp_base: None,
            initial_mappings: init_maps,
        };
        let child_ratchet = match snap.container.ratchet_policy.clone() {
            Some(pol) => HostPrivilegeRatchet::from_seatbelt_policy(pol),
            None => HostPrivilegeRatchet::new(),
        };
        let mut kernel =
            GuestKernel::new(kcfg, &loaded, StdioMode::InheritHost, child_ratchet)?;
        let pid_base = (((std::process::id() as i32) & 0x3FFF) * 64) + 100_000;
        kernel.next_child_pid.store(pid_base, Ordering::Release);
        if !snap.container.sysvipc_blob.is_empty() {
            kernel
                .sysvipc
                .import_fork_snapshot(&snap.container.sysvipc_blob, sysvipc_shm_files);
        }
        kernel.signals.restore_actions(&snap.sigactions);
        kernel.vma.set_brk_current(snap.brk_current);
        for (sv, file) in snap
            .container
            .shared_vmas
            .iter()
            .zip(shared_vma_files.into_iter())
        {
            let host_direct = vcpu
                .map_shared_file(sv.start, sv.len, file.as_raw_fd(), sv.file_offset, sv.writable)
                .unwrap_or(false);
            if host_direct {
                let _ = vcpu.map_pages(sv.start, sv.len, sv.perms);
            }
            kernel.vma.attach_fork_shared_vma(
                sv.start,
                sv.len,
                sv.perms,
                Arc::new(file),
                PathBuf::from(&sv.host_path),
                sv.file_offset,
                sv.writable,
                host_direct,
            );
        }
        kernel
            .fs
            .import_fork_fd_specs_with_pidns(&snap.fds, files, snap.child_pid == 1);
        kernel
            .fs
            .import_fork_mounts(&snap.container.bind_mounts, &snap.container.tmpfs_mounts);
        kernel
            .in_user_ns
            .store(snap.container.in_user_ns, Ordering::Release);
        *kernel.user_ns.lock().unwrap() = snap.container.user_ns.clone();
        kernel.fs.set_user_ns(Arc::clone(&kernel.user_ns));
        kernel.cap_effective = snap.container.cap_effective;
        kernel.cap_permitted = snap.container.cap_permitted;
        kernel.cap_inheritable = snap.container.cap_inheritable;
        kernel.cap_bounding = snap.container.cap_bounding;
        kernel.guest_no_new_privs = snap.container.guest_no_new_privs;
        kernel.dumpable = snap.container.dumpable;
        kernel.umask.store(snap.container.umask, Ordering::Release);
        kernel
            .timer_slack_ns
            .store(snap.container.timer_slack_ns, Ordering::Release);
        kernel
            .default_timer_slack_ns
            .store(snap.container.timer_slack_ns, Ordering::Release);
        if snap.container.remaining_timeout_ms > 0 {
            let dl = Instant::now() + Duration::from_millis(snap.container.remaining_timeout_ms);
            kernel.execution_deadline = Some(dl);
        }
        {
            let mut rl = kernel.rlimits.lock().unwrap();
            rl[RLIMIT_CORE as usize].rlim_cur = snap.container.rlim_core_cur;
            rl[RLIMIT_CORE as usize].rlim_max = snap.container.rlim_core_max;
        }
        kernel.fs.set_sysctl_pipe_max_size(snap.container.pipe_max_size);
        kernel.fs.set_sysctl_nr_open(snap.container.nr_open);
        kernel.ancestor_subreaper_pid = snap.container.subreaper_pid;
        kernel.parent_ns_pid = if snap.container.parent_view_pid != 0 {
            snap.container.parent_view_pid as i32
        } else {
            snap.child_pid as i32
        };
        if snap.vvar_addr != 0 {
            let _ = populate_vcpu_vvar(&mut vcpu, snap.vvar_addr, snap.child_pid, snap.child_pid);
        }
        for &gd_va in &snap.container.growsdown_vmas {
            kernel.vma.mark_vma_growsdown(gd_va);
        }
        if snap.container.tsc_mode == 2 {
            kernel.tsc_mode.store(2, Ordering::Release);
            vcpu.set_tsc_sigsegv(true);
        }
        if snap.set_child_tid && snap.child_tid_ptr != 0 {
            let _ = vcpu.write_u32(snap.child_tid_ptr, snap.child_pid);
        }
        if snap.clear_child_tid && snap.child_tid_ptr != 0 {
            kernel.clear_child_tid = snap.child_tid_ptr;
        }

        let children = HvfChildrenState::new();
        let local_pgid = Arc::new(AtomicU32::new(snap.pgid));
        let runtime = Arc::new(HvfLocalRuntime {
            pid: snap.child_pid,
            ppid: Arc::new(AtomicU32::new(snap.parent_pid)),
            subreaper_pid: snap.container.subreaper_pid,
            uid: snap.uid,
            pgid: Arc::clone(&local_pgid),
            signals: Arc::clone(&kernel.signals),
            event_bus: kernel.fs.event_bus(),
            futex: Arc::clone(&kernel.futex),
            kicker: vcpu.kicker(),
            lock_backend: kernel.config.host_lock_backend.clone(),
            fs: Some(kernel.fs.clone()),
            child_wstatus: Some(Arc::clone(&kernel.known_child_wstatus)),
            sysvipc: Some(Arc::clone(&kernel.sysvipc)),
        });
        let anc_reader = ancestor_ctrl_file
            .as_ref()
            .and_then(|f| f.try_clone().ok());
        let parent_ctrl = ParentCtrlLink::start_with_ancestor(
            status_file,
            anc_reader,
            Arc::clone(&runtime),
            Arc::clone(&children),
        );
        if let Some(ref p) = parent_ctrl {
            p.set_shared_mem(vcpu.shared_memory());
        }

        vcpu.enter_user_with_regs(&VcpuRegs::X86_64(xregs))
            .map_err(SandboxError::Backend)?;
        let exit_code = run_darwin_x86_loop_internal(
            &mut vcpu,
            &mut kernel,
            Some(&cfg),
            snap.vvar_addr,
            Some(Arc::clone(&children)),
            Some(runtime),
            parent_ctrl.clone(),
        )?;
        if snap.container.subreaper_pid == 0 && exit_code != 0 {
            let _ = children.kill_all(9, snap.child_pid as i32);
        }
        let term_sig = kernel.exit_group_signal.load(Ordering::Acquire);
        let wstatus = if term_sig > 0 {
            (term_sig & 0x7F) | kernel.core_dump_wstatus_bit(term_sig)
        } else {
            (exit_code & 0xFF) << 8
        };
        let report_pid = if snap.container.parent_view_pid != 0 {
            snap.container.parent_view_pid as i32
        } else {
            snap.child_pid as i32
        };
        if let Some(ref p) = parent_ctrl {
            p.set_shared_mem(None);
            for shmid in kernel.sysvipc.shm_attached_ids() {
                p.send_shm_nattch(shmid, -1, report_pid);
            }
            p.send_exit(report_pid, wstatus);
        }
        if let Some(ref mut anc) = ancestor_ctrl_file {
            let _ = anc.write_all(&encode_ctrl(
                CTRL_ADOPT_EXIT,
                report_pid as u32,
                wstatus as u32,
                snap.pgid,
            ));
        }
        drop(ancestor_ctrl_file);
        drop(parent_ctrl);
        return Ok(exit_code);
    }

    let vm = HvfVm::new(HvfConfig {
        ram_size: snap.ram_size,
        ..HvfConfig::default()
    })
    .map_err(|e| SandboxError::Backend(e.to_string()))?;
    let mut vcpu = vm
        .spawn_vcpu()
        .map_err(|e| SandboxError::Backend(e.to_string()))?;

    // Map all VMA ranges first with exact W^X permissions, then copy saved non-zero pages.
    let mut init_maps = Vec::with_capacity(snap.vmas.len());
    for (idx, &(start, len, perms, _)) in snap.vmas.iter().enumerate() {
        if perms.read || perms.write || perms.exec {
            vcpu.map_pages(start, len, perms)
                .map_err(|e| SandboxError::Backend(format!("fork-child map_pages: {e}")))?;
        }
        let label = if idx == 0 || start < snap.brk_start {
            snap.exe_path.clone()
        } else {
            "fork-vma".to_string()
        };
        init_maps.push(InitialMapping {
            start,
            len,
            perms,
            label,
        });
    }
    for (va, _pb, data) in &snap.pages {
        vcpu.write_bytes(*va, data)
            .map_err(|e| SandboxError::Backend(format!("fork-child write_bytes: {e}")))?;
    }

    let mut cfg = if snap.transparent_root {
        SandboxConfig::transparent()
    } else {
        SandboxConfig::new(PathBuf::from(&snap.root_dir))
    };
    cfg.root_writable = snap.root_writable;
    cfg.initial_cwd = PathBuf::from(&snap.cwd);
    cfg.ram_size = snap.ram_size;
    cfg.stdio = StdioMode::InheritHost;
    apply_fork_mounts_to_sandbox_config(
        &mut cfg,
        &snap.container.bind_mounts,
        &snap.container.tmpfs_mounts,
    );

    let mut kcfg = if snap.transparent_root {
        KernelConfig::transparent()
    } else {
        KernelConfig::new(PathBuf::from(&snap.root_dir))
    };
    kcfg.guest_arch = Arch::Aarch64;
    kcfg.root_writable = snap.root_writable;
    kcfg.initial_cwd = PathBuf::from(&snap.cwd);
    kcfg.pid = snap.child_pid;
    kcfg.ppid = snap.parent_pid;
    kcfg.pgid = snap.pgid;
    kcfg.sid = snap.sid;
    kcfg.uid = snap.uid;
    kcfg.gid = snap.gid;
    kcfg.ram_size = snap.ram_size;
    kcfg.exe_path = snap.exe_path.clone();
    kcfg.allow_io_uring = snap.allow_io_uring;
    kcfg.allow_container_bpf_keyring = snap.allow_container_bpf_keyring;
    if snap.container.has_fuse_broker || !snap.container.fuse_daemon_mounts.is_empty() {
        let broker = Arc::new(crate::FuseBroker::new());
        if !snap.container.fuse_daemon_socket_dir.is_empty() {
            broker.set_daemon_socket_dir(PathBuf::from(&snap.container.fuse_daemon_socket_dir));
        }
        for dm in &snap.container.fuse_daemon_mounts {
            let _ = hypercage_kernel::attach_remote_fuse_mount(
                &broker,
                &dm.mountpoint,
                PathBuf::from(&dm.socket_path),
                dm.flags,
            );
        }
        kcfg.fuse_broker = Some(broker);
    }
    if snap.container.allow_wayland {
        kcfg.capability_policy.allow_wayland = true;
    }
    if snap.allow_io_uring || snap.container.virt_net_enabled {
        kcfg.no_net = false;
        let vnet = VirtNetContext::default_isolated();
        if !snap.container.virt_net_bridge_dir.is_empty() {
            vnet.set_inherited_fork_bridge_dir(std::path::PathBuf::from(
                &snap.container.virt_net_bridge_dir,
            ));
        }
        kcfg.virt_net = Some(vnet);
    }
    let lock_backend = Arc::new(LinuxHostFileLockBackend::new());
    if snap.parent_host_pid > 0 {
        lock_backend.register_pid_mapping(snap.parent_host_pid, snap.parent_pid as i32);
    }
    kcfg.host_lock_backend = Some(lock_backend);

    let loaded = LoadedImage {
        arch: Arch::Aarch64,
        entry_rip: snap.regs.pc,
        initial_rsp: snap.regs.sp,
        brk_start: snap.brk_start,
        mmap_top: snap.mmap_top,
        stack_bottom: snap.regs.sp & !0xFFF,
        stack_top: snap.mmap_top,
        vvar_addr: snap.vvar_addr,
        vdso_addr: 0,
        vdso_rt_sigreturn_addr: snap.vdso_rt_sigreturn_addr,
        interp_base: None,
        initial_mappings: init_maps,
    };
    let child_ratchet = match snap.container.ratchet_policy.clone() {
        Some(pol) => HostPrivilegeRatchet::from_seatbelt_policy(pol),
        None => HostPrivilegeRatchet::new(),
    };
    let mut kernel =
        GuestKernel::new(kcfg, &loaded, StdioMode::InheritHost, child_ratchet)?;
    // Give each forked HVF child a disjoint guest child-PID range seeded from its unique
    // host OS PID so sibling subprocesses (e.g. `kill10`) never allocate colliding guest PIDs.
    let pid_base = (((std::process::id() as i32) & 0x3FFF) * 64) + 100_000;
    kernel
        .next_child_pid
        .store(pid_base, Ordering::Release);
    if !snap.container.sysvipc_blob.is_empty() {
        kernel
            .sysvipc
            .import_fork_snapshot(&snap.container.sysvipc_blob, sysvipc_shm_files);
    }
    kernel.signals.restore_actions(&snap.sigactions);
    kernel.vma.set_brk_current(snap.brk_current);
    for (sv, file) in snap
        .container
        .shared_vmas
        .iter()
        .zip(shared_vma_files.into_iter())
    {
        let host_direct = vcpu
            .map_shared_file(sv.start, sv.len, file.as_raw_fd(), sv.file_offset, sv.writable)
            .unwrap_or(false);
        if host_direct {
            let _ = vcpu.map_pages(sv.start, sv.len, sv.perms);
        } else {
            use std::os::unix::fs::FileExt;
            let mut buf = vec![0u8; sv.len as usize];
            let mut off = 0usize;
            while off < buf.len() {
                match file.read_at(&mut buf[off..], sv.file_offset + off as u64) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => off += n,
                }
            }
            if vcpu.map_pages(sv.start, sv.len, PagePerms::USER_RW).is_ok() {
                let _ = vcpu.write_bytes(sv.start, &buf);
                if sv.perms != PagePerms::USER_RW {
                    let _ = vcpu.map_pages(sv.start, sv.len, sv.perms);
                }
            }
        }
        kernel.vma.attach_fork_shared_vma(
            sv.start,
            sv.len,
            sv.perms,
            Arc::new(file),
            PathBuf::from(&sv.host_path),
            sv.file_offset,
            sv.writable,
            host_direct,
        );
    }
    kernel.fs.import_fork_fd_specs(&snap.fds, files);
    kernel
        .fs
        .import_fork_mounts(&snap.container.bind_mounts, &snap.container.tmpfs_mounts);
    kernel
        .in_user_ns
        .store(snap.container.in_user_ns, Ordering::Release);
    *kernel.user_ns.lock().unwrap() = snap.container.user_ns.clone();
    kernel.fs.set_user_ns(Arc::clone(&kernel.user_ns));
    kernel.cap_effective = snap.container.cap_effective;
    kernel.cap_permitted = snap.container.cap_permitted;
    kernel.cap_inheritable = snap.container.cap_inheritable;
    kernel.cap_bounding = snap.container.cap_bounding;
    kernel.guest_no_new_privs = snap.container.guest_no_new_privs;
    kernel.dumpable = snap.container.dumpable;
    kernel.umask.store(snap.container.umask, Ordering::Release);
    kernel.parent_ns_pid = if snap.container.parent_view_pid != 0 {
        snap.container.parent_view_pid as i32
    } else {
        snap.child_pid as i32
    };
    if snap.vvar_addr != 0 {
        let _ = populate_vcpu_vvar(&mut vcpu, snap.vvar_addr, snap.child_pid, snap.child_pid);
    }
    for &gd_va in &snap.container.growsdown_vmas {
        kernel.vma.mark_vma_growsdown(gd_va);
    }
    if snap.set_child_tid && snap.child_tid_ptr != 0 {
        let _ = vcpu.write_u32(snap.child_tid_ptr, snap.child_pid);
    }
    if snap.clear_child_tid && snap.child_tid_ptr != 0 {
        kernel.clear_child_tid = snap.child_tid_ptr;
    }

    let children = HvfChildrenState::new();
    let local_pgid = Arc::new(AtomicU32::new(snap.pgid));
    let runtime = Arc::new(HvfLocalRuntime {
        pid: snap.child_pid,
        ppid: Arc::new(AtomicU32::new(snap.parent_pid)),
        subreaper_pid: snap.container.subreaper_pid,
        uid: snap.uid,
        pgid: Arc::clone(&local_pgid),
        signals: Arc::clone(&kernel.signals),
        event_bus: kernel.fs.event_bus(),
        futex: Arc::clone(&kernel.futex),
        kicker: vcpu.kicker(),
        lock_backend: kernel.config.host_lock_backend.clone(),
        fs: Some(kernel.fs.clone()),
        child_wstatus: Some(Arc::clone(&kernel.known_child_wstatus)),
        sysvipc: Some(Arc::clone(&kernel.sysvipc)),
    });
    let parent_ctrl =
        ParentCtrlLink::start(status_file, Arc::clone(&runtime), Arc::clone(&children));
    if let Some(ref p) = parent_ctrl {
        p.set_shared_mem(vcpu.shared_memory());
    }

    vcpu.enter_user_with_regs(&VcpuRegs::Aarch64(snap.regs))
        .map_err(SandboxError::Backend)?;
    let exit_code = run_hvf_aarch64_loop_internal(
        &mut vcpu,
        &mut kernel,
        Some(&cfg),
        snap.vvar_addr,
        Some(children),
        Some(runtime),
        parent_ctrl.clone(),
    )?;

    // Notify parent immediately BEFORE tearing down the HVF VM!
    let term_sig = kernel.exit_group_signal.load(Ordering::Acquire);
    let wstatus = if term_sig > 0 {
        (term_sig & 0x7F) | kernel.core_dump_wstatus_bit(term_sig)
    } else {
        (exit_code & 0xFF) << 8
    };
    let report_pid = if snap.container.parent_view_pid != 0 {
        snap.container.parent_view_pid as i32
    } else {
        snap.child_pid as i32
    };
    if let Some(ref p) = parent_ctrl {
        p.set_shared_mem(None);
        for shmid in kernel.sysvipc.shm_attached_ids() {
            p.send_shm_nattch(shmid, -1, report_pid);
        }
        p.send_exit(report_pid, wstatus);
    }
    if let Some(ref mut anc) = ancestor_ctrl_file {
        let _ = anc.write_all(&encode_ctrl(
            CTRL_ADOPT_EXIT,
            report_pid as u32,
            wstatus as u32,
            snap.pgid,
        ));
    }
    drop(ancestor_ctrl_file);
    drop(parent_ctrl);
    Ok(exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hvf_fork_snapshot_roundtrip_preserves_regs_vmas_pages_and_fds() {
        let mut regs = Aarch64Regs::default();
        regs.x[0] = 0;
        regs.x[29] = 0xDEAD_BEEF;
        regs.sp = 0x03FF_0000;
        regs.pc = 0x0040_1234;
        regs.tpidr_el0 = 0x03E0_0040;
        let snap = HvfForkSnapshot {
            regs,
            child_pid: 1001,
            parent_pid: 1000,
            parent_host_pid: 4242,
            pgid: 1000,
            sid: 1000,
            uid: 501,
            gid: 20,
            ram_size: 64 * 1024 * 1024,
            brk_start: 0x0050_0000,
            brk_current: 0x0051_0000,
            mmap_top: 0x03D0_0000,
            vdso_rt_sigreturn_addr: 0x03FF_E040,
            vvar_addr: 0x03FF_D000,
            child_tid_ptr: 0x03E0_0080,
            set_child_tid: true,
            clear_child_tid: true,
            transparent_root: true,
            root_writable: true,
            allow_io_uring: true,
            allow_container_bpf_keyring: true,
            root_dir: "/".into(),
            cwd: "/tmp".into(),
            exe_path: "/bin/bash".into(),
            vmas: vec![(0x0040_0000, 4096, PagePerms::USER_RX, false)],
            pages: vec![(0x0040_0000, perms_to_u8(PagePerms::USER_RX), vec![0xAA; 4096])],
            fds: vec![ForkFdSpec {
                guest_fd: 3,
                kind: ForkFdKind::PipeWrite,
                cloexec: false,
                status_flags: 1,
                writable: true,
                vpath: String::new(),
                hpath: String::new(),
                scm_index: Some(0),
            }],
            sigactions: vec![(
                10,
                LinuxSigAction {
                    sa_handler: 0x0040_2000,
                    sa_flags: 0x0400_0000,
                    sa_restorer: 0x03FF_E040,
                    sa_mask: 0,
                },
            )],
            x86_regs: None,
            fs_base: 0,
            container: HvfForkContainerState {
                parent_view_pid: 1001,
                user_ns: UserNsState::new(501, 20),
                ..HvfForkContainerState::default()
            },
        };
        let wire = snap.encode();
        let dec = HvfForkSnapshot::decode(&wire).expect("decode snapshot");
        assert_eq!(dec.regs.x[29], 0xDEAD_BEEF);
        assert_eq!(dec.regs.tpidr_el0, 0x03E0_0040);
        assert_eq!(dec.child_pid, 1001);
        assert_eq!(dec.brk_current, 0x0051_0000);
        assert_eq!(dec.pages.len(), 1);
        assert_eq!(dec.fds.len(), 1);
        assert_eq!(dec.fds[0].kind, ForkFdKind::PipeWrite);
        assert_eq!(dec.fds[0].scm_index, Some(0));
    }

    #[test]
    fn hvf_fork_bidirectional_ctrl_over_scm_rights_works() {
        let (boot_parent, boot_child) = UnixStream::pair().expect("boot pair");
        let (status_rx, status_tx) = UnixStream::pair().expect("status pair");

        let hdr = ForkBootstrapHeader {
            child_guest_pid: 2002,
            parent_guest_pid: 2001,
            ram_size: 64 * 1024 * 1024,
            entry_pc: 0x0040_1000,
            initial_sp: 0x03FF_0000,
            fd_count: 1,
            flags: 0,
            payload_len: 0,
        };
        send_fork_bootstrap(boot_parent.as_raw_fd(), &hdr, &[], &[status_tx.as_raw_fd()])
            .expect("send_fork_bootstrap");
        drop(status_tx);

        let (_rx_hdr, _payload, mut files) =
            recv_fork_bootstrap(boot_child.as_raw_fd()).expect("recv_fork_bootstrap");
        assert_eq!(files.len(), 1);
        let status_file = files.remove(0);

        // Parent side
        let p_bus = EventBus::new();
        let p_sigs = Arc::new(SignalState::new(2001, Arc::clone(&p_bus)));
        let p_futex = Arc::new(FutexTable::new());
        let p_rt = Arc::new(HvfLocalRuntime {
            pid: 2001,
            ppid: Arc::new(AtomicU32::new(1)),
            subreaper_pid: 0,
            uid: 0,
            pgid: Arc::new(AtomicU32::new(2001)),
            signals: Arc::clone(&p_sigs),
            event_bus: Arc::clone(&p_bus),
            futex: Arc::clone(&p_futex),
            kicker: HvfVcpuKicker::default(),
            lock_backend: None,
            fs: None,
            child_wstatus: None,
            sysvipc: None,
        });
        let p_children = HvfChildrenState::new();
        p_children.attach_runtime(Arc::clone(&p_rt), None);
        let exited = Arc::new(AtomicBool::new(false));
        p_children.push_child(2002, 0, 2001, status_rx, Arc::clone(&exited));

        // Child side
        let c_bus = EventBus::new();
        let c_sigs = Arc::new(SignalState::new(2002, Arc::clone(&c_bus)));
        let c_futex = Arc::new(FutexTable::new());
        let c_pgid = Arc::new(AtomicU32::new(2001));
        let c_rt = Arc::new(HvfLocalRuntime {
            pid: 2002,
            ppid: Arc::new(AtomicU32::new(2001)),
            subreaper_pid: 0,
            uid: 0,
            pgid: Arc::clone(&c_pgid),
            signals: Arc::clone(&c_sigs),
            event_bus: Arc::clone(&c_bus),
            futex: Arc::clone(&c_futex),
            kicker: HvfVcpuKicker::default(),
            lock_backend: None,
            fs: None,
            child_wstatus: None,
            sysvipc: None,
        });
        let c_children = HvfChildrenState::new();
        let parent_ctrl = ParentCtrlLink::start(status_file, Arc::clone(&c_rt), Arc::clone(&c_children))
            .expect("ParentCtrlLink::start");

        // 1. Parent -> Child CTRL_FUTEX_WAKE wakes child blocked in FutexTable::wait!
        let c_futex_w = Arc::clone(&c_futex);
        let c_sigs_w = Arc::clone(&c_sigs);
        let waiter = std::thread::spawn(move || {
            c_futex_w.wait(
                || Ok(0),
                0x5E93_04C0,
                0,
                FUTEX_BITSET_MATCH_ANY,
                Some(Duration::from_secs(2)),
                &c_sigs_w,
                2002,
                0,
            )
        });
        std::thread::sleep(Duration::from_millis(15));
        let woken = p_children.broadcast_futex_wake(0x5E93_04C0, 1);
        assert_eq!(woken, 1, "parent -> child CTRL_FUTEX_WAKE must wake 1 waiter");
        assert_eq!(waiter.join().unwrap(), 0, "child futex_wait must return 0");

        // 2. Parent -> Child CTRL_SIGNAL delivers SIGUSR1 to child!
        p_children.kill_child(2002, 10, 2001).expect("kill_child");
        let dl = Instant::now() + Duration::from_secs(1);
        while !c_sigs.has_unblocked_pending(2002, 0) && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            c_sigs.has_unblocked_pending(2002, 0),
            "parent -> child CTRL_SIGNAL must arrive in child SignalState"
        );

        // 3. Child -> Parent CTRL_SIGNAL delivers SIGUSR2 to parent!
        parent_ctrl.send_signal(12, 2002, 0);
        let dl2 = Instant::now() + Duration::from_secs(1);
        while !p_sigs.has_unblocked_pending(2001, 0) && Instant::now() < dl2 {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            p_sigs.has_unblocked_pending(2001, 0),
            "child -> parent CTRL_SIGNAL must arrive in parent SignalState"
        );

        // 4. Child -> Parent CTRL_STOP & CTRL_CONT report CLD_STOPPED / CLD_CONTINUED!
        parent_ctrl.send_stop(2002, 19);
        let st_nowait = p_children
            .wait_for(Some(2002), None, false, true, false, true, false, || false)
            .expect("wait_for WSTOPPED|WNOWAIT");
        assert_eq!(st_nowait, Some((2002, (19 << 8) | 0x7F)));
        let st_consume = p_children
            .wait_for(Some(2002), None, false, false, false, true, false, || false)
            .expect("wait_for WSTOPPED");
        assert_eq!(st_consume, Some((2002, (19 << 8) | 0x7F)));

        parent_ctrl.send_cont(2002, 18);
        let cont = p_children
            .wait_for(Some(2002), None, false, false, false, false, true, || false)
            .expect("wait_for WCONTINUED");
        assert_eq!(cont, Some((2002, 0xFFFF)));

        // 5. Child -> Parent CTRL_EXIT reports exact wstatus!
        parent_ctrl.send_exit(2002, 42 << 8);
        drop(parent_ctrl);
        let res = p_children
            .wait_for(Some(2002), None, false, false, true, false, false, || false)
            .expect("wait_for");
        assert_eq!(res, Some((2002, 42 << 8)));
    }

    #[test]
    fn fork_mounts_copy_preserves_ro_rw_and_tmpfs_for_child_execve() {
        let mut cfg = SandboxConfig::new(PathBuf::from("/sysroot"));
        let binds = vec![
            ForkBindMount {
                host_path: "/nix/store".into(),
                guest_path: "/nix/store".into(),
                writable: false,
                is_old_root: false,
            },
            ForkBindMount {
                host_path: "/private/tmp/work".into(),
                guest_path: "/tmp".into(),
                writable: true,
                is_old_root: false,
            },
            ForkBindMount {
                host_path: "/old".into(),
                guest_path: "/oldroot".into(),
                writable: false,
                is_old_root: true,
            },
        ];
        let tmpfs = vec![ForkTmpfsMount {
            mount_point: "/run".into(),
            writable: true,
            entries: Vec::new(),
        }];
        apply_fork_mounts_to_sandbox_config(&mut cfg, &binds, &tmpfs);
        assert_eq!(cfg.ro_binds.len(), 1);
        assert_eq!(cfg.ro_binds[0].host_path, PathBuf::from("/nix/store"));
        assert_eq!(cfg.ro_binds[0].guest_path, PathBuf::from("/nix/store"));
        assert_eq!(cfg.rw_binds.len(), 1);
        assert_eq!(cfg.rw_binds[0].host_path, PathBuf::from("/private/tmp/work"));
        assert_eq!(cfg.rw_binds[0].guest_path, PathBuf::from("/tmp"));
        assert_eq!(cfg.tmpfs_mounts, vec![PathBuf::from("/run")]);
    }

    #[test]
    fn hvf_fork_scm_rights_and_virtual_pty_fd_transfer_roundtrip() {
        use std::os::unix::net::UnixStream;
        use hypercage_kernel::JailedFs;

        let tmp = std::env::temp_dir().join(format!(
            "hc_hvf_fork_r4_r6_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        let backend: Arc<dyn HostFileLockBackend> = Arc::new(LinuxHostFileLockBackend::new());

        let mut parent_fs = JailedFs::new(&tmp, true, &[], StdioMode::Capture).unwrap();
        parent_fs.set_host_lock_backend(Arc::clone(&backend));
        let mut child_fs = JailedFs::new(&tmp, true, &[], StdioMode::Capture).unwrap();
        child_fs.set_host_lock_backend(Arc::clone(&backend));

        // 1. Create AF_UNIX socketpair + Virtual PTY (/dev/ptmx + /dev/pts/<n>) in parent.
        let snap = hypercage_kernel::ProcSnapshot::default();
        let (sv0, sv1) = parent_fs.unix_socketpair(false, false, false).unwrap();
        let mfd = parent_fs
            .openat(hypercage_abi::syscall::AT_FDCWD, "/dev/ptmx", 2, &snap)
            .unwrap();
        let (pty_idx, is_master) = parent_fs.pty_index(mfd).unwrap();
        assert!(is_master);
        let sfd = parent_fs
            .openat(
                hypercage_abi::syscall::AT_FDCWD,
                &format!("/dev/pts/{pty_idx}"),
                2,
                &snap,
            )
            .unwrap();
        if let Some((_, _, st)) = parent_fs.pty_state(mfd) {
            st.lock().unwrap().winsize = [45, 132, 0, 0];
        }

        // 2. Simulate hvf_fork FD transfer: export specs + send raw FDs over real OS SCM_RIGHTS!
        let (specs, raw_fds) = parent_fs.export_fork_fd_specs();
        let (tx_boot, rx_boot) = UnixStream::pair().unwrap();
        hypercage_sys::unix_sendmsg_fds(tx_boot.as_raw_fd(), b"F", &raw_fds, 0).unwrap();
        let mut fbuf = [0u8; 4];
        let (_n, _trunc, recv_files, _cred) =
            hypercage_sys::unix_recvmsg_ancillary(rx_boot.as_raw_fd(), &mut fbuf, 0).unwrap();
        assert_eq!(recv_files.len(), raw_fds.len());
        child_fs.import_fork_fd_specs(&specs, recv_files);

        // 3. Bug R6: Child has valid mfd & sfd, winsize preserved, closing mfd in child succeeds,
        //    and parent mfd -> child sfd live I/O works!
        let (_, _, child_pty_st) = child_fs.pty_state(sfd).expect("child has inherited sfd");
        assert_eq!(child_pty_st.lock().unwrap().winsize, [45, 132, 0, 0]);
        assert_eq!(child_fs.close(mfd), Ok(()));
        assert_eq!(parent_fs.write(mfd, b"hello-pty", 0).unwrap(), 9);
        let mut pty_in = [0u8; 9];
        assert_eq!(child_fs.read(sfd, &mut pty_in).unwrap(), 9);
        assert_eq!(&pty_in, b"hello-pty");

        // 4. Bug R4: Parent creates a live pipe, writes data, and sends pipe read-end over
        //    the forked AF_UNIX socketpair via SCM_RIGHTS; child receives it and reads data cleanly!
        let (pr, pw) = parent_fs.pipe2(0, 1000, 0).unwrap();
        assert_eq!(parent_fs.write(pw, b"scm-pipe-ok", 0).unwrap(), 11);
        let sent = parent_fs
            .unix_socket_sendmsg_host(sv0, b"X", &[pr], 0)
            .expect("socketpair uses host transport")
            .expect("sendmsg SCM_RIGHTS succeeds");
        assert_eq!(sent, 1);

        let mut msg_buf = [0u8; 8];
        let (rn, _rtrunc, rfds, _rcred) = child_fs
            .unix_socket_recvmsg_host(sv1, &mut msg_buf, 0, false)
            .expect("forked socketpair uses host transport")
            .expect("recvmsg SCM_RIGHTS succeeds");
        assert_eq!(rn, 1);
        assert_eq!(&msg_buf[..1], b"X");
        assert_eq!(rfds.len(), 1);
        let mut pipe_out = [0u8; 11];
        assert_eq!(child_fs.read(rfds[0], &mut pipe_out).unwrap(), 11);
        assert_eq!(&pipe_out, b"scm-pipe-ok");

        // 5. H2-9: Closing all slave FDs causes parent PTY master read to return -EIO promptly.
        assert_eq!(parent_fs.close(sfd), Ok(()));
        assert_eq!(child_fs.close(sfd), Ok(()));
        let mut eof_buf = [0u8; 8];
        assert_eq!(parent_fs.read(mfd, &mut eof_buf), Err(EIO));

        // 5b. H2-9: Forking AFTER `/dev/ptmx` open and BEFORE `/dev/pts/<n>` open transfers
        //     `PtyPendingSlave` over SCM_RIGHTS and releases the parent copy cleanly so
        //     closing the child's slave triggers master `-EIO` without hanging.
        let mfd2 = parent_fs
            .openat(hypercage_abi::syscall::AT_FDCWD, "/dev/ptmx", 2, &snap)
            .unwrap();
        let (pty2_idx, _) = parent_fs.pty_index(mfd2).unwrap();
        let (specs2, raw_fds2) = parent_fs.export_fork_fd_specs();
        assert!(specs2.iter().any(|s| s.kind == ForkFdKind::PtyPendingSlave));
        let (tx_b2, rx_b2) = UnixStream::pair().unwrap();
        hypercage_sys::unix_sendmsg_fds(tx_b2.as_raw_fd(), b"P", &raw_fds2, 0).unwrap();
        let mut fbuf2 = [0u8; 4];
        let (_, _, recv_files2, _) =
            hypercage_sys::unix_recvmsg_ancillary(rx_b2.as_raw_fd(), &mut fbuf2, 0).unwrap();
        parent_fs.release_exported_pty_pending_slaves();
        let mut child2_fs = JailedFs::new(&tmp, true, &[], StdioMode::Capture).unwrap();
        child2_fs.set_host_lock_backend(Arc::clone(&backend));
        child2_fs.import_fork_fd_specs(&specs2, recv_files2);
        let c2_sfd = child2_fs
            .openat(
                hypercage_abi::syscall::AT_FDCWD,
                &format!("/dev/pts/{pty2_idx}"),
                2,
                &snap,
            )
            .unwrap();
        assert_eq!(child2_fs.write(c2_sfd, b"CHILD!", 0).unwrap(), 6);
        assert_eq!(child2_fs.close(c2_sfd), Ok(()));
        drop(child2_fs);
        let mut c2_buf = [0u8; 6];
        assert_eq!(parent_fs.read(mfd2, &mut c2_buf).unwrap(), 6);
        assert_eq!(&c2_buf, b"CHILD!");
        assert_eq!(parent_fs.read(mfd2, &mut eof_buf), Err(EIO));

        // 6. H2-9: SIGCHLD from child exit carries authentic CLD_EXITED / CLD_KILLED / CLD_DUMPED.
        assert_eq!(sigchld_si_code_from_wstatus(0), CLD_EXITED);
        assert_eq!(sigchld_si_code_from_wstatus(42 << 8), CLD_EXITED);
        assert_eq!(sigchld_si_code_from_wstatus(9), CLD_KILLED);
        assert_eq!(sigchld_si_code_from_wstatus(11 | 0x80), CLD_DUMPED);

        // 7. H2-13: has_fuse_broker & allow_wayland roundtrip through HvfForkSnapshot.
        let mut snap_obj = HvfForkSnapshot {
            child_pid: 42,
            parent_pid: 41,
            pgid: 41,
            sid: 41,
            uid: 501,
            gid: 20,
            ram_size: 64 * 1024 * 1024,
            brk_start: 0x50_0000,
            brk_current: 0x50_0000,
            mmap_top: 0x3f0_0000,
            vvar_addr: 0,
            vdso_rt_sigreturn_addr: 0,
            regs: Aarch64Regs::default(),
            x86_regs: None,
            fs_base: 0,
            root_dir: "/".to_string(),
            cwd: "/".to_string(),
            exe_path: "/bin/sh".to_string(),
            transparent_root: true,
            root_writable: true,
            allow_io_uring: true,
            allow_container_bpf_keyring: true,
            parent_host_pid: 1,
            set_child_tid: false,
            clear_child_tid: false,
            child_tid_ptr: 0,
            fds: Vec::new(),
            sigactions: Vec::new(),
            vmas: Vec::new(),
            pages: Vec::new(),
            container: HvfForkContainerState {
                has_fuse_broker: true,
                allow_wayland: true,
                ..HvfForkContainerState::default()
            },
        };
        let enc = snap_obj.encode();
        let dec = HvfForkSnapshot::decode(&enc).unwrap();
        assert!(dec.container.has_fuse_broker);
        assert!(dec.container.allow_wayland);
        snap_obj.container.has_fuse_broker = false;
        snap_obj.container.allow_wayland = false;
        let dec2 = HvfForkSnapshot::decode(&snap_obj.encode()).unwrap();
        assert!(!dec2.container.has_fuse_broker);
        assert!(!dec2.container.allow_wayland);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
