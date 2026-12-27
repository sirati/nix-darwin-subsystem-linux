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
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use hypercage_abi::errno::{self, ECHILD, EFAULT, EINVAL, ENOSYS, ESRCH};
use hypercage_abi::hypervisor::{Aarch64Regs, Arch, HypervisorVcpu, VcpuRegs};
use hypercage_abi::memory::{GuestMemory, PagePerms};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::structs::{LinuxSigAction, LinuxSigInfo};
use hypercage_abi::syscall::{
    CLD_EXITED, CLD_KILLED, P_ALL, P_PGID, P_PID, SIGCHLD, WCONTINUED, WEXITED, WNOHANG, WNOWAIT,
    WUNTRACED,
};
use hypercage_abi::HostFileLockBackend;
use hypercage_hvf::{HvfConfig, HvfVm};
use hypercage_kernel::{
    ForkFdKind, ForkFdSpec, ForkRequest, GuestKernel, InitialMapping, KernelConfig, KillRequest,
    LoadedImage, PendingSignal, StdioMode, Wait4Request, WaitIdRequest,
};
use hypercage_kvm::process::LinuxHostFileLockBackend;
use hypercage_sys::{
    create_memfd, kill_host_process, posix_spawn_fork_child, recv_fork_bootstrap,
    send_fork_bootstrap, waitpid_status_nonblocking, ForkBootstrapHeader,
};

use crate::backend::{populate_vcpu_vvar, run_hvf_aarch64_loop_internal};
use crate::{SandboxConfig, SandboxError};

const SNAP_MAGIC: [u8; 4] = *b"HVFS";
const PAGE_SIZE: u64 = 4096;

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
        })
    }
}

struct RunningHvfChild {
    guest_pid: i32,
    host_pid: i32,
    pgid: u32,
    last_signal: i32,
    status_rx: UnixStream,
}

#[derive(Default)]
struct HvfChildrenInner {
    running: Vec<RunningHvfChild>,
    exited: Vec<(i32, i32, u32)>, // (guest_pid, wstatus, pgid)
    pending_reap: Vec<i32>,
}

/// Pure-safe child process tracker for Darwin `posix_spawn("--fork-child")` children.
#[derive(Default)]
pub struct HvfChildrenState {
    inner: Mutex<HvfChildrenInner>,
    cvar: Condvar,
}

impl Drop for HvfChildrenState {
    fn drop(&mut self) {
        if let Ok(mut g) = self.inner.lock() {
            let drained: Vec<RunningHvfChild> = g.running.drain(..).collect();
            for ch in drained {
                let _ = kill_host_process(ch.host_pid, 9);
                g.pending_reap.push(ch.host_pid);
            }
            hypercage_sys::reap_host_pids_nonblocking(&mut g.pending_reap);
        }
    }
}

impl HvfChildrenState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn push_child(&self, guest_pid: i32, host_pid: i32, pgid: u32, status_rx: UnixStream) {
        let _ = status_rx.set_nonblocking(true);
        let mut g = self.inner.lock().unwrap();
        g.running.push(RunningHvfChild {
            guest_pid,
            host_pid,
            pgid,
            last_signal: 0,
            status_rx,
        });
        self.cvar.notify_all();
    }

    pub fn has_child(&self, guest_pid: i32) -> bool {
        let g = self.inner.lock().unwrap();
        g.running.iter().any(|c| c.guest_pid == guest_pid)
            || g.exited.iter().any(|&(p, _, _)| p == guest_pid)
    }

    pub fn kill_child(&self, guest_pid: i32, signum: i32) -> Result<(), i32> {
        let mut g = self.inner.lock().unwrap();
        Self::poll_children_locked(&mut g);
        if let Some(ch) = g.running.iter_mut().find(|c| c.guest_pid == guest_pid) {
            if signum == 0 {
                return kill_host_process(ch.host_pid, 0);
            }
            ch.last_signal = signum;
            kill_host_process(ch.host_pid, signum)?;
            self.cvar.notify_all();
            return Ok(());
        }
        if g.exited.iter().any(|&(p, _, _)| p == guest_pid) {
            return Ok(());
        }
        Err(ESRCH)
    }

    pub fn kill_pgid(&self, pgid: u32, signum: i32) -> Result<usize, i32> {
        let mut g = self.inner.lock().unwrap();
        Self::poll_children_locked(&mut g);
        let mut sent = 0usize;
        for ch in g.running.iter_mut().filter(|c| c.pgid == pgid) {
            if signum != 0 {
                ch.last_signal = signum;
            }
            if kill_host_process(ch.host_pid, signum).is_ok() {
                sent += 1;
            }
        }
        if sent > 0 {
            self.cvar.notify_all();
        }
        Ok(sent)
    }

    pub fn kill_all(&self, signum: i32) -> Result<usize, i32> {
        let mut g = self.inner.lock().unwrap();
        Self::poll_children_locked(&mut g);
        let mut sent = 0usize;
        for ch in g.running.iter_mut() {
            if signum != 0 {
                ch.last_signal = signum;
            }
            if kill_host_process(ch.host_pid, signum).is_ok() {
                sent += 1;
            }
        }
        if sent > 0 {
            self.cvar.notify_all();
        }
        Ok(sent)
    }

    fn poll_children_locked(g: &mut HvfChildrenInner) {
        let mut i = 0;
        while i < g.running.len() {
            let mut buf = [0u8; 8];
            match g.running[i].status_rx.read(&mut buf) {
                Ok(8) => {
                    let gpid = i32::from_le_bytes(buf[0..4].try_into().unwrap());
                    let wstatus = i32::from_le_bytes(buf[4..8].try_into().unwrap());
                    let ch = g.running.remove(i);
                    g.exited.push((
                        if gpid == 0 { ch.guest_pid } else { gpid },
                        wstatus,
                        ch.pgid,
                    ));
                    g.pending_reap.push(ch.host_pid);
                }
                Ok(0) => {
                    let ch = g.running.remove(i);
                    let ws = waitpid_status_nonblocking(ch.host_pid)
                        .unwrap_or_else(|| if ch.last_signal > 0 { ch.last_signal & 0x7F } else { 0 });
                    g.exited.push((ch.guest_pid, ws, ch.pgid));
                    g.pending_reap.push(ch.host_pid);
                }
                Ok(_) => {
                    i += 1;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Some(ws) = waitpid_status_nonblocking(g.running[i].host_pid) {
                        let ch = g.running.remove(i);
                        g.exited.push((ch.guest_pid, ws, ch.pgid));
                    } else {
                        i += 1;
                    }
                }
                Err(_) => {
                    let ch = g.running.remove(i);
                    let ws = waitpid_status_nonblocking(ch.host_pid)
                        .unwrap_or_else(|| if ch.last_signal > 0 { ch.last_signal & 0x7F } else { 9 });
                    g.exited.push((ch.guest_pid, ws, ch.pgid));
                    g.pending_reap.push(ch.host_pid);
                }
            }
        }
        hypercage_sys::reap_host_pids_nonblocking(&mut g.pending_reap);
    }

    pub fn wait_for(
        &self,
        want_pid: Option<i32>,
        want_pgid: Option<u32>,
        nonblocking: bool,
        nowait: bool,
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
            Self::poll_children_locked(&mut g);
            if let Some(pos) = g.exited.iter().position(|&(gp, _, pg)| matches(gp, pg)) {
                let (gp, ws, _) = if nowait {
                    g.exited[pos]
                } else {
                    g.exited.remove(pos)
                };
                return Ok(Some((gp, ws)));
            }
            if !g.running.iter().any(|c| matches(c.guest_pid, c.pgid)) {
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
                .wait_timeout(g, Duration::from_millis(2))
                .unwrap();
            g = ng;
        }
    }
}

/// Spawn a Darwin HVF child process via `posix_spawn("--fork-child <fd>")` and
/// register it in `children`.
pub fn spawn_hvf_fork_child<M: GuestMemory, R: hypercage_abi::ratchet::PrivilegeRatchet>(
    mem: &M,
    kernel: &GuestKernel<R>,
    req: &ForkRequest,
    vvar_addr: u64,
    children: &HvfChildrenState,
) -> Result<i32, i32> {
    let Some(child_regs) = req.child_aarch64_regs else {
        return Err(ENOSYS);
    };
    let (brk_start, brk_current, mmap_top, vmas) = kernel.vma.snapshot_vmas();
    let mut pages: Vec<(u64, u8, Vec<u8>)> = Vec::new();
    let mut page_buf = [0u8; PAGE_SIZE as usize];
    for &(start, len, perms, wipe_on_fork) in &vmas {
        if !perms.read && !perms.write && !perms.exec {
            continue;
        }
        let mut va = start;
        let end = start.saturating_add(len);
        let pbyte = perms_to_u8(perms);
        while va < end {
            if !wipe_on_fork && mem.read_bytes(va, &mut page_buf).is_ok() {
                if page_buf.iter().any(|&b| b != 0) {
                    pages.push((va, pbyte, page_buf.to_vec()));
                }
            }
            va += PAGE_SIZE;
        }
    }
    let (fd_specs, guest_raw_fds) = kernel.fs.export_fork_fd_specs();
    let sigactions = kernel.signals.snapshot_actions();
    let snap = HvfForkSnapshot {
        regs: child_regs,
        child_pid: req.child_guest_pid as u32,
        parent_pid: kernel.config.pid,
        parent_host_pid: std::process::id() as i32,
        pgid: kernel.config.pgid,
        sid: kernel.config.sid,
        uid: kernel.config.uid,
        gid: kernel.config.gid,
        ram_size: kernel.config.ram_size,
        brk_start,
        brk_current,
        mmap_top,
        vdso_rt_sigreturn_addr: kernel.vdso_rt_sigreturn_addr,
        vvar_addr,
        child_tid_ptr: req.child_tid_ptr,
        set_child_tid: req.set_child_tid,
        clear_child_tid: req.clear_child_tid,
        transparent_root: kernel.config.transparent_root,
        root_writable: kernel.config.root_writable,
        allow_io_uring: kernel.config.allow_io_uring,
        allow_container_bpf_keyring: kernel.config.allow_container_bpf_keyring,
        root_dir: kernel.config.root_dir.to_string_lossy().into_owned(),
        cwd: kernel.fs.cwd().to_string_lossy().into_owned(),
        exe_path: kernel.config.exe_path.clone(),
        vmas,
        pages,
        fds: fd_specs,
        sigactions,
    };

    let mut snap_file = create_memfd("hl-fork-snap").ok_or(EINVAL)?;
    let encoded = snap.encode();
    snap_file
        .write_all(&encoded)
        .map_err(|e| errno::from_io_error(&e))?;
    snap_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| errno::from_io_error(&e))?;

    let (boot_parent, boot_child) = UnixStream::pair().map_err(|e| errno::from_io_error(&e))?;
    let (status_rx, status_tx) = UnixStream::pair().map_err(|e| errno::from_io_error(&e))?;

    let mut transfer_fds: Vec<i32> = Vec::with_capacity(2 + guest_raw_fds.len());
    transfer_fds.push(snap_file.as_raw_fd());
    transfer_fds.push(status_tx.as_raw_fd());
    transfer_fds.extend_from_slice(&guest_raw_fds);

    let hdr = ForkBootstrapHeader {
        child_guest_pid: req.child_guest_pid,
        parent_guest_pid: kernel.config.pid as i32,
        ram_size: kernel.config.ram_size,
        entry_pc: child_regs.pc,
        initial_sp: child_regs.sp,
        fd_count: transfer_fds.len() as u32,
        flags: 0,
        payload_len: 0,
    };
    send_fork_bootstrap(boot_parent.as_raw_fd(), &hdr, &[], &transfer_fds)?;

    let exe = std::env::current_exe().map_err(|e| errno::from_io_error(&e))?;
    let host_pid = posix_spawn_fork_child(&exe, boot_child.as_raw_fd(), &[])?;
    drop(boot_child);
    drop(status_tx);
    drop(snap_file);
    drop(boot_parent);

    children.push_child(req.child_guest_pid, host_pid, kernel.config.pgid, status_rx);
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
    let (want_pid, want_pgid) = if req.pid > 0 {
        (Some(req.pid), None)
    } else if req.pid == 0 {
        (None, Some(kernel.config.pgid))
    } else if req.pid == -1 {
        (None, None)
    } else {
        (None, Some((-req.pid) as u32))
    };
    match children.wait_for(want_pid, want_pgid, nonblocking, false, || {
        kernel.futex.is_exiting()
    }) {
        Ok(Some((gpid, wstatus))) => {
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
    if (req.options & (WEXITED | hypercage_abi::syscall::WSTOPPED | WCONTINUED)) == 0 {
        return errno::neg(EINVAL);
    }
    let nonblocking = (req.options & WNOHANG) != 0;
    let nowait = (req.options & WNOWAIT) != 0;
    let (want_pid, want_pgid) = match req.idtype {
        P_PID => (Some(req.id), None),
        P_PGID => (
            None,
            Some(if req.id == 0 {
                kernel.config.pgid
            } else {
                req.id as u32
            }),
        ),
        P_ALL => (None, None),
        _ => return errno::neg(EINVAL),
    };
    match children.wait_for(want_pid, want_pgid, nonblocking, nowait, || {
        kernel.futex.is_exiting()
    }) {
        Ok(Some((gpid, wstatus))) => {
            if req.infop != 0 {
                let sig = wstatus & 0x7F;
                let (si_code, si_status) = if sig == 0 {
                    (CLD_EXITED, (wstatus >> 8) & 0xFF)
                } else {
                    (CLD_KILLED, sig)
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
                };
                if mem.write_bytes(req.infop, &si.to_bytes()).is_err() {
                    return errno::neg(EFAULT);
                }
            }
            0
        }
        Ok(None) => 0,
        Err(e) => errno::neg(e),
    }
}

pub fn handle_hvf_kill<R: hypercage_abi::ratchet::PrivilegeRatchet>(
    kernel: &GuestKernel<R>,
    children: &HvfChildrenState,
    req: KillRequest,
) -> i64 {
    if req.pid == kernel.config.pid as i32 {
        if req.signum == 0 {
            return 0;
        }
        let _ = kernel.signals.queue_to_process(PendingSignal {
            signum: req.signum,
            si_code: req.si_code,
            si_pid: kernel.config.pid as i32,
            si_uid: kernel.config.uid,
            si_value: req.si_value,
        });
        return 0;
    }
    if req.pid == 0 || req.pid == -(kernel.config.pgid as i32) {
        let _ = children.kill_pgid(kernel.config.pgid, req.signum as i32);
        if req.signum != 0 {
            let _ = kernel.signals.queue_to_process(PendingSignal {
                signum: req.signum,
                si_code: req.si_code,
                si_pid: kernel.config.pid as i32,
                si_uid: kernel.config.uid,
                si_value: req.si_value,
            });
        }
        return 0;
    }
    if req.pid == -1 {
        let _ = children.kill_all(req.signum as i32);
        return 0;
    }
    if req.pid < -1 {
        let pg = (-req.pid) as u32;
        return match children.kill_pgid(pg, req.signum as i32) {
            Ok(n) if n > 0 => 0,
            _ => errno::neg(ESRCH),
        };
    }
    if req.pid > 0 {
        return match children.kill_child(req.pid, req.signum as i32) {
            Ok(()) => 0,
            Err(e) => errno::neg(e),
        };
    }
    errno::neg(ESRCH)
}

/// Entry point for `hl-rust --fork-child <bootstrap_fd>` on macOS Apple Silicon HVF:
/// restores the parent's sparse memory snapshot, Stage-1 PTEs, `Aarch64Regs`, and
/// `SCM_RIGHTS` FD table inside a fresh `HvfVm`, executes to exit/execve, and sends
/// `(guest_pid, wstatus)` to the parent immediately before parallel VM teardown.
pub fn run_hvf_fork_child(bootstrap_fd: i32) -> Result<i32, SandboxError> {
    let (_hdr, _payload, mut files) = recv_fork_bootstrap(bootstrap_fd)
        .map_err(|e| SandboxError::Backend(format!("fork-child bootstrap recv failed: errno {e}")))?;
    if files.len() < 2 {
        return Err(SandboxError::Backend(
            "fork-child bootstrap missing snapshot/status FDs".to_string(),
        ));
    }
    let mut snap_file: File = files.remove(0);
    let mut status_file: File = files.remove(0);
    let mut raw_snap = Vec::new();
    snap_file
        .seek(SeekFrom::Start(0))
        .and_then(|_| snap_file.read_to_end(&mut raw_snap))
        .map_err(|e| SandboxError::Backend(format!("fork-child snapshot read failed: {e}")))?;
    let snap = HvfForkSnapshot::decode(&raw_snap)
        .map_err(|e| SandboxError::Backend(format!("fork-child snapshot decode failed: errno {e}")))?;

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
    for &(start, len, perms, _) in &snap.vmas {
        if perms.read || perms.write || perms.exec {
            vcpu.map_pages(start, len, perms)
                .map_err(|e| SandboxError::Backend(format!("fork-child map_pages: {e}")))?;
        }
        init_maps.push(InitialMapping {
            start,
            len,
            perms,
            label: "fork-vma".to_string(),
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
    let mut kernel =
        GuestKernel::new(kcfg, &loaded, StdioMode::InheritHost, NoopPrivilegeRatchet::default())?;
    kernel.signals.restore_actions(&snap.sigactions);
    kernel.vma.set_brk_current(snap.brk_current);
    kernel.fs.import_fork_fd_specs(&snap.fds, files);
    if snap.vvar_addr != 0 {
        let _ = populate_vcpu_vvar(&mut vcpu, snap.vvar_addr, snap.child_pid, snap.child_pid);
    }
    if snap.set_child_tid && snap.child_tid_ptr != 0 {
        let _ = vcpu.write_u32(snap.child_tid_ptr, snap.child_pid);
    }
    if snap.clear_child_tid && snap.child_tid_ptr != 0 {
        kernel.clear_child_tid = snap.child_tid_ptr;
    }

    vcpu.enter_user_with_regs(&VcpuRegs::Aarch64(snap.regs))
        .map_err(SandboxError::Backend)?;
    let exit_code = run_hvf_aarch64_loop_internal(&mut vcpu, &mut kernel, Some(&cfg), snap.vvar_addr)?;

    // Notify parent immediately BEFORE tearing down the HVF VM!
    let wstatus = (exit_code & 0xFF) << 8;
    let mut msg = [0u8; 8];
    msg[0..4].copy_from_slice(&(snap.child_pid as i32).to_le_bytes());
    msg[4..8].copy_from_slice(&wstatus.to_le_bytes());
    let _ = status_file.write_all(&msg);
    drop(status_file);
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
}
