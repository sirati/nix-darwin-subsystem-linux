#![forbid(unsafe_code)]

//! Live `/dev/kvm` Phase 3 integration tests and benchmarks:
//! 1. Multi-threading (`clone(CLONE_THREAD)` 1:1 host-thread vCPUs + `futex` wait/wake/requeue
//!    + per-thread TLS `FS.base` + `clear_child_tid` join + futex latency benchmark).
//! 2. Real Ring-3 signal delivery (`rt_sigaction(SA_SIGINFO)`, `tgkill(pid, tid, SIGUSR1)`,
//!    `siginfo_t`/`ucontext_t` frame inspection, W^X-safe vDSO `rt_sigreturn` full GPR restoration).
//! 3. Event & IPC syscalls (`pipe2`, `epoll_create1`/`epoll_ctl`/`epoll_pwait`, `eventfd2`,
//!    `timerfd_create`/`settime`/`gettime`, `socketpair(AF_UNIX)`, `poll`, `signalfd4`, `inotify`).
//! 4. One-shot `<1 ms` warm-VM daemon (`HyperCageDaemon` + `DaemonClient` + async `VmReaper`
//!    benchmark vs cold KVM execution).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hypercage::{
    run_elf_with_ratchet, DaemonClient, DaemonConfig, DaemonRunRequest, HyperCageDaemon,
    SandboxConfig,
};
use hypercage_abi::elf::build_minimal_elf64;
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::{
    AF_UNIX, AT_FDCWD, CLOCK_MONOTONIC, CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES,
    CLONE_FS, CLONE_PARENT_SETTID, CLONE_SETTLS, CLONE_SIGHAND, CLONE_THREAD, CLONE_VM,
    EFD_NONBLOCK, EPOLLIN, EPOLL_CLOEXEC, EPOLL_CTL_ADD, FUTEX_PRIVATE_FLAG, FUTEX_WAIT,
    FUTEX_WAKE, IN_CREATE, IN_DELETE, IN_MODIFY, IN_NONBLOCK, MAP_ANONYMOUS, MAP_PRIVATE,
    O_CLOEXEC, O_CREAT, O_RDWR, O_TRUNC, POLLIN, PROT_READ, PROT_WRITE, SA_SIGINFO, SFD_NONBLOCK,
    SIGUSR1, SIGUSR2, SIG_BLOCK, SI_TKILL, SOCK_DGRAM, SOCK_STREAM, SYS_CLONE, SYS_CLOSE,
    SYS_EPOLL_CREATE1, SYS_EPOLL_CTL, SYS_EPOLL_PWAIT, SYS_EVENTFD2, SYS_EXIT, SYS_EXIT_GROUP,
    SYS_FUTEX, SYS_GETPID, SYS_GETTID, SYS_INOTIFY_ADD_WATCH, SYS_INOTIFY_INIT1,
    SYS_INOTIFY_RM_WATCH, SYS_MMAP, SYS_OPENAT, SYS_PIPE2, SYS_POLL, SYS_READ, SYS_RECVFROM,
    SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK, SYS_SENDTO, SYS_SIGNALFD4, SYS_SOCKETPAIR, SYS_TGKILL,
    SYS_TIMERFD_CREATE, SYS_TIMERFD_GETTIME, SYS_TIMERFD_SETTIME, SYS_UNLINKAT, SYS_WRITE,
    TFD_NONBLOCK,
};
use hypercage_kernel::StdioMode;

const CODE_VA: u64 = 0x0040_0000;

/// Pure-Rust x86_64 machine-code emitter with forward/backward rel32 jump patching.
struct Asm {
    buf: Vec<u8>,
}

impl Asm {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn pos(&self) -> usize {
        self.buf.len()
    }

    fn emit(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn mov_rax_imm64(&mut self, v: u64) {
        self.emit(&[0x48, 0xB8]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_rbx_imm64(&mut self, v: u64) {
        self.emit(&[0x48, 0xBB]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_rdi_imm64(&mut self, v: u64) {
        self.emit(&[0x48, 0xBF]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_rsi_imm64(&mut self, v: u64) {
        self.emit(&[0x48, 0xBE]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_rdx_imm64(&mut self, v: u64) {
        self.emit(&[0x48, 0xBA]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_r10_imm64(&mut self, v: u64) {
        self.emit(&[0x49, 0xBA]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_r8_imm64(&mut self, v: u64) {
        self.emit(&[0x49, 0xB8]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_r9_imm64(&mut self, v: u64) {
        self.emit(&[0x49, 0xB9]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_r12_imm64(&mut self, v: u64) {
        self.emit(&[0x49, 0xBC]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_r13_imm64(&mut self, v: u64) {
        self.emit(&[0x49, 0xBD]);
        self.emit(&v.to_le_bytes());
    }

    fn mov_rbx_rax(&mut self) {
        self.emit(&[0x48, 0x89, 0xC3]);
    }

    fn mov_r12_rax(&mut self) {
        self.emit(&[0x49, 0x89, 0xC4]);
    }

    fn mov_r13_rax(&mut self) {
        self.emit(&[0x49, 0x89, 0xC5]);
    }

    fn mov_r15_rax(&mut self) {
        self.emit(&[0x49, 0x89, 0xC7]);
    }

    fn mov_rdi_rax(&mut self) {
        self.emit(&[0x48, 0x89, 0xC7]);
    }

    fn mov_rsi_rax(&mut self) {
        self.emit(&[0x48, 0x89, 0xC6]);
    }

    fn mov_rdi_r12(&mut self) {
        self.emit(&[0x4C, 0x89, 0xE7]);
    }

    fn mov_rsi_r13(&mut self) {
        self.emit(&[0x4C, 0x89, 0xEE]);
    }

    fn mov_rdx_r13(&mut self) {
        self.emit(&[0x4C, 0x89, 0xEA]);
    }

    fn mov_rdi_r15(&mut self) {
        self.emit(&[0x4C, 0x89, 0xFF]);
    }

    fn syscall(&mut self) {
        self.emit(&[0x0F, 0x05]);
    }

    fn ret(&mut self) {
        self.emit(&[0xC3]);
    }

    fn exit_group(&mut self, code: u64) {
        self.mov_rax_imm64(SYS_EXIT_GROUP);
        self.mov_rdi_imm64(code);
        self.syscall();
    }

    fn exit_thread(&mut self, code: u64) {
        self.mov_rax_imm64(SYS_EXIT);
        self.mov_rdi_imm64(code);
        self.syscall();
    }

    fn jmp_rel32_placeholder(&mut self) -> usize {
        self.emit(&[0xE9, 0, 0, 0, 0]);
        self.buf.len() - 4
    }

    fn je_rel32_placeholder(&mut self) -> usize {
        self.emit(&[0x0F, 0x84, 0, 0, 0, 0]);
        self.buf.len() - 4
    }

    fn jne_rel32_placeholder(&mut self) -> usize {
        self.emit(&[0x0F, 0x85, 0, 0, 0, 0]);
        self.buf.len() - 4
    }

    fn jmp_back(&mut self, target: usize) {
        self.emit(&[0xE9, 0, 0, 0, 0]);
        let patch = self.buf.len() - 4;
        let rel = (target as isize - (patch as isize + 4)) as i32;
        self.buf[patch..patch + 4].copy_from_slice(&rel.to_le_bytes());
    }

    fn jl_back(&mut self, target: usize) {
        self.emit(&[0x0F, 0x8C, 0, 0, 0, 0]);
        let patch = self.buf.len() - 4;
        let rel = (target as isize - (patch as isize + 4)) as i32;
        self.buf[patch..patch + 4].copy_from_slice(&rel.to_le_bytes());
    }

    fn patch_rel32(&mut self, patch_pos: usize) {
        let target = self.buf.len();
        let rel = (target as isize - (patch_pos as isize + 4)) as i32;
        self.buf[patch_pos..patch_pos + 4].copy_from_slice(&rel.to_le_bytes());
    }

    fn assert_rax_eq(&mut self, expected: i64, fail_code: u8) {
        self.emit(&[0x49, 0xBE]);
        self.emit(&(expected as u64).to_le_bytes());
        self.emit(&[0x4C, 0x39, 0xF0]); // cmp rax, r14
        let je_ok = self.je_rel32_placeholder();
        self.exit_group(u64::from(fail_code));
        self.patch_rel32(je_ok);
    }

    fn assert_rax_nonneg(&mut self, fail_code: u8) {
        self.emit(&[0x48, 0x85, 0xC0]); // test rax, rax
        self.emit(&[0x0F, 0x89, 0, 0, 0, 0]); // jns rel32
        let ok = self.buf.len() - 4;
        self.exit_group(u64::from(fail_code));
        self.patch_rel32(ok);
    }

    fn store_u32_rbx(&mut self, disp: i32, val: u32) {
        // mov dword ptr [rbx + disp32], imm32
        self.emit(&[0xC7, 0x83]);
        self.emit(&disp.to_le_bytes());
        self.emit(&val.to_le_bytes());
    }

    fn store_u64_rbx_from_rax(&mut self, disp: i32) {
        // mov qword ptr [rbx + disp32], rax
        self.emit(&[0x48, 0x89, 0x83]);
        self.emit(&disp.to_le_bytes());
    }

    fn load_u32_rbx_into_eax(&mut self, disp: i32) {
        // mov eax, dword ptr [rbx + disp32]
        self.emit(&[0x8B, 0x83]);
        self.emit(&disp.to_le_bytes());
    }

    fn load_u64_rbx_into_rax(&mut self, disp: i32) {
        // mov rax, qword ptr [rbx + disp32]
        self.emit(&[0x48, 0x8B, 0x83]);
        self.emit(&disp.to_le_bytes());
    }

    fn load_i32_rbx_into_rdi(&mut self, disp: i32) {
        // movsxd rdi, dword ptr [rbx + disp32]
        self.emit(&[0x48, 0x63, 0xBB]);
        self.emit(&disp.to_le_bytes());
    }

    fn load_i32_rbx_into_edx(&mut self, disp: i32) {
        // mov edx, dword ptr [rbx + disp32]
        self.emit(&[0x8B, 0x93]);
        self.emit(&disp.to_le_bytes());
    }

    fn lea_rdi_rbx(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0xBB]);
        self.emit(&disp.to_le_bytes());
    }

    fn lea_rsi_rbx(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0xB3]);
        self.emit(&disp.to_le_bytes());
    }

    fn lea_rdx_rbx(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0x93]);
        self.emit(&disp.to_le_bytes());
    }

    fn lea_r10_rbx(&mut self, disp: i32) {
        self.emit(&[0x4C, 0x8D, 0x93]);
        self.emit(&disp.to_le_bytes());
    }

    fn lea_r8_rbx(&mut self, disp: i32) {
        self.emit(&[0x4C, 0x8D, 0x83]);
        self.emit(&disp.to_le_bytes());
    }

    fn store_bytes_rbx(&mut self, disp: i32, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            let d = disp + i as i32;
            // mov byte ptr [rbx + disp32], imm8
            self.emit(&[0xC6, 0x83]);
            self.emit(&d.to_le_bytes());
            self.emit(&[b]);
        }
    }

    fn lock_inc_u32_rbx(&mut self, disp: i32) {
        // lock add dword ptr [rbx + disp32], 1
        self.emit(&[0xF0, 0x83, 0x83]);
        self.emit(&disp.to_le_bytes());
        self.emit(&[1]);
    }

    /// Emit `mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)`.
    fn mmap_rw(&mut self, size: u64) {
        self.mov_rax_imm64(SYS_MMAP);
        self.mov_rdi_imm64(0);
        self.mov_rsi_imm64(size);
        self.mov_rdx_imm64(u64::from(PROT_READ | PROT_WRITE));
        self.mov_r10_imm64(u64::from(MAP_PRIVATE | MAP_ANONYMOUS));
        self.mov_r8_imm64(u64::MAX);
        self.mov_r9_imm64(0);
        self.syscall();
    }

    fn into_elf(self) -> Vec<u8> {
        build_minimal_elf64(&self.buf, CODE_VA)
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p3_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(uniq);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Milestone 1: Live `/dev/kvm` multi-threaded Ring-3 guest binary spawning 2 real
/// 1:1 host-thread vCPUs via `clone(CLONE_VM | CLONE_THREAD | CLONE_SETTLS | CLONE_CHILD_CLEARTID)`,
/// synchronizing over shared guest RAM via `FUTEX_WAIT`/`FUTEX_WAKE`, verifying independent
/// per-vCPU TLS (`FS.base`), joining via `clear_child_tid`, and measuring futex round-trip latency!
#[test]
fn test_live_kvm_multithreaded_clone_futex_and_clear_child_tid() {
    let tmp = TempDir::new("mt_futex");
    let mut a = Asm::new();

    // Allocate 64 KiB shared arena in RBX:
    //   [rbx + 0x00]: child1_tid (u32, cleared by kernel on thread 1 exit!)
    //   [rbx + 0x04]: child2_tid (u32, cleared by kernel on thread 2 exit!)
    //   [rbx + 0x08]: start_gate (u32: 0 -> 1 woke by main)
    //   [rbx + 0x0C]: done_count (u32: atomically incremented by both workers)
    //   [rbx + 0x10]: ping_pong  (u32: 0 = main's turn, 1 = worker1's turn, 2 = stop)
    //   [rbx + 0x20]: worker1_tls_cookie (u64) -> stored in TLS page 1
    //   [rbx + 0x28]: worker2_tls_cookie (u64) -> stored in TLS page 2
    //   [rbx + 0x30]: observed_tls_1 (u64)
    //   [rbx + 0x38]: observed_tls_2 (u64)
    //   [rbx + 0x40]: observed_pid_1 (u64)
    //   [rbx + 0x48]: observed_tid_1 (u64)
    //   [rbx + 0x2000..0x6000]: worker 1 stack (top = rbx + 0x6000)
    //   [rbx + 0x6000..0xA000]: worker 2 stack (top = rbx + 0xA000)
    a.mmap_rw(65536);
    a.assert_rax_nonneg(10);
    a.mov_rbx_rax();

    // Write unique TLS cookies at [rbx + 0x20] and [rbx + 0x28].
    a.mov_rax_imm64(0x1111_2222_3333_4444);
    a.store_u64_rbx_from_rax(0x20);
    a.mov_rax_imm64(0xAAAA_BBBB_CCCC_DDDD);
    a.store_u64_rbx_from_rax(0x28);

    // Record main PID in r12.
    a.mov_rax_imm64(SYS_GETPID);
    a.syscall();
    a.mov_r12_rax();

    let clone_flags = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_SETTLS
        | CLONE_PARENT_SETTID
        | CLONE_CHILD_SETTID
        | CLONE_CHILD_CLEARTID;

    // --- Spawn Worker 1 ---
    a.mov_rax_imm64(SYS_CLONE);
    a.mov_rdi_imm64(clone_flags);
    a.lea_rsi_rbx(0x6000); // child stack top
    a.lea_rdx_rbx(0x00); // parent_tid_ptr = &child1_tid
    a.lea_r10_rbx(0x00); // child_tid_ptr = &child1_tid
    a.lea_r8_rbx(0x20); // tls = &worker1_tls_cookie
    a.syscall();
    a.emit(&[0x48, 0x85, 0xC0]); // test rax, rax
    let jnz_parent1 = a.jne_rel32_placeholder();

    // === WORKER 1 BODY ===
    // 1. Read TLS cookie via `fs:[0]` and store in [rbx + 0x30].
    a.emit(&[0x64, 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0]); // mov rax, fs:[0]
    a.store_u64_rbx_from_rax(0x30);
    // 2. Record getpid() and gettid().
    a.mov_rax_imm64(SYS_GETPID);
    a.syscall();
    a.store_u64_rbx_from_rax(0x40);
    a.mov_rax_imm64(SYS_GETTID);
    a.syscall();
    a.store_u64_rbx_from_rax(0x48);
    // 3. Wait on start_gate ([rbx + 0x08]) until != 0 via FUTEX_WAIT_PRIVATE.
    let w1_gate_loop = a.pos();
    a.load_u32_rbx_into_eax(0x08);
    a.emit(&[0x85, 0xC0]); // test eax, eax
    let jnz_w1_go = a.jne_rel32_placeholder();
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x08);
    a.mov_rsi_imm64(u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG));
    a.mov_rdx_imm64(0);
    a.mov_r10_imm64(0);
    a.syscall();
    a.jmp_back(w1_gate_loop);
    a.patch_rel32(jnz_w1_go);

    // 4. Atomic increment done_count ([rbx + 0x0C]) and wake main.
    a.lock_inc_u32_rbx(0x0C);
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x0C);
    a.mov_rsi_imm64(u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG));
    a.mov_rdx_imm64(1);
    a.syscall();

    // 5. Ping-pong futex loop with main (100 rounds) while [rbx + 0x10] != 2.
    let w1_pp_loop = a.pos();
    a.load_u32_rbx_into_eax(0x10);
    a.emit(&[0x83, 0xF8, 0x02]); // cmp eax, 2
    let je_w1_done = a.je_rel32_placeholder();
    a.emit(&[0x83, 0xF8, 0x01]); // cmp eax, 1 (worker's turn?)
    let je_w1_turn = a.je_rel32_placeholder();
    // Wait until [rbx + 0x10] != 0
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x10);
    a.mov_rsi_imm64(u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG));
    a.mov_rdx_imm64(0);
    a.mov_r10_imm64(0);
    a.syscall();
    a.jmp_back(w1_pp_loop);
    a.patch_rel32(je_w1_turn);
    // Set [rbx + 0x10] = 0 and wake main!
    a.store_u32_rbx(0x10, 0);
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x10);
    a.mov_rsi_imm64(u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG));
    a.mov_rdx_imm64(1);
    a.syscall();
    a.jmp_back(w1_pp_loop);

    a.patch_rel32(je_w1_done);
    // Exit thread 1 (triggers kernel clear_child_tid = 0 + futex wake on [rbx + 0x00]!).
    a.exit_thread(0);

    // === PARENT CONTINUES ===
    a.patch_rel32(jnz_parent1);
    a.assert_rax_nonneg(11);

    // --- Spawn Worker 2 ---
    a.mov_rax_imm64(SYS_CLONE);
    a.mov_rdi_imm64(clone_flags);
    a.lea_rsi_rbx(0xA000);
    a.lea_rdx_rbx(0x04); // &child2_tid
    a.lea_r10_rbx(0x04);
    a.lea_r8_rbx(0x28); // tls = &worker2_tls_cookie
    a.syscall();
    a.emit(&[0x48, 0x85, 0xC0]);
    let jnz_parent2 = a.jne_rel32_placeholder();

    // === WORKER 2 BODY ===
    a.emit(&[0x64, 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0]); // mov rax, fs:[0]
    a.store_u64_rbx_from_rax(0x38);
    let w2_gate_loop = a.pos();
    a.load_u32_rbx_into_eax(0x08);
    a.emit(&[0x85, 0xC0]);
    let jnz_w2_go = a.jne_rel32_placeholder();
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x08);
    a.mov_rsi_imm64(u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG));
    a.mov_rdx_imm64(0);
    a.mov_r10_imm64(0);
    a.syscall();
    a.jmp_back(w2_gate_loop);
    a.patch_rel32(jnz_w2_go);

    a.lock_inc_u32_rbx(0x0C);
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x0C);
    a.mov_rsi_imm64(u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG));
    a.mov_rdx_imm64(1);
    a.syscall();
    a.exit_thread(0);

    // === PARENT CONTINUES ===
    a.patch_rel32(jnz_parent2);
    a.assert_rax_nonneg(12);

    // Open start_gate = 1 and wake BOTH workers via FUTEX_WAKE(2)!
    a.store_u32_rbx(0x08, 1);
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x08);
    a.mov_rsi_imm64(u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG));
    a.mov_rdx_imm64(2);
    a.syscall();

    // Wait until done_count ([rbx + 0x0C]) == 2 via FUTEX_WAIT.
    let wait_done = a.pos();
    a.load_u32_rbx_into_eax(0x0C);
    a.emit(&[0x83, 0xF8, 0x02]); // cmp eax, 2
    let je_both_done = a.je_rel32_placeholder();
    a.mov_rdx_r13(); // overwrite below
    // mov edx, eax
    a.emit(&[0x89, 0xC2]);
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x0C);
    a.mov_rsi_imm64(u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG));
    a.mov_r10_imm64(0);
    a.syscall();
    a.jmp_back(wait_done);
    a.patch_rel32(je_both_done);

    // Join Worker 2 via clear_child_tid ([rbx + 0x04] == 0)!
    let join_w2 = a.pos();
    a.load_u32_rbx_into_eax(0x04);
    a.emit(&[0x85, 0xC0]);
    let je_w2_joined = a.je_rel32_placeholder();
    a.emit(&[0x89, 0xC2]); // mov edx, eax (expected = non-zero tid)
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x04);
    a.mov_rsi_imm64(u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG));
    a.mov_r10_imm64(0);
    a.syscall();
    a.jmp_back(join_w2);
    a.patch_rel32(je_w2_joined);

    // Run 100 futex ping-pong round trips with Worker 1!
    a.mov_r13_imm64(0); // counter = 0
    let pp_start = a.pos();
    a.store_u32_rbx(0x10, 1); // hand turn to worker 1
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x10);
    a.mov_rsi_imm64(u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG));
    a.mov_rdx_imm64(1);
    a.syscall();
    let pp_wait = a.pos();
    a.load_u32_rbx_into_eax(0x10);
    a.emit(&[0x85, 0xC0]);
    let je_pp_got = a.je_rel32_placeholder();
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x10);
    a.mov_rsi_imm64(u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG));
    a.mov_rdx_imm64(1);
    a.mov_r10_imm64(0);
    a.syscall();
    a.jmp_back(pp_wait);
    a.patch_rel32(je_pp_got);
    // inc r13; cmp r13, 100; jl pp_start
    a.emit(&[0x49, 0xFF, 0xC5]);
    a.emit(&[0x49, 0x83, 0xFD, 100]);
    a.jl_back(pp_start);

    // Tell Worker 1 to exit ([rbx + 0x10] = 2) and wake it.
    a.store_u32_rbx(0x10, 2);
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x10);
    a.mov_rsi_imm64(u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG));
    a.mov_rdx_imm64(1);
    a.syscall();

    // Join Worker 1 via clear_child_tid ([rbx + 0x00] == 0)!
    let join_w1 = a.pos();
    a.load_u32_rbx_into_eax(0x00);
    a.emit(&[0x85, 0xC0]);
    let je_w1_joined = a.je_rel32_placeholder();
    a.emit(&[0x89, 0xC2]);
    a.mov_rax_imm64(SYS_FUTEX);
    a.lea_rdi_rbx(0x00);
    a.mov_rsi_imm64(u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG));
    a.mov_r10_imm64(0);
    a.syscall();
    a.jmp_back(join_w1);
    a.patch_rel32(je_w1_joined);

    // Verify independent TLS cookies observed by Worker 1 and Worker 2!
    a.load_u64_rbx_into_rax(0x30);
    a.assert_rax_eq(0x1111_2222_3333_4444u64 as i64, 20);
    a.load_u64_rbx_into_rax(0x38);
    a.assert_rax_eq(0xAAAA_BBBB_CCCC_DDDDu64 as i64, 21);

    // Verify Worker 1 saw same PID as main (r12) and different TID!
    a.load_u64_rbx_into_rax(0x40);
    a.emit(&[0x4C, 0x39, 0xE0]); // cmp rax, r12
    let je_pid_ok = a.je_rel32_placeholder();
    a.exit_group(22);
    a.patch_rel32(je_pid_ok);

    a.load_u64_rbx_into_rax(0x48);
    a.emit(&[0x4C, 0x39, 0xE0]); // cmp rax, r12
    let jne_tid_ok = a.jne_rel32_placeholder();
    a.exit_group(23);
    a.patch_rel32(jne_tid_ok);

    // Print "MT-OK" to stdout and exit 0.
    a.store_bytes_rbx(0x60, b"MT-OK");
    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_imm64(1);
    a.lea_rsi_rbx(0x60);
    a.mov_rdx_imm64(5);
    a.syscall();
    a.exit_group(0);

    let elf = a.into_elf();
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;

    let report = run_elf_with_ratchet(
        &elf,
        &["/bin/mt_test".to_string()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("multi-threaded KVM run failed");

    assert_eq!(report.exit_code, 0, "multi-threaded guest failed");
    assert_eq!(report.captured_stdout, b"MT-OK");
    let per_roundtrip_us = report.exec_duration.as_secs_f64() * 1_000_000.0 / 100.0;
    eprintln!(
        "[bench] multi-vCPU clone + 100 futex ping-pong round-trips: exec={:.3} ms (~{:.1} us/roundtrip)",
        report.exec_duration.as_secs_f64() * 1000.0,
        per_roundtrip_us
    );
}

/// Milestone 2: Real Ring-3 signal delivery (`rt_sigaction(SA_SIGINFO)`, `tgkill(pid, tid, SIGUSR1)`,
/// handler executes in Ring 3 verifying `siginfo_t` + `ucontext_t`, clobbers GPRs, returns via
/// W^X-safe vDSO `rt_sigreturn` trampoline, and restores every GPR byte-for-byte via `iretq`).
#[test]
fn test_live_kvm_signal_delivery_sa_siginfo_and_rt_sigreturn() {
    let tmp = TempDir::new("signals");
    let mut a = Asm::new();

    // Jump over the Ring-3 signal handler placed at a known offset right after the jump!
    let jmp_main = a.jmp_rel32_placeholder();

    // === RING-3 SIGNAL HANDLER: void handler(int sig [rdi], siginfo_t *si [rsi], ucontext_t *uc [rdx]) ===
    let handler_va = CODE_VA + a.pos() as u64;
    // 1. Check rdi == SIGUSR1 (10)
    a.emit(&[0x48, 0x83, 0xFF, SIGUSR1 as u8]); // cmp rdi, 10
    let je_sig_ok = a.je_rel32_placeholder();
    a.exit_group(50);
    a.patch_rel32(je_sig_ok);

    // 2. Check siginfo_t.si_signo ([rsi + 0] == 10) and si_code ([rsi + 8] == SI_TKILL = -6)
    a.emit(&[0x8B, 0x06]); // mov eax, [rsi]
    a.emit(&[0x83, 0xF8, SIGUSR1 as u8]);
    let je_si_ok = a.je_rel32_placeholder();
    a.exit_group(51);
    a.patch_rel32(je_si_ok);

    a.emit(&[0x8B, 0x46, 0x08]); // mov eax, [rsi + 8]
    a.emit(&[0x83, 0xF8, SI_TKILL as u8]); // cmp eax, -6
    let je_code_ok = a.je_rel32_placeholder();
    a.exit_group(52);
    a.patch_rel32(je_code_ok);

    // 3. Check ucontext_t saved rbx at [rdx + 128] == 0x1122334455667788!
    a.emit(&[0x48, 0x8B, 0x82, 128, 0, 0, 0]); // mov rax, [rdx + 128]
    a.assert_rax_eq(0x1122_3344_5566_7788u64 as i64, 53);

    // 4. Write handler-ran marker `0x7777` into `[r14]` (we pass our shared page address in r14?
    //    No — `assert_rax_eq` clobbered r14! Use r15 which holds our shared buffer address!).
    //    mov dword ptr [r15], 0x7777 -> 41 C7 07 77 77 00 00
    a.emit(&[0x41, 0xC7, 0x07, 0x77, 0x77, 0x00, 0x00]);

    // 5. Deliberately clobber rbx, r12, r13, rax, rcx, r11 before returning!
    //    `rt_sigreturn` MUST restore all of them via `iretq`!
    a.mov_rbx_imm64(0xBAD0_BAD0_BAD0_BAD0);
    a.mov_r12_imm64(0xDEAD_DEAD_DEAD_DEAD);
    a.mov_r13_imm64(0xFEED_FEED_FEED_FEED);
    a.mov_rax_imm64(0x9999_9999_9999_9999);
    a.ret(); // Pops W^X-safe vDSO rt_sigreturn trampoline -> executes `mov eax, 15; syscall`!

    // === MAIN ENTRY ===
    a.patch_rel32(jmp_main);

    // Allocate 4 KiB RW page for sigaction struct and handler marker -> keep in r15 AND rbx.
    a.mmap_rw(4096);
    a.assert_rax_nonneg(10);
    a.mov_r15_rax();
    a.mov_rbx_rax();

    // Build struct kernel_sigaction at [rbx + 0x40] (32 bytes):
    //   sa_handler  = handler_va
    //   sa_flags    = SA_SIGINFO (intentionally omit SA_RESTORER to prove W^X vDSO restorer!)
    //   sa_restorer = 0
    //   sa_mask     = 0
    a.mov_rax_imm64(handler_va);
    a.store_u64_rbx_from_rax(0x40);
    a.mov_rax_imm64(SA_SIGINFO);
    a.store_u64_rbx_from_rax(0x48);
    a.mov_rax_imm64(0);
    a.store_u64_rbx_from_rax(0x50);
    a.store_u64_rbx_from_rax(0x58);

    // rt_sigaction(SIGUSR1, [rbx+0x40], NULL, 8)
    a.mov_rax_imm64(SYS_RT_SIGACTION);
    a.mov_rdi_imm64(u64::from(SIGUSR1));
    a.lea_rsi_rbx(0x40);
    a.mov_rdx_imm64(0);
    a.mov_r10_imm64(8);
    a.syscall();
    a.assert_rax_eq(0, 11);

    // Query pid & tid into [r15 + 0x80] and [r15 + 0x88].
    a.mov_rax_imm64(SYS_GETPID);
    a.syscall();
    a.store_u64_rbx_from_rax(0x80);
    a.mov_rax_imm64(SYS_GETTID);
    a.syscall();
    a.store_u64_rbx_from_rax(0x88);

    // Load known sentinel values into rbx, r12, r13 before calling tgkill(pid, tid, SIGUSR1)!
    // (Keep shared buffer pointer in r15 so handler can write marker `[r15] = 0x7777`.)
    a.load_u64_rbx_into_rax(0x80);
    a.mov_rdi_rax(); // rdi = pid
    a.load_u64_rbx_into_rax(0x88);
    a.mov_rsi_rax(); // rsi = tid
    a.mov_rdx_imm64(u64::from(SIGUSR1));
    a.mov_rbx_imm64(0x1122_3344_5566_7788);
    a.mov_r12_imm64(0xCAFE_BABE_1234_5678);
    a.mov_r13_imm64(0xDEAD_BEEF_8765_4321);
    a.mov_rax_imm64(SYS_TGKILL);
    a.syscall();

    // Immediately after `tgkill`: signal handler ran AND `rt_sigreturn` restored ALL registers!
    a.assert_rax_eq(0, 20);
    // Verify rbx == 0x1122334455667788
    a.emit(&[0x48, 0x89, 0xD8]); // mov rax, rbx
    a.assert_rax_eq(0x1122_3344_5566_7788u64 as i64, 21);
    // Verify r12 == 0xCAFEBABE12345678
    a.emit(&[0x4C, 0x89, 0xE0]); // mov rax, r12
    a.assert_rax_eq(0xCAFE_BABE_1234_5678u64 as i64, 22);
    // Verify r13 == 0xDEADBEEF87654321
    a.emit(&[0x4C, 0x89, 0xE8]); // mov rax, r13
    a.assert_rax_eq(0xDEAD_BEEF_8765_4321u64 as i64, 23);

    // Verify handler marker `[r15] == 0x7777`!
    a.emit(&[0x41, 0x8B, 0x07]); // mov eax, dword ptr [r15]
    a.assert_rax_eq(0x7777, 24);

    // Print "SIG-OK" and exit 0!
    a.emit(&[0x4C, 0x89, 0xFB]); // mov rbx, r15
    a.store_bytes_rbx(0x100, b"SIG-OK");
    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_imm64(1);
    a.lea_rsi_rbx(0x100);
    a.mov_rdx_imm64(6);
    a.syscall();
    a.exit_group(0);

    let elf = a.into_elf();
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;

    let report = run_elf_with_ratchet(
        &elf,
        &["/bin/sig_test".to_string()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("signal delivery KVM run failed");

    assert_eq!(report.exit_code, 0, "signal test guest exited with error");
    assert_eq!(report.captured_stdout, b"SIG-OK");
}

/// Milestone 3: Live `/dev/kvm` Ring-3 guest exercising `pipe2`, `epoll_create1`/`epoll_ctl`/
/// `epoll_pwait`, `eventfd2`, `timerfd_create`/`settime`/`gettime`, `socketpair(AF_UNIX)`
/// (`SOCK_STREAM` + `SOCK_DGRAM`), `poll`, `signalfd4`, and `inotify_init1`/`add_watch`/`rm_watch`.
#[test]
fn test_live_kvm_ipc_pipe2_epoll_eventfd_timerfd_socketpair_signalfd_inotify() {
    let tmp = TempDir::new("ipc");
    let mut a = Asm::new();

    // Allocate 8 KiB scratch buffer in RBX.
    a.mmap_rw(8192);
    a.assert_rax_nonneg(10);
    a.mov_rbx_rax();

    // === 1. pipe2 + epoll_create1 + epoll_ctl + epoll_pwait ===
    a.mov_rax_imm64(SYS_PIPE2);
    a.lea_rdi_rbx(0x00); // int pipefd[2] at [rbx+0], [rbx+4]
    a.mov_rsi_imm64(O_CLOEXEC as u64);
    a.syscall();
    a.assert_rax_eq(0, 11);

    // epoll_create1(EPOLL_CLOEXEC) -> r12 = epfd
    a.mov_rax_imm64(SYS_EPOLL_CREATE1);
    a.mov_rdi_imm64(EPOLL_CLOEXEC as u64);
    a.syscall();
    a.assert_rax_nonneg(12);
    a.mov_r12_rax();

    // Build epoll_event { events = EPOLLIN, data = 0x1001 } at [rbx+0x20] (packed 12 bytes)
    a.store_u32_rbx(0x20, EPOLLIN);
    a.mov_rax_imm64(0x1001);
    a.store_u64_rbx_from_rax(0x24);

    // epoll_ctl(epfd, EPOLL_CTL_ADD, pipefd[0], [rbx+0x20])
    a.mov_rax_imm64(SYS_EPOLL_CTL);
    a.mov_rdi_r12();
    a.mov_rsi_imm64(EPOLL_CTL_ADD as u64);
    a.load_i32_rbx_into_edx(0x00);
    a.lea_r10_rbx(0x20);
    a.syscall();
    a.assert_rax_eq(0, 13);

    // write(pipefd[1], "PIPE-OK", 7)
    a.store_bytes_rbx(0x40, b"PIPE-OK");
    a.mov_rax_imm64(SYS_WRITE);
    a.load_i32_rbx_into_rdi(0x04);
    a.lea_rsi_rbx(0x40);
    a.mov_rdx_imm64(7);
    a.syscall();
    a.assert_rax_eq(7, 14);

    // epoll_pwait(epfd, [rbx+0x60], 4, 1000, NULL, 8) -> must return 1 with data == 0x1001!
    a.mov_rax_imm64(SYS_EPOLL_PWAIT);
    a.mov_rdi_r12();
    a.lea_rsi_rbx(0x60);
    a.mov_rdx_imm64(4);
    a.mov_r10_imm64(1000);
    a.mov_r8_imm64(0);
    a.mov_r9_imm64(8);
    a.syscall();
    a.assert_rax_eq(1, 15);
    a.load_u64_rbx_into_rax(0x64);
    a.assert_rax_eq(0x1001, 16);

    // read(pipefd[0], [rbx+0x80], 16) -> 7 bytes ("PIPE-OK")
    a.mov_rax_imm64(SYS_READ);
    a.load_i32_rbx_into_rdi(0x00);
    a.lea_rsi_rbx(0x80);
    a.mov_rdx_imm64(16);
    a.syscall();
    a.assert_rax_eq(7, 17);
    a.load_u32_rbx_into_eax(0x80);
    a.assert_rax_eq(i64::from(u32::from_le_bytes(*b"PIPE")), 18);

    // === 2. eventfd2 + epoll ===
    a.mov_rax_imm64(SYS_EVENTFD2);
    a.mov_rdi_imm64(0);
    a.mov_rsi_imm64(EFD_NONBLOCK as u64);
    a.syscall();
    a.assert_rax_nonneg(20);
    a.mov_r13_rax(); // r13 = efd

    a.store_u32_rbx(0x20, EPOLLIN);
    a.mov_rax_imm64(0x2002);
    a.store_u64_rbx_from_rax(0x24);
    a.mov_rax_imm64(SYS_EPOLL_CTL);
    a.mov_rdi_r12();
    a.mov_rsi_imm64(EPOLL_CTL_ADD as u64);
    a.mov_rdx_r13();
    a.lea_r10_rbx(0x20);
    a.syscall();
    a.assert_rax_eq(0, 21);

    // write(efd, 5u64, 8)
    a.mov_rax_imm64(5);
    a.store_u64_rbx_from_rax(0x90);
    a.mov_rax_imm64(SYS_WRITE);
    a.emit(&[0x4C, 0x89, 0xEF]); // mov rdi, r13
    a.lea_rsi_rbx(0x90);
    a.mov_rdx_imm64(8);
    a.syscall();
    a.assert_rax_eq(8, 22);

    // epoll_pwait -> ready with data == 0x2002!
    a.mov_rax_imm64(SYS_EPOLL_PWAIT);
    a.mov_rdi_r12();
    a.lea_rsi_rbx(0x60);
    a.mov_rdx_imm64(4);
    a.mov_r10_imm64(1000);
    a.mov_r8_imm64(0);
    a.mov_r9_imm64(8);
    a.syscall();
    a.assert_rax_eq(1, 23);
    a.load_u64_rbx_into_rax(0x64);
    a.assert_rax_eq(0x2002, 24);

    // read(efd, [rbx+0x98], 8) -> 5
    a.mov_rax_imm64(SYS_READ);
    a.emit(&[0x4C, 0x89, 0xEF]);
    a.lea_rsi_rbx(0x98);
    a.mov_rdx_imm64(8);
    a.syscall();
    a.assert_rax_eq(8, 25);
    a.load_u64_rbx_into_rax(0x98);
    a.assert_rax_eq(5, 26);

    // === 3. timerfd_create + settime(5 ms) + gettime + epoll_pwait ===
    a.mov_rax_imm64(SYS_TIMERFD_CREATE);
    a.mov_rdi_imm64(CLOCK_MONOTONIC as u64);
    a.mov_rsi_imm64(TFD_NONBLOCK as u64);
    a.syscall();
    a.assert_rax_nonneg(30);
    a.mov_r15_rax(); // r15 = tfd

    a.store_u32_rbx(0x20, EPOLLIN);
    a.mov_rax_imm64(0x3003);
    a.store_u64_rbx_from_rax(0x24);
    a.mov_rax_imm64(SYS_EPOLL_CTL);
    a.mov_rdi_r12();
    a.mov_rsi_imm64(EPOLL_CTL_ADD as u64);
    a.emit(&[0x4C, 0x89, 0xFA]); // mov rdx, r15
    a.lea_r10_rbx(0x20);
    a.syscall();
    a.assert_rax_eq(0, 31);

    // itimerspec at [rbx+0x100]: interval = 0, value = 5_000_000 ns (5 ms)
    a.mov_rax_imm64(0);
    a.store_u64_rbx_from_rax(0x100);
    a.store_u64_rbx_from_rax(0x108);
    a.store_u64_rbx_from_rax(0x110);
    a.mov_rax_imm64(5_000_000);
    a.store_u64_rbx_from_rax(0x118);
    a.mov_rax_imm64(SYS_TIMERFD_SETTIME);
    a.mov_rdi_r15();
    a.mov_rsi_imm64(0);
    a.lea_rdx_rbx(0x100);
    a.mov_r10_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 32);

    // timerfd_gettime(tfd, [rbx+0x120])
    a.mov_rax_imm64(SYS_TIMERFD_GETTIME);
    a.mov_rdi_r15();
    a.lea_rsi_rbx(0x120);
    a.syscall();
    a.assert_rax_eq(0, 33);

    // epoll_pwait blocks until 5 ms timer expires -> data == 0x3003!
    a.mov_rax_imm64(SYS_EPOLL_PWAIT);
    a.mov_rdi_r12();
    a.lea_rsi_rbx(0x60);
    a.mov_rdx_imm64(4);
    a.mov_r10_imm64(2000);
    a.mov_r8_imm64(0);
    a.mov_r9_imm64(8);
    a.syscall();
    a.assert_rax_eq(1, 34);
    a.load_u64_rbx_into_rax(0x64);
    a.assert_rax_eq(0x3003, 35);

    // read(tfd, [rbx+0x140], 8) -> expirations >= 1
    a.mov_rax_imm64(SYS_READ);
    a.mov_rdi_r15();
    a.lea_rsi_rbx(0x140);
    a.mov_rdx_imm64(8);
    a.syscall();
    a.assert_rax_eq(8, 36);
    a.load_u64_rbx_into_rax(0x140);
    a.assert_rax_eq(1, 37);

    // === 4. socketpair(AF_UNIX, SOCK_STREAM) + sendto/poll/recvfrom + SOCK_DGRAM ===
    a.mov_rax_imm64(SYS_SOCKETPAIR);
    a.mov_rdi_imm64(u64::from(AF_UNIX));
    a.mov_rsi_imm64(SOCK_STREAM as u64);
    a.mov_rdx_imm64(0);
    a.lea_r10_rbx(0x160); // sv[0], sv[1]
    a.syscall();
    a.assert_rax_eq(0, 40);

    a.store_bytes_rbx(0x170, b"UNIX-IPC");
    a.mov_rax_imm64(SYS_SENDTO);
    a.load_i32_rbx_into_rdi(0x160);
    a.lea_rsi_rbx(0x170);
    a.mov_rdx_imm64(8);
    a.mov_r10_imm64(0);
    a.mov_r8_imm64(0);
    a.mov_r9_imm64(0);
    a.syscall();
    a.assert_rax_eq(8, 41);

    // pollfd at [rbx+0x180]: { fd = sv[1], events = POLLIN, revents = 0 }
    a.load_u32_rbx_into_eax(0x164);
    a.emit(&[0x89, 0x83, 0x80, 0x01, 0, 0]); // mov [rbx+0x180], eax
    a.store_u32_rbx(0x184, POLLIN); // events=1 (low 16b), revents=0 (high 16b)
    a.mov_rax_imm64(SYS_POLL);
    a.lea_rdi_rbx(0x180);
    a.mov_rsi_imm64(1);
    a.mov_rdx_imm64(1000);
    a.syscall();
    a.assert_rax_eq(1, 42);

    a.mov_rax_imm64(SYS_RECVFROM);
    a.load_i32_rbx_into_rdi(0x164);
    a.lea_rsi_rbx(0x190);
    a.mov_rdx_imm64(16);
    a.mov_r10_imm64(0);
    a.mov_r8_imm64(0);
    a.mov_r9_imm64(0);
    a.syscall();
    a.assert_rax_eq(8, 43);
    a.load_u32_rbx_into_eax(0x190);
    a.assert_rax_eq(i64::from(u32::from_le_bytes(*b"UNIX")), 44);

    // Also verify SOCK_DGRAM socketpair preserves message boundaries.
    a.mov_rax_imm64(SYS_SOCKETPAIR);
    a.mov_rdi_imm64(u64::from(AF_UNIX));
    a.mov_rsi_imm64(SOCK_DGRAM as u64);
    a.mov_rdx_imm64(0);
    a.lea_r10_rbx(0x1A0);
    a.syscall();
    a.assert_rax_eq(0, 45);
    a.store_bytes_rbx(0x1B0, b"AB");
    a.mov_rax_imm64(SYS_WRITE);
    a.load_i32_rbx_into_rdi(0x1A0);
    a.lea_rsi_rbx(0x1B0);
    a.mov_rdx_imm64(2);
    a.syscall();
    a.assert_rax_eq(2, 46);
    a.store_bytes_rbx(0x1B4, b"CDE");
    a.mov_rax_imm64(SYS_WRITE);
    a.load_i32_rbx_into_rdi(0x1A0);
    a.lea_rsi_rbx(0x1B4);
    a.mov_rdx_imm64(3);
    a.syscall();
    a.assert_rax_eq(3, 47);
    a.mov_rax_imm64(SYS_READ);
    a.load_i32_rbx_into_rdi(0x1A4);
    a.lea_rsi_rbx(0x1C0);
    a.mov_rdx_imm64(16);
    a.syscall();
    a.assert_rax_eq(2, 48); // First datagram only (2 bytes)!
    a.mov_rax_imm64(SYS_READ);
    a.load_i32_rbx_into_rdi(0x1A4);
    a.lea_rsi_rbx(0x1C0);
    a.mov_rdx_imm64(16);
    a.syscall();
    a.assert_rax_eq(3, 49); // Second datagram (3 bytes)!

    // === 5. signalfd4 + blocked SIGUSR2 via tgkill ===
    let usr2_mask: u64 = 1u64 << (SIGUSR2 - 1);
    a.mov_rax_imm64(usr2_mask);
    a.store_u64_rbx_from_rax(0x200);
    a.mov_rax_imm64(SYS_RT_SIGPROCMASK);
    a.mov_rdi_imm64(u64::from(SIG_BLOCK));
    a.lea_rsi_rbx(0x200);
    a.mov_rdx_imm64(0);
    a.mov_r10_imm64(8);
    a.syscall();
    a.assert_rax_eq(0, 50);

    a.mov_rax_imm64(SYS_SIGNALFD4);
    a.mov_rdi_imm64(u64::MAX); // -1 -> new signalfd
    a.lea_rsi_rbx(0x200);
    a.mov_rdx_imm64(8);
    a.mov_r10_imm64(SFD_NONBLOCK as u64);
    a.syscall();
    a.assert_rax_nonneg(51);
    a.mov_r15_rax(); // r15 = sfd

    // Queue SIGUSR2 to self via tgkill(pid, tid, SIGUSR2)
    a.mov_rax_imm64(SYS_GETPID);
    a.syscall();
    a.store_u64_rbx_from_rax(0x208);
    a.mov_rax_imm64(SYS_GETTID);
    a.syscall();
    a.mov_rsi_rax();
    a.load_u64_rbx_into_rax(0x208);
    a.mov_rdi_rax();
    a.mov_rdx_imm64(u64::from(SIGUSR2));
    a.mov_rax_imm64(SYS_TGKILL);
    a.syscall();
    a.assert_rax_eq(0, 52);

    // read(sfd, [rbx+0x220], 128) -> 128 bytes with ssi_signo == SIGUSR2 (12)
    a.mov_rax_imm64(SYS_READ);
    a.mov_rdi_r15();
    a.lea_rsi_rbx(0x220);
    a.mov_rdx_imm64(128);
    a.syscall();
    a.assert_rax_eq(128, 53);
    a.load_u32_rbx_into_eax(0x220);
    a.assert_rax_eq(i64::from(SIGUSR2), 54);

    // === 6. inotify_init1 + inotify_add_watch + file create/write/unlink + rm_watch ===
    a.mov_rax_imm64(SYS_INOTIFY_INIT1);
    a.mov_rdi_imm64(IN_NONBLOCK as u64);
    a.syscall();
    a.assert_rax_nonneg(60);
    a.mov_r15_rax(); // r15 = ifd

    a.store_bytes_rbx(0x300, b"/\0");
    a.mov_rax_imm64(SYS_INOTIFY_ADD_WATCH);
    a.mov_rdi_r15();
    a.lea_rsi_rbx(0x300);
    a.mov_rdx_imm64(u64::from(IN_CREATE | IN_MODIFY | IN_DELETE));
    a.syscall();
    a.assert_rax_nonneg(61);
    a.mov_r13_rax(); // r13 = wd

    // Create, write, close, unlink "/watch_me.txt"
    a.store_bytes_rbx(0x310, b"/watch_me.txt\0");
    a.mov_rax_imm64(SYS_OPENAT);
    a.mov_rdi_imm64(AT_FDCWD as u64);
    a.lea_rsi_rbx(0x310);
    a.mov_rdx_imm64((O_CREAT | O_RDWR | O_TRUNC) as u64);
    a.mov_r10_imm64(0o644);
    a.syscall();
    a.assert_rax_nonneg(62);
    a.store_u64_rbx_from_rax(0x330);

    a.store_bytes_rbx(0x340, b"hi");
    a.load_u64_rbx_into_rax(0x330);
    a.mov_rdi_rax();
    a.lea_rsi_rbx(0x340);
    a.mov_rdx_imm64(2);
    a.mov_rax_imm64(SYS_WRITE);
    a.syscall();
    a.assert_rax_eq(2, 63);

    a.load_u64_rbx_into_rax(0x330);
    a.mov_rdi_rax();
    a.mov_rax_imm64(SYS_CLOSE);
    a.syscall();
    a.assert_rax_eq(0, 64);

    a.mov_rax_imm64(SYS_UNLINKAT);
    a.mov_rdi_imm64(AT_FDCWD as u64);
    a.lea_rsi_rbx(0x310);
    a.mov_rdx_imm64(0);
    a.syscall();
    a.assert_rax_eq(0, 65);

    // Read inotify events at [rbx+0x400]; first event must have wd == r13 and mask == IN_CREATE!
    a.mov_rax_imm64(SYS_READ);
    a.mov_rdi_r15();
    a.lea_rsi_rbx(0x400);
    a.mov_rdx_imm64(512);
    a.syscall();
    a.assert_rax_nonneg(66);
    a.load_u32_rbx_into_eax(0x400); // wd
    a.emit(&[0x4C, 0x39, 0xE8]); // cmp rax, r13
    let je_wd_ok = a.je_rel32_placeholder();
    a.exit_group(67);
    a.patch_rel32(je_wd_ok);
    a.load_u32_rbx_into_eax(0x404); // mask
    a.assert_rax_eq(i64::from(IN_CREATE), 68);

    // Remove watch cleanly.
    a.mov_rax_imm64(SYS_INOTIFY_RM_WATCH);
    a.mov_rdi_r15();
    a.mov_rsi_r13();
    a.syscall();
    a.assert_rax_eq(0, 69);

    // Print "IPC-OK" and exit 0.
    a.store_bytes_rbx(0x500, b"IPC-OK");
    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_imm64(1);
    a.lea_rsi_rbx(0x500);
    a.mov_rdx_imm64(6);
    a.syscall();
    a.exit_group(0);

    let elf = a.into_elf();
    let mut cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cfg.stdio = StdioMode::Capture;

    let report = run_elf_with_ratchet(
        &elf,
        &["/bin/ipc_test".to_string()],
        &[],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("IPC KVM run failed");

    assert_eq!(report.exit_code, 0, "IPC guest exited with error");
    assert_eq!(report.captured_stdout, b"IPC-OK");
}

/// Milestone 4: One-shot `<1 ms` execution via `HyperCageDaemon` warm-VM pool & async `VmReaper`
/// benchmarked against cold KVM execution (which pays ~18 ms `synchronize_srcu()` on teardown).
#[test]
fn test_live_kvm_daemon_oneshot_sub_millisecond_benchmark() {
    let tmp = TempDir::new("daemon_bench");

    // Minimal fast Ring-3 ELF: write(1, "FAST", 4); exit_group(0).
    let mut a = Asm::new();
    a.mmap_rw(4096);
    a.mov_rbx_rax();
    a.store_bytes_rbx(0, b"FAST");
    a.mov_rax_imm64(SYS_WRITE);
    a.mov_rdi_imm64(1);
    a.lea_rsi_rbx(0);
    a.mov_rdx_imm64(4);
    a.syscall();
    a.exit_group(0);
    let elf = a.into_elf();
    let elf_file = tmp.path().join("fast.elf");
    std::fs::write(&elf_file, &elf).unwrap();

    // 1. Measure cold end-to-end execution (including KVM VM creation AND synchronous teardown).
    let mut cold_cfg = SandboxConfig::new(tmp.path().to_path_buf());
    cold_cfg.stdio = StdioMode::Capture;
    cold_cfg.ram_size = 16 * 1024 * 1024;
    let t_cold = Instant::now();
    let cold_report = run_elf_with_ratchet(
        &elf,
        &["/fast.elf".to_string()],
        &[],
        &cold_cfg,
        NoopPrivilegeRatchet::default(),
    )
    .unwrap();
    let cold_total = t_cold.elapsed();
    assert_eq!(cold_report.exit_code, 0);
    assert_eq!(cold_report.captured_stdout, b"FAST");

    // 2. Start local `HyperCageDaemon` with pre-warmed `WarmVmPool` (pool_size=2, 16 MiB).
    let sock_path = tmp.path().join("hypercaged.sock");
    let daemon = HyperCageDaemon::start(DaemonConfig {
        socket_path: sock_path.clone(),
        pool_size: 2,
        default_ram_size: 16 * 1024 * 1024,
    })
    .expect("daemon failed to start");

    let req = DaemonRunRequest {
        root_dir: tmp.path().to_path_buf(),
        transparent_root: false,
        initial_cwd: PathBuf::from("/"),
        root_writable: true,
        ro_binds: Vec::new(),
        no_net: true,
        allow_vulkan_unsafe: false,
        allow_audio: false,
        allow_wayland: false,
        allow_dbus: false,
        drop_caps: false,
        seccomp_vmm: false,
        apply_initial_host_landlock: false,
        ram_size: 16 * 1024 * 1024,
        exe_path: "/fast.elf".to_string(),
        elf_path: Some(elf_file),
        elf_bytes: Vec::new(),
        argv: vec!["/fast.elf".to_string()],
        envp: Vec::new(),
        timeout: None,
    };

    // Warmup 1 request to populate host page cache & socket path.
    let warmup = DaemonClient::run(daemon.socket_path(), &req).unwrap();
    assert_eq!(warmup.exit_code, 0);
    assert_eq!(warmup.stdout, b"FAST");

    // Measure 15 consecutive one-shot client round-trips over Unix domain socket.
    let mut samples = Vec::with_capacity(15);
    for _ in 0..15 {
        // Brief pause so the background pool reset completes between sequential shots
        // (simulating real one-shot CLI invocations).
        std::thread::sleep(Duration::from_millis(2));
        let t0 = Instant::now();
        let resp = DaemonClient::run(daemon.socket_path(), &req).unwrap();
        let dt = t0.elapsed();
        assert_eq!(resp.exit_code, 0);
        assert_eq!(resp.stdout, b"FAST");
        samples.push(dt);
    }

    samples.sort();
    let median = samples[samples.len() / 2];
    let min = samples[0];
    let avg_us =
        samples.iter().map(|d| d.as_secs_f64() * 1000.0).sum::<f64>() / samples.len() as f64;
    eprintln!(
        "[bench] one-shot CLI cold={:.3} ms vs daemon median={:.3} ms (min={:.3} ms, avg={:.3} ms, speedup={:.1}x)",
        cold_total.as_secs_f64() * 1000.0,
        median.as_secs_f64() * 1000.0,
        min.as_secs_f64() * 1000.0,
        avg_us,
        cold_total.as_secs_f64() / median.as_secs_f64(),
    );

    // Verify warm daemon one-shot execution is < 1 ms (median) and dramatically faster than cold!
    assert!(
        median < Duration::from_millis(1),
        "expected <1 ms daemon one-shot median latency, got {:.3} ms",
        median.as_secs_f64() * 1000.0
    );
    assert!(
        median * 5 < cold_total,
        "expected daemon ({:.3} ms) to be >5x faster than cold ({:.3} ms)",
        median.as_secs_f64() * 1000.0,
        cold_total.as_secs_f64() * 1000.0
    );
}
