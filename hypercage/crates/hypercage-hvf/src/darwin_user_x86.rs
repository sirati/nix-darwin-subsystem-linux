//! Tier-1 non-HVF `x86_64-apple-darwin` native execution testing backend
//! (`DarwinUserX86Vm` / `DarwinUserX86Vcpu`).
//!
//! Designed for x86_64 macOS testing environments without nested Intel VMX
//! (`sysctl kern.hv_support == 0`, such as AMD-hosted macOS Sonoma QEMU VMs).
//!
//! How it works:
//! - Reserves a linear guest virtual address arena above macOS's 4 GiB `__PAGEZERO`
//!   (preferred base `0x2_0000_0000`, exposed via `GuestMemory::user_va_base()`).
//! - Enforces hardware W^X page permissions via real Darwin `mprotect(2)`.
//! - Executes unmodified x86_64 Linux PIE ELF machine instructions natively on a
//!   dedicated worker thread with a 64 KiB `sigaltstack`.
//! - On macOS x86_64, Linux syscall numbers (`0..512`, XNU class `0`) automatically
//!   trap in the XNU kernel as `SIGSYS` (`sig=12`) with all 16 GPRs, `rip`, `rsp`,
//!   and `rflags` intact in `uc_mcontext->__ss` — zero binary patching required!
//! - The async-signal-safe `SIGSYS` / `SIGSEGV` / `SIGBUS` / `SIGILL` handler
//!   exchanges register state with the VMM thread over a POSIX pipe so the entire
//!   `#![forbid(unsafe_code)]` `hypercage-kernel` runs unmodified against real Darwin
//!   XNU, APFS, kqueue, Seatbelt, and Mach VM APIs.

use std::sync::Arc;

use hypercage_abi::hypervisor::{Arch, HypervisorBackend, HypervisorExit, HypervisorVcpu, VcpuRegs};
use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms, SharedGuestMemory};
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
use hypercage_abi::structs::GuestRegs;

use crate::HvfError;

/// Preferred guest virtual address base on `x86_64-apple-darwin` (8 GiB, cleanly above
/// macOS's 4 GiB `__PAGEZERO` and below the 64 GiB `SPARSE_VA_MIN` boundary).
pub const DARWIN_USER_VA_BASE: u64 = 0x0000_0002_0000_0000;

const PAGE_SIZE: u64 = 4096;
const MIN_RAM_SIZE: u64 = 4 * 1024 * 1024;
const MAX_RAM_SIZE: u64 = 1024 * 1024 * 1024;

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
mod imp {
    use super::*;
    use core::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering};
    use std::sync::Once;
    use std::thread::JoinHandle;

    use crate::hvf_sys::{mmap, munmap, MAP_ANON, MAP_FAILED, MAP_FIXED, MAP_PRIVATE, PROT_READ, PROT_WRITE};
    const MAP_SHARED: i32 = 0x0001;
    const PROT_NONE: i32 = 0x00;
    const PROT_EXEC: i32 = 0x04;

    // Verified Darwin x86_64 signal numbers and sigaction flags.
    const SIGILL: i32 = 4;
    const SIGTRAP: i32 = 5;
    const SIGBUS: i32 = 10;
    const SIGSEGV: i32 = 11;
    const SIGSYS: i32 = 12;
    const SIGUSR2: i32 = 31;
    const SA_ONSTACK: i32 = 0x0001;
    const SA_SIGINFO: i32 = 0x0040;
    const ALTSTACK_SIZE: usize = 64 * 1024;

    // Pipe command/event tags exchanged between guest signal handler and VMM thread.
    const EV_SYSCALL: u8 = 1;
    const EV_FAULT: u8 = 2;
    const EV_INTERRUPT: u8 = 3;

    const CMD_RESUME_RET: u8 = 1;
    const CMD_SET_REGS: u8 = 2;
    const CMD_EXIT: u8 = 3;

    #[repr(C)]
    struct SigAction {
        sa_sigaction: usize,
        sa_mask: u32,
        sa_flags: i32,
    }

    #[repr(C)]
    struct StackT {
        ss_sp: *mut c_void,
        ss_size: usize,
        ss_flags: i32,
    }

    #[repr(C)]
    struct DarwinExceptionState64 {
        trapno: u16,
        cpu: u16,
        err: u32,
        faultvaddr: u64,
    }

    #[repr(C)]
    struct DarwinThreadState64 {
        rax: u64,
        rbx: u64,
        rcx: u64,
        rdx: u64,
        rdi: u64,
        rsi: u64,
        rbp: u64,
        rsp: u64,
        r8: u64,
        r9: u64,
        r10: u64,
        r11: u64,
        r12: u64,
        r13: u64,
        r14: u64,
        r15: u64,
        rip: u64,
        rflags: u64,
        cs: u64,
        fs: u64,
        gs: u64,
    }

    #[repr(C)]
    struct DarwinFloatState64 {
        _pre_xmm: [u8; 168],
        xmm: [[u8; 16]; 16],
        _post_xmm: [u8; 104],
    }

    #[repr(C)]
    struct DarwinMcontext64 {
        es: DarwinExceptionState64,
        ss: DarwinThreadState64,
        fs: DarwinFloatState64,
    }

    #[repr(C)]
    struct DarwinUcontext {
        _pad: [u8; 48],
        uc_mcontext: *mut DarwinMcontext64,
    }

    extern "C" {
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        fn pipe(fds: *mut i32) -> i32;
        fn poll(fds: *mut PollFd, nfds: u32, timeout: i32) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
        fn sigaction(sig: i32, act: *const SigAction, oact: *mut SigAction) -> i32;
        fn sigaltstack(ss: *const StackT, oss: *mut StackT) -> i32;
        fn pthread_self() -> usize;
        fn pthread_kill(thread: usize, sig: i32) -> i32;
        fn sysctlbyname(
            name: *const u8,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *const c_void,
            newlen: usize,
        ) -> i32;
        fn clock_gettime(clk_id: i32, tp: *mut DarwinTimespec) -> i32;
    }

    #[repr(C)]
    #[derive(Default, Copy, Clone)]
    struct DarwinTimespec {
        tv_sec: i64,
        tv_nsec: i64,
    }

    const DARWIN_CLOCK_REALTIME: i32 = 0;
    const DARWIN_CLOCK_MONOTONIC: i32 = 6;

    #[inline]
    fn read_host_rdtsc() -> u64 {
        let lo: u32;
        let hi: u32;
        // SAFETY: Unprivileged `rdtsc` instruction on x86_64.
        unsafe {
            core::arch::asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        (u64::from(hi) << 32) | u64::from(lo)
    }

    fn read_host_tsc_khz() -> u64 {
        let mut freq_hz: u64 = 0;
        let mut sz = core::mem::size_of::<u64>();
        // SAFETY: `machdep.tsc.frequency\0` is a static NUL-terminated sysctl name and
        // `freq_hz`/`sz` are valid stack outputs.
        let rc = unsafe {
            sysctlbyname(
                b"machdep.tsc.frequency\0".as_ptr(),
                (&mut freq_hz as *mut u64).cast(),
                &mut sz,
                core::ptr::null(),
                0,
            )
        };
        if rc == 0 && freq_hz >= 1_000_000 {
            return freq_hz / 1000;
        }
        // Fallback 4 ms calibration if sysctl is unavailable.
        let mut t0 = DarwinTimespec::default();
        let mut t1 = DarwinTimespec::default();
        // SAFETY: `t0`/`t1` are valid stack `DarwinTimespec` structs.
        unsafe {
            clock_gettime(DARWIN_CLOCK_MONOTONIC, &mut t0);
        }
        let c0 = read_host_rdtsc();
        std::thread::sleep(std::time::Duration::from_millis(4));
        let c1 = read_host_rdtsc();
        // SAFETY: `t1` is a valid stack `DarwinTimespec`.
        unsafe {
            clock_gettime(DARWIN_CLOCK_MONOTONIC, &mut t1);
        }
        let dt_ns = (t1.tv_sec - t0.tv_sec) * 1_000_000_000 + (t1.tv_nsec - t0.tv_nsec);
        if dt_ns > 0 && c1 > c0 {
            (((c1 - c0) as u128 * 1_000_000u128) / (dt_ns as u128)) as u64
        } else {
            2_500_000
        }
    }

    #[inline]
    fn rip_is_rdtsc(rip: u64, ram_base: u64, ram_end: u64) -> bool {
        if rip < ram_base || rip.saturating_add(2) > ram_end {
            return false;
        }
        // SAFETY: `[rip, rip+2)` lies inside mapped `ArenaRam` (executable page).
        let b0 = unsafe { *(rip as *const u8) };
        let b1 = unsafe { *((rip + 1) as *const u8) };
        if b0 == 0x0F && b1 == 0x31 {
            return true; // RDTSC
        }
        if b0 == 0x0F && b1 == 0x01 && rip.saturating_add(3) <= ram_end {
            // SAFETY: `rip+2` lies inside `ArenaRam`.
            let b2 = unsafe { *((rip + 2) as *const u8) };
            if b2 == 0xF9 {
                return true; // RDTSCP
            }
        }
        false
    }

    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    const POLLIN: i16 = 0x0001;

    /// Fixed-size async-signal-safe registry mapping guest worker `pthread_self()`
    /// to its active `TrapChannel`.
    const MAX_SLOTS: usize = 256;
    static SLOT_THREADS: [AtomicU64; MAX_SLOTS] = [const { AtomicU64::new(0) }; MAX_SLOTS];
    static SLOT_CHANNELS: [AtomicPtr<TrapChannel>; MAX_SLOTS] =
        [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_SLOTS];
    static INSTALL_HANDLERS: Once = Once::new();

    #[repr(C)]
    struct TrapChannel {
        to_vmm_wr: i32,
        from_vmm_rd: i32,
        ram_va_base: u64,
        ram_len: u64,
        fs_base: AtomicU64,
        guest_tid: Arc<AtomicU64>,
        in_guest: AtomicBool,
        tsc_sigsegv: AtomicBool,
        abort_requested: AtomicBool,
        initial_boot: AtomicBool,
        host_exit_rsp: AtomicU64,
        host_exit_rip: AtomicU64,
        fault_vector: AtomicU8,
        fault_error: AtomicU64,
        fault_addr: AtomicU64,
        // Synchronized strictly by the ping-pong `to_vmm` / `from_vmm` pipe protocol:
        // only the guest signal handler writes before `write(to_vmm_wr)`, and only
        // the VMM thread mutates before `write(from_vmm_wr)`.
        regs: core::cell::UnsafeCell<GuestRegs>,
    }

    // SAFETY: `TrapChannel` access is strictly serialized by the pipe handshake.
    unsafe impl Sync for TrapChannel {}

    fn register_channel(tid: u64, ptr: *mut TrapChannel) -> Option<usize> {
        for i in 0..MAX_SLOTS {
            if SLOT_THREADS[i]
                .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                SLOT_CHANNELS[i].store(ptr, Ordering::Release);
                return Some(i);
            }
        }
        None
    }

    fn unregister_channel(idx: usize) {
        SLOT_CHANNELS[idx].store(core::ptr::null_mut(), Ordering::Release);
        SLOT_THREADS[idx].store(0, Ordering::Release);
    }

    fn lookup_channel(tid: u64) -> *mut TrapChannel {
        for i in 0..MAX_SLOTS {
            if SLOT_THREADS[i].load(Ordering::Acquire) == tid {
                return SLOT_CHANNELS[i].load(Ordering::Acquire);
            }
        }
        core::ptr::null_mut()
    }

    fn write_byte_nosig(fd: i32, b: u8) {
        let mut cur = [b; 1];
        loop {
            // SAFETY: `fd` is an open pipe write end and `cur` is a valid 1-byte buffer.
            let n = unsafe { write(fd, cur.as_mut_ptr().cast(), 1) };
            if n == 1 || n == 0 {
                return;
            }
        }
    }

    fn read_byte_nosig(fd: i32) -> u8 {
        let mut b = [0u8; 1];
        loop {
            // SAFETY: `fd` is an open pipe read end and `b` is a valid 1-byte buffer.
            let n = unsafe { read(fd, b.as_mut_ptr().cast(), 1) };
            if n == 1 {
                return b[0];
            }
            if n == 0 {
                return CMD_EXIT;
            }
        }
    }

    unsafe extern "C" fn darwin_trap_handler(
        sig: i32,
        _info: *mut c_void,
        ucontext: *mut c_void,
    ) {
        // SAFETY: `pthread_self()` is async-signal-safe on Darwin.
        let tid = unsafe { pthread_self() } as u64;
        let ch_ptr = lookup_channel(tid);
        if ch_ptr.is_null() || ucontext.is_null() {
            // Never reset `SIGSYS` or `SIGUSR2` to `SIG_DFL` (a harmless late teardown
            // `pthread_kill` on an already-unregistered worker must not terminate the
            // host process or disable Linux syscall trapping for sibling vCPU threads).
            if sig == SIGSYS || sig == SIGUSR2 {
                return;
            }
            let dfl = SigAction {
                sa_sigaction: 0, // SIG_DFL
                sa_mask: 0,
                sa_flags: 0,
            };
            // SAFETY: Restoring `SIG_DFL` is async-signal-safe.
            unsafe {
                let _ = sigaction(sig, &dfl, core::ptr::null_mut());
            }
            return;
        }
        // SAFETY: `ch_ptr` remains valid while this guest thread is alive and registered,
        // and `ucontext` is the kernel-provided `DarwinUcontext` pointer.
        let ch = unsafe { &*ch_ptr };
        let uc = unsafe { &*(ucontext as *const DarwinUcontext) };
        if uc.uc_mcontext.is_null() {
            return;
        }
        // SAFETY: `uc.uc_mcontext` points to the thread's mutable signal register frame.
        let mc = unsafe { &mut *uc.uc_mcontext };
        let ss = &mut mc.ss;

        // Abort/timeout request from VMM thread (e.g. deadline exceeded or Drop):
        // unwind cleanly back to the worker host stack without touching pipes.
        if ch.abort_requested.load(Ordering::Acquire) {
            ch.in_guest.store(false, Ordering::Release);
            ss.rip = ch.host_exit_rip.load(Ordering::Acquire);
            ss.rsp = ch.host_exit_rsp.load(Ordering::Acquire);
            return;
        }

        // First-entry bootstrap trap: atomically load all 16 GPRs, `rsp`, `rip`, and
        // `rflags` into XNU's signal frame so `sigreturn` enters guest code cleanly
        // without touching a single byte of the guest stack or red zone.
        if sig == SIGSYS && ch.initial_boot.swap(false, Ordering::AcqRel) {
            // SAFETY: VMM populated `ch.regs` before spawning this worker thread.
            let init = unsafe { *ch.regs.get() };
            ss.rax = init.rax;
            ss.rbx = init.rbx;
            ss.rcx = init.rcx;
            ss.rdx = init.rdx;
            ss.rsi = init.rsi;
            ss.rdi = init.rdi;
            ss.rsp = init.rsp;
            ss.rbp = init.rbp;
            ss.r8 = init.r8;
            ss.r9 = init.r9;
            ss.r10 = init.r10;
            ss.r11 = init.r11;
            ss.r12 = init.r12;
            ss.r13 = init.r13;
            ss.r14 = init.r14;
            ss.r15 = init.r15;
            ss.rip = init.rip;
            ss.rflags = if init.rflags != 0 { init.rflags } else { 0x202 };
            ch.in_guest.store(true, Ordering::Release);
            return;
        }

        // Asynchronous vCPU kick (`SIGUSR2`): only trap into the VMM when the worker
        // is actually executing guest Ring-3 code (`ss.rip` inside `ArenaRam` and `in_guest == true`).
        // A kick racing with `_sigtramp` or teardown leaves `in_guest` untouched and returns safely.
        if sig == SIGUSR2 {
            let ram_base = ch.ram_va_base;
            let ram_end = ram_base.saturating_add(ch.ram_len);
            if ss.rip < ram_base || ss.rip >= ram_end {
                return;
            }
            if !ch.in_guest.swap(false, Ordering::AcqRel) {
                return;
            }
        } else {
            ch.in_guest.store(false, Ordering::Release);
        }

        // Fast-path in-handler single-step inspection for `prctl(PR_SET_TSC, PR_TSC_SIGSEGV)`:
        // keep RFLAGS.TF set while `tsc_sigsegv` is active and trap `rdtsc`/`rdtscp` as SIGSEGV
        // BEFORE execution with zero binary patching and zero VMM pipe overhead on other insns.
        if sig == SIGTRAP && ch.tsc_sigsegv.load(Ordering::Acquire) {
            let ram_base = ch.ram_va_base;
            let ram_end = ram_base.saturating_add(ch.ram_len);
            if !rip_is_rdtsc(ss.rip, ram_base, ram_end) {
                ss.rflags |= 0x100;
                ch.in_guest.store(true, Ordering::Release);
                return;
            }
            ss.rflags &= !0x100;
        }

        let mut captured = GuestRegs {
            rax: ss.rax,
            rbx: ss.rbx,
            rcx: ss.rcx,
            rdx: ss.rdx,
            rsi: ss.rsi,
            rdi: ss.rdi,
            rsp: ss.rsp,
            rbp: ss.rbp,
            r8: ss.r8,
            r9: ss.r9,
            r10: ss.r10,
            r11: ss.r11,
            r12: ss.r12,
            r13: ss.r13,
            r14: ss.r14,
            r15: ss.r15,
            rip: ss.rip,
            rflags: if ch.tsc_sigsegv.load(Ordering::Acquire) {
                ss.rflags & !0x100
            } else {
                ss.rflags
            },
        };

        // Fast-path in-handler `%fs:` (0x64 prefix) TLS emulation on macOS x86_64:
        // XNU keeps `IA32_FS_BASE == 0`, so glibc/libpthread `%fs:` accesses trap with
        // `SIGSEGV`. Emulate the single instruction directly against `ch.fs_base` with
        // zero VMM pipe round-trip!
        if sig == SIGSEGV {
            let fs_base = ch.fs_base.load(Ordering::Acquire);
            let ram_base = ch.ram_va_base;
            let ram_end = ram_base.saturating_add(ch.ram_len);
            if fs_base != 0 && ss.rip >= ram_base && ss.rip < ram_end {
                let avail = (ram_end - ss.rip).min(15) as usize;
                let mut insn_buf = [0u8; 15];
                // SAFETY: `ss.rip` is the faulting executable instruction inside `ArenaRam`.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        ss.rip as *const u8,
                        insn_buf.as_mut_ptr(),
                        avail,
                    );
                }
                let read_fn = |addr: u64, dst: &mut [u8]| -> bool {
                    if addr < ram_base || addr.saturating_add(dst.len() as u64) > ram_end {
                        return false;
                    }
                    // SAFETY: `[addr, addr + dst.len())` lies inside live `ArenaRam`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(addr as *const u8, dst.as_mut_ptr(), dst.len());
                    }
                    true
                };
                let write_fn = |addr: u64, src: &[u8]| -> bool {
                    if addr < ram_base || addr.saturating_add(src.len() as u64) > ram_end {
                        return false;
                    }
                    // SAFETY: `[addr, addr + src.len())` lies inside live `ArenaRam`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(src.as_ptr(), addr as *mut u8, src.len());
                    }
                    true
                };
                if let Some(insn_len) = crate::x86_fs_emu::emulate_fs_instruction_with_xmm(
                    &insn_buf[..avail],
                    &mut captured,
                    Some(&mut mc.fs.xmm),
                    fs_base,
                    read_fn,
                    write_fn,
                ) {
                    ss.rax = captured.rax;
                    ss.rbx = captured.rbx;
                    ss.rcx = captured.rcx;
                    ss.rdx = captured.rdx;
                    ss.rsi = captured.rsi;
                    ss.rdi = captured.rdi;
                    ss.rsp = captured.rsp;
                    ss.rbp = captured.rbp;
                    ss.r8 = captured.r8;
                    ss.r9 = captured.r9;
                    ss.r10 = captured.r10;
                    ss.r11 = captured.r11;
                    ss.r12 = captured.r12;
                    ss.r13 = captured.r13;
                    ss.r14 = captured.r14;
                    ss.r15 = captured.r15;
                    ss.rflags = captured.rflags;
                    ss.rip = ss.rip.wrapping_add(insn_len as u64);
                    ch.in_guest.store(true, Ordering::Release);
                    return;
                }
            }
        }
        if sig == SIGSYS {
            // Match x86_64 SYSCALL architectural semantics (`rcx = return RIP`, `r11 = RFLAGS`)
            // expected by `hypercage-kernel`'s signal delivery & `SA_RESTART` paths.
            captured.rcx = ss.rip;
            captured.r11 = ss.rflags;
        }
        // SAFETY: Exclusive write to `ch.regs` before notifying the VMM via pipe.
        unsafe {
            *ch.regs.get() = captured;
        }

        let ev = if sig == SIGSYS {
            EV_SYSCALL
        } else if sig == SIGUSR2 {
            EV_INTERRUPT
        } else {
            let vec = match sig {
                SIGILL => 6u8,   // #UD
                SIGTRAP => {
                    if ch.tsc_sigsegv.load(Ordering::Acquire) {
                        14u8 // PR_TSC_SIGSEGV -> SIGSEGV
                    } else {
                        3u8 // #BP / SIGTRAP
                    }
                }
                SIGSEGV => 14u8, // #PF
                SIGBUS => 17u8,  // #AC / SIGBUS
                _ => 14u8,
            };
            ch.fault_vector.store(vec, Ordering::Release);
            ch.fault_error.store(
                if sig == SIGTRAP && ch.tsc_sigsegv.load(Ordering::Acquire) {
                    0
                } else {
                    u64::from(mc.es.err)
                },
                Ordering::Release,
            );
            ch.fault_addr.store(
                if sig == SIGTRAP && ch.tsc_sigsegv.load(Ordering::Acquire) {
                    ss.rip
                } else {
                    mc.es.faultvaddr
                },
                Ordering::Release,
            );
            EV_FAULT
        };
        write_byte_nosig(ch.to_vmm_wr, ev);

        loop {
            let cmd = read_byte_nosig(ch.from_vmm_rd);
            match cmd {
                CMD_RESUME_RET => {
                    // SAFETY: VMM finished writing the syscall return value before sending `CMD_RESUME_RET`.
                    let updated = unsafe { *ch.regs.get() };
                    ss.rax = updated.rax;
                }
                CMD_SET_REGS => {
                    // SAFETY: VMM finished writing the full register state before sending `CMD_SET_REGS`.
                    let updated = unsafe { *ch.regs.get() };
                    ss.rax = updated.rax;
                    ss.rbx = updated.rbx;
                    ss.rcx = updated.rcx;
                    ss.rdx = updated.rdx;
                    ss.rsi = updated.rsi;
                    ss.rdi = updated.rdi;
                    ss.rsp = updated.rsp;
                    ss.rbp = updated.rbp;
                    ss.r8 = updated.r8;
                    ss.r9 = updated.r9;
                    ss.r10 = updated.r10;
                    ss.r11 = updated.r11;
                    ss.r12 = updated.r12;
                    ss.r13 = updated.r13;
                    ss.r14 = updated.r14;
                    ss.r15 = updated.r15;
                    ss.rip = updated.rip;
                    ss.rflags = updated.rflags;
                }
                _ => {
                    // Clean unwind back to the host worker thread stack on exit/teardown.
                    ss.rflags &= !0x100;
                    ss.rip = ch.host_exit_rip.load(Ordering::Acquire);
                    ss.rsp = ch.host_exit_rsp.load(Ordering::Acquire);
                    return;
                }
            }
            if ch.tsc_sigsegv.load(Ordering::Acquire) {
                let ram_base = ch.ram_va_base;
                let ram_end = ram_base.saturating_add(ch.ram_len);
                if rip_is_rdtsc(ss.rip, ram_base, ram_end) {
                    ss.rflags &= !0x100;
                    let fault_regs = GuestRegs {
                        rax: ss.rax,
                        rbx: ss.rbx,
                        rcx: ss.rcx,
                        rdx: ss.rdx,
                        rsi: ss.rsi,
                        rdi: ss.rdi,
                        rsp: ss.rsp,
                        rbp: ss.rbp,
                        r8: ss.r8,
                        r9: ss.r9,
                        r10: ss.r10,
                        r11: ss.r11,
                        r12: ss.r12,
                        r13: ss.r13,
                        r14: ss.r14,
                        r15: ss.r15,
                        rip: ss.rip,
                        rflags: ss.rflags,
                    };
                    // SAFETY: Exclusive write to `ch.regs` before notifying the VMM.
                    unsafe {
                        *ch.regs.get() = fault_regs;
                    }
                    ch.fault_vector.store(14, Ordering::Release);
                    ch.fault_error.store(0, Ordering::Release);
                    ch.fault_addr.store(ss.rip, Ordering::Release);
                    write_byte_nosig(ch.to_vmm_wr, EV_FAULT);
                    continue;
                }
                ss.rflags |= 0x100;
            } else {
                ss.rflags &= !0x100;
            }
            ch.in_guest.store(true, Ordering::Release);
            return;
        }
    }

    fn ensure_trap_handlers_installed() {
        INSTALL_HANDLERS.call_once(|| {
            let sa = SigAction {
                sa_sigaction: darwin_trap_handler as *const () as usize,
                sa_mask: 1u32 << ((SIGUSR2 - 1) as u32),
                sa_flags: SA_SIGINFO | SA_ONSTACK,
            };
            for sig in [SIGSYS, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGUSR2] {
                // SAFETY: `sa` points to a valid `SigAction` referencing `darwin_trap_handler`.
                unsafe {
                    let _ = sigaction(sig, &sa, core::ptr::null_mut());
                }
            }
        });
    }

    /// Enter guest execution via an initial `SIGSYS` bootstrap trap that atomically
    /// loads all 16 GPRs, `rsp`, `rip`, and `rflags` from `ch.regs` via XNU `sigreturn`,
    /// recording the host return stack/RIP in `ch` so `CMD_EXIT` unwinds cleanly back here.
    #[inline(never)]
    unsafe fn enter_guest_trampoline(ch: *const TrapChannel) {
        // SAFETY: `ch` is a valid non-null pointer to a live `TrapChannel`.
        let (host_rsp_ptr, host_rip_ptr) = unsafe {
            (
                core::ptr::addr_of!((*ch).host_exit_rsp) as *mut u64,
                core::ptr::addr_of!((*ch).host_exit_rip) as *mut u64,
            )
        };
        // SAFETY: Saves all callee-saved x86_64 registers on the host stack, records
        // the return trampoline `2f` and host RSP into `ch`, then executes a single
        // Linux-class `syscall` (`rax = 0`) which traps as `SIGSYS` with `initial_boot == true`
        // so `darwin_trap_handler` loads the full guest `GuestRegs` frame cleanly.
        unsafe {
            core::arch::asm!(
                "push rbx",
                "push rbp",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "mov [{rsp_slot}], rsp",
                "lea rax, [rip + 2f]",
                "mov [{rip_slot}], rax",
                "xor eax, eax",
                "syscall",
                "2:",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbp",
                "pop rbx",
                rsp_slot = in(reg) host_rsp_ptr,
                rip_slot = in(reg) host_rip_ptr,
                out("rax") _,
                out("rcx") _,
                out("r11") _,
            );
        }
    }

    pub struct ArenaRam {
        base: *mut u8,
        va_base: u64,
        len: usize,
        page_perms: std::sync::RwLock<Vec<u8>>,
        shared_ranges: std::sync::Mutex<Vec<(u64, u64)>>,
    }

    // SAFETY: Guest RAM arena lives for the lifetime of `Arc<ArenaRam>` and is unmapped on drop.
    unsafe impl Send for ArenaRam {}
    // SAFETY: Shared access uses atomic operations or synchronized VMM/guest transitions.
    unsafe impl Sync for ArenaRam {}

    impl Drop for ArenaRam {
        fn drop(&mut self) {
            if !self.base.is_null() && self.len > 0 {
                // SAFETY: `self.base` and `self.len` came from `mmap` in `ArenaRam::new`.
                unsafe {
                    let _ = munmap(self.base, self.len);
                }
            }
        }
    }

    impl ArenaRam {
        fn new(ram_size: u64) -> Result<Self, HvfError> {
            // Reserve at least 512 MiB of demand-paged anonymous VA space (zero RSS for
            // untouched pages) so multi-threaded workloads (e.g. 30+ 8 MiB glibc pthread stacks)
            // never hit synthetic VA exhaustion under `--ram-mb 256`.
            let va_size = ram_size.max(512 * 1024 * 1024);
            let aligned = ((va_size.clamp(MIN_RAM_SIZE, MAX_RAM_SIZE)) + PAGE_SIZE - 1)
                & !(PAGE_SIZE - 1);
            // Try fixed allocation at `DARWIN_USER_VA_BASE` first; fall back to hint if busy.
            // SAFETY: Anonymous private mapping with no file descriptor.
            let mut ptr = unsafe {
                mmap(
                    DARWIN_USER_VA_BASE as *mut u8,
                    aligned as usize,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANON | MAP_FIXED,
                    -1,
                    0,
                )
            };
            if ptr == MAP_FAILED {
                // SAFETY: Fallback anonymous mapping with preferred hint above 4 GiB.
                ptr = unsafe {
                    mmap(
                        DARWIN_USER_VA_BASE as *mut u8,
                        aligned as usize,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANON,
                        -1,
                        0,
                    )
                };
            }
            if ptr == MAP_FAILED {
                return Err(HvfError::MmapFailed);
            }
            let num_pages = (aligned / PAGE_SIZE) as usize;
            Ok(Self {
                base: ptr,
                va_base: ptr as u64,
                len: aligned as usize,
                page_perms: std::sync::RwLock::new(vec![(PROT_READ | PROT_WRITE) as u8; num_pages]),
                shared_ranges: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn translate(&self, addr: u64, len: usize) -> Result<usize, MemoryError> {
            let off = addr
                .checked_sub(self.va_base)
                .ok_or(MemoryError::OutOfBounds { addr, len })?;
            let off_usize = usize::try_from(off).map_err(|_| MemoryError::OutOfBounds { addr, len })?;
            let end = off_usize
                .checked_add(len)
                .ok_or(MemoryError::OutOfBounds { addr, len })?;
            if end > self.len {
                return Err(MemoryError::OutOfBounds { addr, len });
            }
            Ok(off_usize)
        }

        fn protect(&self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError> {
            if perms.write && perms.exec {
                return Err(MemoryError::WxViolation);
            }
            if (addr & (PAGE_SIZE - 1)) != 0 || (len & (PAGE_SIZE - 1)) != 0 {
                return Err(MemoryError::Unaligned { addr });
            }
            if len == 0 {
                return Ok(());
            }
            let off = self.translate(addr, len as usize)?;
            let mut prot = PROT_NONE;
            if perms.read {
                prot |= PROT_READ;
            }
            if perms.write {
                prot |= PROT_WRITE;
            }
            if perms.exec {
                prot |= PROT_EXEC;
            }
            let mut pp = self.page_perms.write().unwrap();
            // SAFETY: `[self.base + off, +len)` is page-aligned inside our `mmap` arena,
            // and holding the `page_perms` write lock prevents concurrent VMM `read_bytes`/
            // `write_bytes` from racing against `mprotect(PROT_NONE)` (`signal06` SIGBUS).
            let rc = unsafe { mprotect(self.base.add(off).cast(), len as usize, prot) };
            if rc == 0 {
                let first_page = off / (PAGE_SIZE as usize);
                let count = (len / PAGE_SIZE) as usize;
                for slot in &mut pp[first_page..first_page + count] {
                    *slot = prot as u8;
                }
                Ok(())
            } else {
                Err(MemoryError::OutOfBounds {
                    addr,
                    len: len as usize,
                })
            }
        }

        fn check_access_locked(
            pp: &[u8],
            off: usize,
            len: usize,
            need_prot: i32,
            addr: u64,
        ) -> Result<(), MemoryError> {
            if len == 0 {
                return Ok(());
            }
            let first = off / (PAGE_SIZE as usize);
            let last = (off + len - 1) / (PAGE_SIZE as usize);
            for &p in &pp[first..=last] {
                if (i32::from(p) & need_prot) != need_prot {
                    return Err(MemoryError::OutOfBounds { addr, len });
                }
            }
            Ok(())
        }

        fn record_shared_range(&self, start: u64, end: u64) {
            if start >= end {
                return;
            }
            let mut ranges = self.shared_ranges.lock().unwrap();
            ranges.push((start, end));
        }

        fn take_overlapping_shared(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
            if start >= end {
                return Vec::new();
            }
            let mut ranges = self.shared_ranges.lock().unwrap();
            let mut remaining = Vec::with_capacity(ranges.len());
            let mut cuts = Vec::new();
            for (rs, re) in ranges.drain(..) {
                if re <= start || rs >= end {
                    remaining.push((rs, re));
                } else {
                    if rs < start {
                        remaining.push((rs, start));
                    }
                    cuts.push((rs.max(start), re.min(end)));
                    if re > end {
                        remaining.push((end, re));
                    }
                }
            }
            *ranges = remaining;
            cuts
        }

        fn map_file_overlay(
            &self,
            addr: u64,
            len: u64,
            raw_fd: i32,
            file_offset: u64,
            shared: bool,
            writable: bool,
        ) -> Result<bool, MemoryError> {
            if (addr & (PAGE_SIZE - 1)) != 0
                || (len & (PAGE_SIZE - 1)) != 0
                || (file_offset & (PAGE_SIZE - 1)) != 0
            {
                return Err(MemoryError::Unaligned { addr });
            }
            if len == 0 || raw_fd < 0 {
                return Ok(false);
            }
            let off = self.translate(addr, len as usize)?;
            let prot = if shared && writable {
                PROT_READ | PROT_WRITE
            } else {
                PROT_READ
            };
            let flags = if shared {
                MAP_SHARED | MAP_FIXED
            } else {
                MAP_PRIVATE | MAP_FIXED
            };
            // SAFETY: `[self.base + off, +len)` is page-aligned and strictly inside our live `ArenaRam`.
            let mut pp = self.page_perms.write().unwrap();
            let res = unsafe {
                mmap(
                    self.base.add(off),
                    len as usize,
                    prot,
                    flags,
                    raw_fd,
                    file_offset as i64,
                )
            };
            if res == MAP_FAILED {
                return Ok(false);
            }
            let first_page = off / (PAGE_SIZE as usize);
            let count = (len / PAGE_SIZE) as usize;
            for slot in &mut pp[first_page..first_page + count] {
                *slot = prot as u8;
            }
            drop(pp);
            self.record_shared_range(addr, addr.saturating_add(len));
            Ok(true)
        }

        fn restore_anon_overlay(&self, addr: u64, len: u64) -> Result<(), MemoryError> {
            if (addr & (PAGE_SIZE - 1)) != 0 || (len & (PAGE_SIZE - 1)) != 0 {
                return Err(MemoryError::Unaligned { addr });
            }
            if len == 0 {
                return Ok(());
            }
            let off = self.translate(addr, len as usize)?;
            let mut pp = self.page_perms.write().unwrap();
            // SAFETY: Restores fresh zero-filled private anonymous RW pages inside `ArenaRam`.
            let res = unsafe {
                mmap(
                    self.base.add(off),
                    len as usize,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANON | MAP_FIXED,
                    -1,
                    0,
                )
            };
            if res == MAP_FAILED {
                return Err(MemoryError::OutOfBounds {
                    addr,
                    len: len as usize,
                });
            }
            let first_page = off / (PAGE_SIZE as usize);
            let count = (len / PAGE_SIZE) as usize;
            for slot in &mut pp[first_page..first_page + count] {
                *slot = (PROT_READ | PROT_WRITE) as u8;
            }
            Ok(())
        }
    }

    impl SharedGuestMemory for ArenaRam {
        fn ram_size(&self) -> u64 {
            self.len as u64
        }

        fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
            let off = self.translate(addr, buf.len())?;
            let pp = self.page_perms.read().unwrap();
            Self::check_access_locked(&pp, off, buf.len(), PROT_READ, addr)?;
            // SAFETY: Bounds and readability verified while holding `page_perms` read lock.
            unsafe {
                core::ptr::copy_nonoverlapping(self.base.add(off), buf.as_mut_ptr(), buf.len());
            }
            Ok(())
        }

        fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
            let off = self.translate(addr, data.len())?;
            let pp = self.page_perms.read().unwrap();
            Self::check_access_locked(&pp, off, data.len(), PROT_WRITE, addr)?;
            // SAFETY: Bounds and writability verified while holding `page_perms` read lock.
            unsafe {
                core::ptr::copy_nonoverlapping(data.as_ptr(), self.base.add(off), data.len());
            }
            Ok(())
        }

        fn atomic_load_u32(&self, addr: u64, order: Ordering) -> Result<u32, MemoryError> {
            if (addr & 3) != 0 {
                return Err(MemoryError::Unaligned { addr });
            }
            let off = self.translate(addr, 4)?;
            let pp = self.page_perms.read().unwrap();
            Self::check_access_locked(&pp, off, 4, PROT_READ, addr)?;
            // SAFETY: 4-byte aligned readable address inside arena under `page_perms` read lock.
            let word = unsafe { &*(self.base.add(off) as *const AtomicU32) };
            Ok(word.load(order))
        }

        fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), MemoryError> {
            if (addr & 3) != 0 {
                return Err(MemoryError::Unaligned { addr });
            }
            let off = self.translate(addr, 4)?;
            let pp = self.page_perms.read().unwrap();
            Self::check_access_locked(&pp, off, 4, PROT_WRITE, addr)?;
            // SAFETY: 4-byte aligned writable address inside arena under `page_perms` read lock.
            let word = unsafe { &*(self.base.add(off) as *const AtomicU32) };
            word.store(val, order);
            Ok(())
        }

        fn atomic_fetch_or_u32(
            &self,
            addr: u64,
            val: u32,
            order: Ordering,
        ) -> Result<u32, MemoryError> {
            if (addr & 3) != 0 {
                return Err(MemoryError::Unaligned { addr });
            }
            let off = self.translate(addr, 4)?;
            let pp = self.page_perms.read().unwrap();
            Self::check_access_locked(&pp, off, 4, PROT_READ | PROT_WRITE, addr)?;
            // SAFETY: 4-byte aligned RW address inside arena under `page_perms` read lock.
            let word = unsafe { &*(self.base.add(off) as *const AtomicU32) };
            Ok(word.fetch_or(val, order))
        }

        fn atomic_fetch_and_u32(
            &self,
            addr: u64,
            val: u32,
            order: Ordering,
        ) -> Result<u32, MemoryError> {
            if (addr & 3) != 0 {
                return Err(MemoryError::Unaligned { addr });
            }
            let off = self.translate(addr, 4)?;
            let pp = self.page_perms.read().unwrap();
            Self::check_access_locked(&pp, off, 4, PROT_READ | PROT_WRITE, addr)?;
            // SAFETY: 4-byte aligned RW address inside arena under `page_perms` read lock.
            let word = unsafe { &*(self.base.add(off) as *const AtomicU32) };
            Ok(word.fetch_and(val, order))
        }
    }

    pub struct DarwinUserX86VmInner {
        ram: Arc<ArenaRam>,
        next_vcpu_id: Arc<AtomicU32>,
        vvar: Arc<std::sync::Mutex<Option<(u64, hypercage_abi::vdso::VvarData)>>>,
    }

    impl DarwinUserX86VmInner {
        pub fn new(ram_size: u64) -> Result<Self, HvfError> {
            ensure_trap_handlers_installed();
            let ram = Arc::new(ArenaRam::new(ram_size)?);
            Ok(Self {
                ram,
                next_vcpu_id: Arc::new(AtomicU32::new(0)),
                vvar: Arc::new(std::sync::Mutex::new(None)),
            })
        }

        pub fn va_base(&self) -> u64 {
            self.ram.va_base
        }

        pub fn spawn_vcpu(&self) -> Result<DarwinUserX86VcpuInner, HvfError> {
            let vcpu_id = self.next_vcpu_id.fetch_add(1, Ordering::SeqCst);
            let mut to_vmm = [-1i32; 2];
            let mut from_vmm = [-1i32; 2];
            // SAFETY: `pipe` initializes two valid pipe FD pairs.
            if unsafe { pipe(to_vmm.as_mut_ptr()) } != 0 {
                return Err(HvfError::MmapFailed);
            }
            // SAFETY: `pipe` initializes two valid pipe FD pairs.
            if unsafe { pipe(from_vmm.as_mut_ptr()) } != 0 {
                // SAFETY: Close first pipe pair on error.
                unsafe {
                    close(to_vmm[0]);
                    close(to_vmm[1]);
                }
                return Err(HvfError::MmapFailed);
            }
            let channel = Arc::new(TrapChannel {
                to_vmm_wr: to_vmm[1],
                from_vmm_rd: from_vmm[0],
                ram_va_base: self.ram.va_base,
                ram_len: self.ram.len as u64,
                fs_base: AtomicU64::new(0),
                guest_tid: Arc::new(AtomicU64::new(0)),
                in_guest: AtomicBool::new(false),
                tsc_sigsegv: AtomicBool::new(false),
                abort_requested: AtomicBool::new(false),
                initial_boot: AtomicBool::new(true),
                host_exit_rsp: AtomicU64::new(0),
                host_exit_rip: AtomicU64::new(0),
                fault_vector: AtomicU8::new(0),
                fault_error: AtomicU64::new(0),
                fault_addr: AtomicU64::new(0),
                regs: core::cell::UnsafeCell::new(GuestRegs::default()),
            });
            Ok(DarwinUserX86VcpuInner {
                vcpu_id,
                ram: Arc::clone(&self.ram),
                next_vcpu_id: Arc::clone(&self.next_vcpu_id),
                vvar: Arc::clone(&self.vvar),
                to_vmm_rd: to_vmm[0],
                to_vmm_wr: to_vmm[1],
                from_vmm_rd: from_vmm[0],
                from_vmm_wr: from_vmm[1],
                channel,
                worker: None,
                initial_ready: false,
                pending_cmd: None,
                deadline: None,
                timed_out: false,
            })
        }
    }

    pub struct DarwinUserX86VcpuInner {
        vcpu_id: u32,
        ram: Arc<ArenaRam>,
        next_vcpu_id: Arc<AtomicU32>,
        vvar: Arc<std::sync::Mutex<Option<(u64, hypercage_abi::vdso::VvarData)>>>,
        to_vmm_rd: i32,
        to_vmm_wr: i32,
        from_vmm_rd: i32,
        from_vmm_wr: i32,
        channel: Arc<TrapChannel>,
        worker: Option<JoinHandle<()>>,
        initial_ready: bool,
        pending_cmd: Option<u8>,
        deadline: Option<std::time::Instant>,
        timed_out: bool,
    }

    impl Drop for DarwinUserX86VcpuInner {
        fn drop(&mut self) {
            if let Some(handle) = self.worker.take() {
                self.channel.abort_requested.store(true, Ordering::Release);
                write_byte_nosig(self.from_vmm_wr, CMD_EXIT);
                if self.timed_out {
                    let gtid = self.channel.guest_tid.load(Ordering::Acquire);
                    if gtid != 0 {
                        // SAFETY: `gtid` is the live guest worker pthread still unjoined; `SIGSYS`
                        // invokes `darwin_trap_handler`, which sees `abort_requested` and unwinds.
                        unsafe {
                            let _ = pthread_kill(gtid as usize, SIGSYS);
                        }
                    }
                }
                let _ = handle.join();
            }
            // SAFETY: Closes owned pipe endpoints exactly once on drop.
            unsafe {
                let _ = close(self.to_vmm_rd);
                let _ = close(self.to_vmm_wr);
                let _ = close(self.from_vmm_rd);
                let _ = close(self.from_vmm_wr);
            }
        }
    }

    impl GuestMemory for DarwinUserX86VcpuInner {
        fn ram_size(&self) -> u64 {
            self.ram.len as u64
        }

        fn user_va_base(&self) -> u64 {
            self.ram.va_base
        }

        fn shared_memory(&self) -> Option<Arc<dyn SharedGuestMemory>> {
            Some(Arc::clone(&self.ram) as Arc<dyn SharedGuestMemory>)
        }

        fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
            self.ram.read_bytes(addr, buf)
        }

        fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
            self.ram.write_bytes(addr, data)
        }

        fn map_pages(&mut self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError> {
            self.ram.protect(addr, len, perms)
        }

        fn unmap_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
            self.ram.protect(
                addr,
                len,
                PagePerms {
                    read: false,
                    write: false,
                    exec: false,
                    user: true,
                },
            )
        }

        fn map_shared_file(
            &mut self,
            addr: u64,
            len: u64,
            raw_fd: i32,
            file_offset: u64,
            writable: bool,
        ) -> Result<bool, MemoryError> {
            self.ram
                .map_file_overlay(addr, len, raw_fd, file_offset, true, writable)
        }

        fn map_private_file(
            &mut self,
            addr: u64,
            len: u64,
            raw_fd: i32,
            file_offset: u64,
        ) -> Result<bool, MemoryError> {
            self.ram
                .map_file_overlay(addr, len, raw_fd, file_offset, false, false)
        }

        fn unmap_shared_file(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
            let end = addr.saturating_add(len);
            let cuts = self.ram.take_overlapping_shared(addr, end);
            for (cs, ce) in cuts {
                self.ram.restore_anon_overlay(cs, ce - cs)?;
            }
            Ok(())
        }

        fn reclaim_anon_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
            if len == 0 {
                return Ok(());
            }
            let end = addr.saturating_add(len);
            let cuts = self.ram.take_overlapping_shared(addr, end);
            for (cs, ce) in cuts {
                self.ram.restore_anon_overlay(cs, ce - cs)?;
            }
            if (addr & (PAGE_SIZE - 1)) == 0 && (len & (PAGE_SIZE - 1)) == 0 {
                // On Darwin, `MAP_PRIVATE | MAP_ANON | MAP_FIXED` drops resident pages
                // immediately and guarantees demand-zeroed reads (matching Linux `MADV_DONTNEED`).
                return self.ram.restore_anon_overlay(addr, len);
            }
            let n = usize::try_from(len).map_err(|_| MemoryError::OutOfBounds {
                addr,
                len: usize::MAX,
            })?;
            self.zero_bytes(addr, n)
        }

        fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
            self.channel.fs_base.store(base, Ordering::Release);
            Ok(())
        }

        fn fs_base(&self) -> u64 {
            self.channel.fs_base.load(Ordering::Acquire)
        }

        fn read_vvar_clock(&self, clk_id: i32) -> Option<(i64, i64)> {
            let (_, vvar) = (*self.vvar.lock().unwrap())?;
            if (vvar.flags & hypercage_abi::vdso::VVAR_FLAG_TSC_VALID) == 0 {
                return None;
            }
            let (base_sec, base_nsec) = match clk_id {
                0 | 5 => (vvar.real_sec, vvar.real_nsec),
                1 | 4 | 6 | 7 => (vvar.mono_sec, vvar.mono_nsec),
                _ => return None,
            };
            let tsc = read_host_rdtsc();
            let delta_tsc = tsc.saturating_sub(vvar.base_tsc);
            let delta_ns =
                ((u128::from(delta_tsc) * u128::from(vvar.tsc_mult)) >> vvar.tsc_shift) as u64;
            let total_ns = (base_nsec.max(0) as u64).saturating_add(delta_ns);
            let sec = base_sec.saturating_add((total_ns / 1_000_000_000) as i64);
            let nsec = (total_ns % 1_000_000_000) as i64;
            Some((sec, nsec))
        }
    }

    impl HypervisorVcpu for DarwinUserX86VcpuInner {
        fn arch(&self) -> Arch {
            Arch::X86_64
        }

        fn vcpu_id(&self) -> u32 {
            self.vcpu_id
        }

        fn enter_user(&mut self, entry_pc: u64, initial_sp: u64) -> Result<(), String> {
            let mut regs = GuestRegs::default();
            regs.rip = entry_pc;
            regs.rsp = initial_sp;
            regs.rflags = 0x202;
            // SAFETY: Either worker has not started yet or is paused inside `darwin_trap_handler`.
            unsafe {
                *self.channel.regs.get() = regs;
            }
            if self.worker.is_none() {
                self.initial_ready = true;
            } else {
                self.pending_cmd = Some(CMD_SET_REGS);
            }
            Ok(())
        }

        fn enter_user_with_regs(&mut self, regs: &VcpuRegs) -> Result<(), String> {
            let VcpuRegs::X86_64(r) = regs else {
                return Err("DarwinUserX86Vcpu expects X86_64 registers".into());
            };
            // SAFETY: Either worker has not started yet or is paused inside `darwin_trap_handler`.
            unsafe {
                *self.channel.regs.get() = *r;
            }
            if self.worker.is_none() {
                self.initial_ready = true;
            } else {
                self.pending_cmd = Some(CMD_SET_REGS);
            }
            Ok(())
        }

        fn complete_syscall(&mut self, ret: i64) -> Result<(), String> {
            // SAFETY: Guest worker is paused inside `darwin_trap_handler` awaiting `from_vmm`.
            unsafe {
                (*self.channel.regs.get()).rax = ret as u64;
            }
            self.pending_cmd = Some(CMD_RESUME_RET);
            Ok(())
        }

        fn run_until_exit(&mut self) -> Result<HypervisorExit, String> {
            if self.worker.is_none() {
                if !self.initial_ready {
                    return Err("enter_user must be called before run_until_exit".into());
                }
                self.channel.initial_boot.store(true, Ordering::Release);
                let ch = Arc::clone(&self.channel);
                let _ram_keepalive = Arc::clone(&self.ram);
                let handle = std::thread::Builder::new()
                    .name(format!("darwin-x86-vcpu-{}", self.vcpu_id))
                    .spawn(move || {
                        let _keep = _ram_keepalive;
                        // Allocate a 64 KiB dedicated `sigaltstack` for this guest thread.
                        let mut alt_buf = vec![0u8; ALTSTACK_SIZE];
                        let ss = StackT {
                            ss_sp: alt_buf.as_mut_ptr().cast(),
                            ss_size: alt_buf.len(),
                            ss_flags: 0,
                        };
                        // SAFETY: `alt_buf` remains alive for the full lifetime of this thread.
                        unsafe {
                            let _ = sigaltstack(&ss, core::ptr::null_mut());
                        }
                        // SAFETY: `pthread_self()` returns the current OS thread handle.
                        let tid = unsafe { pthread_self() } as u64;
                        ch.guest_tid.store(tid, Ordering::Release);
                        let ch_ptr = Arc::as_ptr(&ch) as *mut TrapChannel;
                        let Some(slot_idx) = register_channel(tid, ch_ptr) else {
                            ch.guest_tid.store(0, Ordering::Release);
                            return;
                        };
                        // SAFETY: `ch.regs` was initialized with valid mapped guest entry state.
                        unsafe {
                            enter_guest_trampoline(ch_ptr);
                        }
                        ch.guest_tid.store(0, Ordering::Release);
                        unregister_channel(slot_idx);
                    })
                    .map_err(|e| format!("spawn darwin-x86-guest failed: {e}"))?;
                self.worker = Some(handle);
            } else if let Some(cmd) = self.pending_cmd.take() {
                write_byte_nosig(self.from_vmm_wr, cmd);
            }

            // Poll `to_vmm_rd` with 50ms slices so execution deadlines terminate even
            // when a guest spins in Ring-3 without issuing syscalls.
            loop {
                if let Some(dl) = self.deadline {
                    if std::time::Instant::now() >= dl {
                        self.timed_out = true;
                        return Ok(HypervisorExit::Halted);
                    }
                }
                let mut pfd = PollFd {
                    fd: self.to_vmm_rd,
                    events: POLLIN,
                    revents: 0,
                };
                let timeout_ms = if self.deadline.is_some() { 50 } else { 200 };
                // SAFETY: `pfd` points to a valid 1-element `PollFd` array for an open pipe fd.
                let pr = unsafe { poll(&mut pfd, 1, timeout_ms) };
                if pr > 0 {
                    break;
                }
            }
            let ev = read_byte_nosig(self.to_vmm_rd);
            // SAFETY: Guest worker is now blocked inside `darwin_trap_handler` waiting on `from_vmm`.
            let regs = unsafe { *self.channel.regs.get() };
            match ev {
                EV_SYSCALL => Ok(HypervisorExit::Syscall(VcpuRegs::X86_64(regs))),
                EV_INTERRUPT => Ok(HypervisorExit::Interrupted(VcpuRegs::X86_64(regs))),
                EV_FAULT => {
                    let vector = self.channel.fault_vector.load(Ordering::Acquire);
                    let fault_addr = self.channel.fault_addr.load(Ordering::Acquire);
                    let error_code = self.channel.fault_error.load(Ordering::Acquire);
                    let name = match vector {
                        6 => "#UD",
                        13 => "#GP",
                        14 => "#PF",
                        17 => "#AC",
                        _ => "#FAULT",
                    };
                    Ok(HypervisorExit::GuestFault {
                        vector,
                        name,
                        pc: regs.rip,
                        fault_addr,
                        error_code,
                    })
                }
                _ => Ok(HypervisorExit::Halted),
            }
        }

    }

    impl DarwinUserX86VcpuInner {
        pub fn clone_vm_handle(&self) -> DarwinUserX86VmInner {
            DarwinUserX86VmInner {
                ram: Arc::clone(&self.ram),
                next_vcpu_id: Arc::clone(&self.next_vcpu_id),
                vvar: Arc::clone(&self.vvar),
            }
        }

        pub fn set_tsc_sigsegv(&mut self, enabled: bool) {
            self.channel.tsc_sigsegv.store(enabled, Ordering::Release);
            let mut g = self.vvar.lock().unwrap();
            if let Some((vvar_addr, ref mut vvar)) = *g {
                if enabled {
                    vvar.flags &= !hypercage_abi::vdso::VVAR_FLAG_TSC_VALID;
                } else if vvar.tsc_mult > 0 {
                    vvar.flags |= hypercage_abi::vdso::VVAR_FLAG_TSC_VALID;
                }
                if vvar_addr != 0 {
                    let _ = self.ram.protect(vvar_addr, PAGE_SIZE, PagePerms::USER_RW);
                    let _ = self.ram.write_bytes(vvar_addr, &vvar.to_page());
                    let _ = self.ram.protect(vvar_addr, PAGE_SIZE, PagePerms::USER_RO);
                }
            }
        }

        pub fn populate_vvar_page(
            &mut self,
            vvar_addr: u64,
            pid: u32,
            tid: u32,
        ) -> Option<hypercage_abi::vdso::VvarData> {
            let tsc_khz = read_host_tsc_khz();
            let (tsc_mult, tsc_shift) = hypercage_abi::vdso::VvarData::mult_shift_from_khz(tsc_khz);
            let mut mono = DarwinTimespec::default();
            let mut real = DarwinTimespec::default();
            // SAFETY: Valid stack `DarwinTimespec` outputs.
            unsafe {
                clock_gettime(DARWIN_CLOCK_MONOTONIC, &mut mono);
                clock_gettime(DARWIN_CLOCK_REALTIME, &mut real);
            }
            let base_tsc = read_host_rdtsc();
            let tsc_disabled = self.channel.tsc_sigsegv.load(Ordering::Acquire);
            let flags = if tsc_mult > 0 && !tsc_disabled {
                hypercage_abi::vdso::VVAR_FLAG_TSC_VALID
            } else {
                0
            };
            let vvar = hypercage_abi::vdso::VvarData {
                seq: 2,
                pid,
                tid,
                cpu_id: self.vcpu_id,
                node_id: 0,
                tsc_shift,
                tsc_mult,
                flags,
                base_tsc,
                mono_sec: mono.tv_sec,
                mono_nsec: mono.tv_nsec,
                real_sec: real.tv_sec,
                real_nsec: real.tv_nsec,
            };
            if vvar_addr != 0 {
                let _ = self.ram.protect(vvar_addr, PAGE_SIZE, PagePerms::USER_RW);
                let _ = self.ram.write_bytes(vvar_addr, &vvar.to_page());
                let _ = self.ram.protect(vvar_addr, PAGE_SIZE, PagePerms::USER_RO);
            }
            *self.vvar.lock().unwrap() = Some((vvar_addr, vvar));
            Some(vvar)
        }

        pub fn read_last_regs(&self) -> GuestRegs {
            // SAFETY: VMM calls this only while the guest worker is paused in `darwin_trap_handler`.
            unsafe { *self.channel.regs.get() }
        }

        pub fn set_deadline(&mut self, deadline: Option<std::time::Instant>) {
            self.deadline = deadline;
        }

        pub fn kicker(&self) -> crate::HvfVcpuKicker {
            crate::HvfVcpuKicker::from_darwin_x86_tid(Arc::clone(&self.channel.guest_tid))
        }

        pub fn reset_arena_for_exec(&mut self) -> Result<(), String> {
            let end = self.ram.va_base.saturating_add(self.ram.len as u64);
            let cuts = self.ram.take_overlapping_shared(self.ram.va_base, end);
            for (cs, ce) in cuts {
                self.ram
                    .restore_anon_overlay(cs, ce - cs)
                    .map_err(|e| e.to_string())?;
            }
            self.ram
                .protect(self.ram.va_base, self.ram.len as u64, PagePerms::USER_RW)
                .map_err(|e| e.to_string())
        }
    }
}

/// Non-HVF `x86_64-apple-darwin` native execution backend using XNU `SIGSYS` syscall trapping.
pub struct DarwinUserX86Vm {
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    inner: imp::DarwinUserX86VmInner,
}

/// Single native-execution vCPU backed by [`DarwinUserX86Vm`].
pub struct DarwinUserX86Vcpu {
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    inner: imp::DarwinUserX86VcpuInner,
}

impl DarwinUserX86Vm {
    pub fn new(ram_size: u64) -> Result<Self, HvfError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            Ok(Self {
                inner: imp::DarwinUserX86VmInner::new(ram_size)?,
            })
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = (ram_size, PAGE_SIZE, MIN_RAM_SIZE, MAX_RAM_SIZE);
            Err(HvfError::UnsupportedPlatform)
        }
    }

    pub fn va_base(&self) -> u64 {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.va_base()
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            DARWIN_USER_VA_BASE
        }
    }

    pub fn spawn_vcpu(&self) -> Result<DarwinUserX86Vcpu, HvfError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            Ok(DarwinUserX86Vcpu {
                inner: self.inner.spawn_vcpu()?,
            })
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            Err(HvfError::UnsupportedPlatform)
        }
    }
}

impl HypervisorBackend for DarwinUserX86Vm {
    type Vcpu = DarwinUserX86Vcpu;

    fn arch(&self) -> Arch {
        Arch::X86_64
    }

    fn create_vcpu(&self) -> Result<Self::Vcpu, String> {
        self.spawn_vcpu().map_err(|e| e.to_string())
    }
}

impl GuestMemory for DarwinUserX86Vcpu {
    fn ram_size(&self) -> u64 {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.ram_size()
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            0
        }
    }

    fn user_va_base(&self) -> u64 {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.user_va_base()
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            DARWIN_USER_VA_BASE
        }
    }

    fn shared_memory(&self) -> Option<Arc<dyn SharedGuestMemory>> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.shared_memory()
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            None
        }
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.read_bytes(addr, buf)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            Err(MemoryError::OutOfBounds {
                addr,
                len: buf.len(),
            })
        }
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.write_bytes(addr, data)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            Err(MemoryError::OutOfBounds {
                addr,
                len: data.len(),
            })
        }
    }

    fn map_pages(&mut self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.map_pages(addr, len, perms)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = (len, perms);
            Err(MemoryError::OutOfBounds { addr, len: 0 })
        }
    }

    fn unmap_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.unmap_pages(addr, len)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = len;
            Err(MemoryError::OutOfBounds { addr, len: 0 })
        }
    }

    fn map_shared_file(
        &mut self,
        addr: u64,
        len: u64,
        raw_fd: i32,
        file_offset: u64,
        writable: bool,
    ) -> Result<bool, MemoryError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner
                .map_shared_file(addr, len, raw_fd, file_offset, writable)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = (addr, len, raw_fd, file_offset, writable);
            Ok(false)
        }
    }

    fn map_private_file(
        &mut self,
        addr: u64,
        len: u64,
        raw_fd: i32,
        file_offset: u64,
    ) -> Result<bool, MemoryError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.map_private_file(addr, len, raw_fd, file_offset)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = (addr, len, raw_fd, file_offset);
            Ok(false)
        }
    }

    fn unmap_shared_file(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.unmap_shared_file(addr, len)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = (addr, len);
            Ok(())
        }
    }

    fn reclaim_anon_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.reclaim_anon_pages(addr, len)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = (addr, len);
            Ok(())
        }
    }

    fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.set_fs_base(base)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = base;
            Ok(())
        }
    }

    fn fs_base(&self) -> u64 {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.fs_base()
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            0
        }
    }

    fn read_vvar_clock(&self, clk_id: i32) -> Option<(i64, i64)> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.read_vvar_clock(clk_id)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = clk_id;
            None
        }
    }
}

impl HypervisorVcpu for DarwinUserX86Vcpu {
    fn arch(&self) -> Arch {
        Arch::X86_64
    }

    fn vcpu_id(&self) -> u32 {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.vcpu_id()
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            0
        }
    }

    fn enter_user(&mut self, entry_pc: u64, initial_sp: u64) -> Result<(), String> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.enter_user(entry_pc, initial_sp)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = (entry_pc, initial_sp);
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }

    fn enter_user_with_regs(&mut self, regs: &VcpuRegs) -> Result<(), String> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.enter_user_with_regs(regs)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = regs;
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }

    fn complete_syscall(&mut self, ret: i64) -> Result<(), String> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.complete_syscall(ret)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = ret;
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }

    fn run_until_exit(&mut self) -> Result<HypervisorExit, String> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.run_until_exit()
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }

    fn set_tsc_sigsegv(&mut self, enabled: bool) {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.set_tsc_sigsegv(enabled);
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = enabled;
        }
    }

    fn populate_vvar_page(
        &mut self,
        vvar_addr: u64,
        pid: u32,
        tid: u32,
    ) -> Option<hypercage_abi::vdso::VvarData> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.populate_vvar_page(vvar_addr, pid, tid)
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = (vvar_addr, pid, tid);
            None
        }
    }
}

impl DarwinUserX86Vcpu {
    pub fn clone_vm_handle(&self) -> Result<DarwinUserX86Vm, HvfError> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            Ok(DarwinUserX86Vm {
                inner: self.inner.clone_vm_handle(),
            })
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            Err(HvfError::UnsupportedPlatform)
        }
    }

    pub fn read_last_regs(&self) -> hypercage_abi::structs::GuestRegs {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.read_last_regs()
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            hypercage_abi::structs::GuestRegs::default()
        }
    }

    pub fn set_deadline(&mut self, deadline: Option<std::time::Instant>) {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.set_deadline(deadline);
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            let _ = deadline;
        }
    }

    pub fn kicker(&self) -> crate::HvfVcpuKicker {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.kicker()
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            crate::HvfVcpuKicker::noop()
        }
    }

    pub fn reset_arena_for_exec(&mut self) -> Result<(), String> {
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.inner.reset_arena_for_exec()
        }
        #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
        {
            Err(HvfError::UnsupportedPlatform.to_string())
        }
    }
}

#[cfg(all(test, target_os = "macos", target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    fn darwin_user_x86_executes_native_linux_syscalls_and_wx_enforced() {
        let vm = DarwinUserX86Vm::new(8 * 1024 * 1024).expect("DarwinUserX86Vm::new");
        let base = vm.va_base();
        assert!(base >= 0x1_0000_0000, "arena must sit above __PAGEZERO");
        let mut vcpu = vm.spawn_vcpu().expect("spawn_vcpu");

        // W^X invariant rejected at map_pages.
        assert!(matches!(
            vcpu.map_pages(
                base + 0x1000,
                4096,
                PagePerms {
                    read: true,
                    write: true,
                    exec: true,
                    user: true,
                }
            ),
            Err(MemoryError::WxViolation)
        ));

        // Native x86_64 Linux machine code:
        //   mov eax, 39 (SYS_getpid)
        //   syscall
        //   mov rdi, rax   (exit_code = pid returned by kernel)
        //   mov eax, 231 (SYS_exit_group)
        //   syscall
        let code: [u8; 19] = [
            0xB8, 39, 0, 0, 0,       // mov eax, 39
            0x0F, 0x05,              // syscall
            0x48, 0x89, 0xC7,        // mov rdi, rax
            0xB8, 231, 0, 0, 0,      // mov eax, 231
            0x0F, 0x05,              // syscall
            0xEB, 0xFE,              // jmp $
        ];
        let code_va = base + 0x10000;
        let stack_top = base + 0x40000;
        vcpu.write_bytes(code_va, &code).unwrap();
        vcpu.map_pages(code_va, 4096, PagePerms::USER_RX).unwrap();
        vcpu.enter_user(code_va, stack_top).unwrap();

        let HypervisorExit::Syscall(VcpuRegs::X86_64(r1)) = vcpu.run_until_exit().unwrap() else {
            panic!("expected first Linux syscall trap");
        };
        assert_eq!(r1.rax, 39);
        vcpu.complete_syscall(77).unwrap();

        let HypervisorExit::Syscall(VcpuRegs::X86_64(r2)) = vcpu.run_until_exit().unwrap() else {
            panic!("expected second Linux syscall trap");
        };
        assert_eq!(r2.rax, 231);
        assert_eq!(r2.rdi, 77);
    }
}
