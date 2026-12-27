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
    use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering};
    use std::sync::Once;
    use std::thread::JoinHandle;

    use crate::hvf_sys::{mmap, munmap, MAP_ANON, MAP_FAILED, MAP_FIXED, MAP_PRIVATE, PROT_READ, PROT_WRITE};
    const PROT_NONE: i32 = 0x00;
    const PROT_EXEC: i32 = 0x04;

    // Verified Darwin x86_64 signal numbers and sigaction flags.
    const SIGILL: i32 = 4;
    const SIGBUS: i32 = 10;
    const SIGSEGV: i32 = 11;
    const SIGSYS: i32 = 12;
    const SA_ONSTACK: i32 = 0x0001;
    const SA_SIGINFO: i32 = 0x0040;
    const ALTSTACK_SIZE: usize = 64 * 1024;

    // Pipe command/event tags exchanged between guest signal handler and VMM thread.
    const EV_SYSCALL: u8 = 1;
    const EV_FAULT: u8 = 2;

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
    struct DarwinMcontext64 {
        es: DarwinExceptionState64,
        ss: DarwinThreadState64,
    }

    #[repr(C)]
    struct DarwinUcontext {
        _pad: [u8; 48],
        uc_mcontext: *mut DarwinMcontext64,
    }

    extern "C" {
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        fn pipe(fds: *mut i32) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
        fn sigaction(sig: i32, act: *const SigAction, oact: *mut SigAction) -> i32;
        fn sigaltstack(ss: *const StackT, oss: *mut StackT) -> i32;
        fn pthread_self() -> usize;
    }

    /// Fixed-size async-signal-safe registry mapping guest worker `pthread_self()`
    /// to its active `TrapChannel`.
    const MAX_SLOTS: usize = 16;
    static SLOT_THREADS: [AtomicU64; MAX_SLOTS] = [const { AtomicU64::new(0) }; MAX_SLOTS];
    static SLOT_CHANNELS: [AtomicPtr<TrapChannel>; MAX_SLOTS] =
        [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_SLOTS];
    static INSTALL_HANDLERS: Once = Once::new();

    #[repr(C)]
    struct TrapChannel {
        to_vmm_wr: i32,
        from_vmm_rd: i32,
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
            // Restore default action for faults on non-guest host threads so host bugs
            // never spin infinitely in the signal handler.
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
            rflags: ss.rflags,
        };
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
        } else {
            let vec = match sig {
                SIGILL => 6u8,  // #UD
                SIGSEGV => 14u8, // #PF
                SIGBUS => 13u8,  // #GP / bus
                _ => 14u8,
            };
            ch.fault_vector.store(vec, Ordering::Release);
            ch.fault_error.store(u64::from(mc.es.err), Ordering::Release);
            ch.fault_addr.store(mc.es.faultvaddr, Ordering::Release);
            EV_FAULT
        };
        write_byte_nosig(ch.to_vmm_wr, ev);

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
                ss.rip = ch.host_exit_rip.load(Ordering::Acquire);
                ss.rsp = ch.host_exit_rsp.load(Ordering::Acquire);
            }
        }
    }

    fn ensure_trap_handlers_installed() {
        INSTALL_HANDLERS.call_once(|| {
            let sa = SigAction {
                sa_sigaction: darwin_trap_handler as *const () as usize,
                sa_mask: 0,
                sa_flags: SA_SIGINFO | SA_ONSTACK,
            };
            for sig in [SIGSYS, SIGSEGV, SIGBUS, SIGILL] {
                // SAFETY: `sa` points to a valid `SigAction` referencing `darwin_trap_handler`.
                unsafe {
                    let _ = sigaction(sig, &sa, core::ptr::null_mut());
                }
            }
        });
    }

    /// Switch from the host worker stack onto the guest stack and enter `entry_rip`,
    /// recording the host return stack/RIP in `ch` so `CMD_EXIT` unwinds cleanly back here.
    #[inline(never)]
    unsafe fn enter_guest_trampoline(entry_rip: u64, entry_rsp: u64, ch: *const TrapChannel) {
        // SAFETY: `ch` is a valid non-null pointer to a live `TrapChannel`.
        let (host_rsp_ptr, host_rip_ptr) = unsafe {
            (
                core::ptr::addr_of!((*ch).host_exit_rsp) as *mut u64,
                core::ptr::addr_of!((*ch).host_exit_rip) as *mut u64,
            )
        };
        // SAFETY: Saves all callee-saved x86_64 registers on the host stack, records
        // the return trampoline `2f` and host RSP into `ch`, clears GPRs, switches RSP
        // to the mapped Linux guest stack, and jumps into the loaded x86_64 ELF.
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
                "mov rsp, {g_rsp}",
                "mov r11, {g_rip}",
                "xor eax, eax",
                "xor ebx, ebx",
                "xor ecx, ecx",
                "xor edx, edx",
                "xor esi, esi",
                "xor edi, edi",
                "xor ebp, ebp",
                "xor r8d, r8d",
                "xor r9d, r9d",
                "xor r10d, r10d",
                "xor r12d, r12d",
                "xor r13d, r13d",
                "xor r14d, r14d",
                "xor r15d, r15d",
                "jmp r11",
                "2:",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbp",
                "pop rbx",
                rsp_slot = in(reg) host_rsp_ptr,
                rip_slot = in(reg) host_rip_ptr,
                g_rsp = in(reg) entry_rsp,
                g_rip = in(reg) entry_rip,
                out("rax") _,
                out("r11") _,
            );
        }
    }

    pub struct ArenaRam {
        base: *mut u8,
        va_base: u64,
        len: usize,
        page_perms: std::sync::Mutex<Vec<u8>>,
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
            let aligned = ((ram_size.clamp(MIN_RAM_SIZE, MAX_RAM_SIZE)) + PAGE_SIZE - 1)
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
                page_perms: std::sync::Mutex::new(vec![(PROT_READ | PROT_WRITE) as u8; num_pages]),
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
            // SAFETY: `[self.base + off, +len)` is page-aligned inside our `mmap` arena.
            let rc = unsafe { mprotect(self.base.add(off).cast(), len as usize, prot) };
            if rc == 0 {
                let first_page = off / (PAGE_SIZE as usize);
                let count = (len / PAGE_SIZE) as usize;
                let mut pp = self.page_perms.lock().unwrap();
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

        fn check_access(&self, off: usize, len: usize, need_prot: i32, addr: u64) -> Result<(), MemoryError> {
            if len == 0 {
                return Ok(());
            }
            let first = off / (PAGE_SIZE as usize);
            let last = (off + len - 1) / (PAGE_SIZE as usize);
            let pp = self.page_perms.lock().unwrap();
            for &p in &pp[first..=last] {
                if (i32::from(p) & need_prot) != need_prot {
                    return Err(MemoryError::OutOfBounds { addr, len });
                }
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
            self.check_access(off, buf.len(), PROT_READ, addr)?;
            // SAFETY: Bounds and readability verified by `translate` and `check_access`.
            unsafe {
                core::ptr::copy_nonoverlapping(self.base.add(off), buf.as_mut_ptr(), buf.len());
            }
            Ok(())
        }

        fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
            let off = self.translate(addr, data.len())?;
            self.check_access(off, data.len(), PROT_WRITE, addr)?;
            // SAFETY: Bounds and writability verified by `translate` and `check_access`.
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
            // SAFETY: 4-byte aligned address inside arena.
            let word = unsafe { &*(self.base.add(off) as *const AtomicU32) };
            Ok(word.load(order))
        }

        fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), MemoryError> {
            if (addr & 3) != 0 {
                return Err(MemoryError::Unaligned { addr });
            }
            let off = self.translate(addr, 4)?;
            // SAFETY: 4-byte aligned address inside arena.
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
            // SAFETY: 4-byte aligned address inside arena.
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
            // SAFETY: 4-byte aligned address inside arena.
            let word = unsafe { &*(self.base.add(off) as *const AtomicU32) };
            Ok(word.fetch_and(val, order))
        }
    }

    pub struct DarwinUserX86VmInner {
        ram: Arc<ArenaRam>,
        next_vcpu_id: AtomicU32,
    }

    impl DarwinUserX86VmInner {
        pub fn new(ram_size: u64) -> Result<Self, HvfError> {
            ensure_trap_handlers_installed();
            let ram = Arc::new(ArenaRam::new(ram_size)?);
            Ok(Self {
                ram,
                next_vcpu_id: AtomicU32::new(0),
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
                host_exit_rsp: AtomicU64::new(0),
                host_exit_rip: AtomicU64::new(0),
                fault_vector: AtomicU8::new(0),
                fault_error: AtomicU64::new(0),
                fault_addr: AtomicU64::new(0),
                regs: core::cell::UnsafeCell::new(GuestRegs::default()),
            });
            Ok(DarwinUserX86VcpuInner {
                vcpu_id,
                fs_base_val: 0,
                ram: Arc::clone(&self.ram),
                to_vmm_rd: to_vmm[0],
                to_vmm_wr: to_vmm[1],
                from_vmm_rd: from_vmm[0],
                from_vmm_wr: from_vmm[1],
                channel,
                worker: None,
                initial_entry: None,
                pending_cmd: None,
            })
        }
    }

    pub struct DarwinUserX86VcpuInner {
        vcpu_id: u32,
        fs_base_val: u64,
        ram: Arc<ArenaRam>,
        to_vmm_rd: i32,
        to_vmm_wr: i32,
        from_vmm_rd: i32,
        from_vmm_wr: i32,
        channel: Arc<TrapChannel>,
        worker: Option<JoinHandle<()>>,
        initial_entry: Option<(u64, u64)>,
        pending_cmd: Option<u8>,
    }

    impl Drop for DarwinUserX86VcpuInner {
        fn drop(&mut self) {
            if let Some(handle) = self.worker.take() {
                write_byte_nosig(self.from_vmm_wr, CMD_EXIT);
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

        fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
            self.fs_base_val = base;
            Ok(())
        }

        fn fs_base(&self) -> u64 {
            self.fs_base_val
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
            if self.worker.is_none() {
                self.initial_entry = Some((entry_pc, initial_sp));
            } else {
                let mut regs = GuestRegs::default();
                regs.rip = entry_pc;
                regs.rsp = initial_sp;
                regs.rflags = 0x202;
                // SAFETY: Guest worker is paused inside `darwin_trap_handler` awaiting `from_vmm`.
                unsafe {
                    *self.channel.regs.get() = regs;
                }
                self.pending_cmd = Some(CMD_SET_REGS);
            }
            Ok(())
        }

        fn enter_user_with_regs(&mut self, regs: &VcpuRegs) -> Result<(), String> {
            let VcpuRegs::X86_64(r) = regs else {
                return Err("DarwinUserX86Vcpu expects X86_64 registers".into());
            };
            if self.worker.is_none() {
                self.initial_entry = Some((r.rip, r.rsp));
                // SAFETY: Worker has not started yet.
                unsafe {
                    *self.channel.regs.get() = *r;
                }
            } else {
                // SAFETY: Guest worker is paused inside `darwin_trap_handler` awaiting `from_vmm`.
                unsafe {
                    *self.channel.regs.get() = *r;
                }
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
                let Some((entry_rip, entry_rsp)) = self.initial_entry else {
                    return Err("enter_user must be called before run_until_exit".into());
                };
                let ch = Arc::clone(&self.channel);
                let _ram_keepalive = Arc::clone(&self.ram);
                let handle = std::thread::Builder::new()
                    .name("darwin-x86-guest".to_string())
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
                        let ch_ptr = Arc::as_ptr(&ch) as *mut TrapChannel;
                        let Some(slot_idx) = register_channel(tid, ch_ptr) else {
                            return;
                        };
                        // SAFETY: `entry_rip` and `entry_rsp` were mapped in `ArenaRam` by the loader.
                        unsafe {
                            enter_guest_trampoline(entry_rip, entry_rsp, ch_ptr);
                        }
                        unregister_channel(slot_idx);
                    })
                    .map_err(|e| format!("spawn darwin-x86-guest failed: {e}"))?;
                self.worker = Some(handle);
            } else if let Some(cmd) = self.pending_cmd.take() {
                write_byte_nosig(self.from_vmm_wr, cmd);
            }

            let ev = read_byte_nosig(self.to_vmm_rd);
            // SAFETY: Guest worker is now blocked inside `darwin_trap_handler` waiting on `from_vmm`.
            let regs = unsafe { *self.channel.regs.get() };
            match ev {
                EV_SYSCALL => Ok(HypervisorExit::Syscall(VcpuRegs::X86_64(regs))),
                EV_FAULT => {
                    let vector = self.channel.fault_vector.load(Ordering::Acquire);
                    let fault_addr = self.channel.fault_addr.load(Ordering::Acquire);
                    let error_code = self.channel.fault_error.load(Ordering::Acquire);
                    let name = match vector {
                        6 => "#UD",
                        13 => "#GP",
                        14 => "#PF",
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
        pub fn reset_arena_for_exec(&mut self) -> Result<(), String> {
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
}

impl DarwinUserX86Vcpu {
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
