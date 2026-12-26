//! Thread synchronization (`FutexTable`), broadcast `EventBus`, and POSIX signal
//! delivery (`SignalState`, x86_64 `rt_sigframe` injection & `rt_sigreturn` restore).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hypercage_abi::errno::{self, EAGAIN, EFAULT, EINTR, EINVAL, ESRCH, ETIMEDOUT};
use hypercage_abi::memory::GuestMemory;
use hypercage_abi::structs::{GuestRegs, LinuxSigAction, LinuxSigInfo, LinuxUcontextX86_64};
use hypercage_abi::syscall::{
    SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SA_RESTART, SA_RESTORER, SEGV_ACCERR, SEGV_MAPERR,
    SIGCHLD, SIGFPE, SIGILL, SIGKILL, SIGSEGV, SIGSTOP, SIGTRAP, SIGURG, SIGWINCH, SIG_DFL,
    SIG_IGN, SS_DISABLE,
};

/// Lightweight generation-counted broadcast notification bus waking `poll`,
/// `ppoll`, `epoll_wait`, `epoll_pwait`, and `signalfd` readers without spinning.
#[derive(Debug, Default)]
pub struct EventBus {
    state: Mutex<u64>,
    cvar: Condvar,
}

impl EventBus {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Current notification epoch.
    pub fn snapshot(&self) -> u64 {
        *self.state.lock().unwrap()
    }

    /// Advance the epoch and wake all blocked waiters.
    pub fn notify(&self) {
        let mut gen = self.state.lock().unwrap();
        *gen = gen.wrapping_add(1);
        self.cvar.notify_all();
    }

    /// Hold the `EventBus` lock across host `fork()` so no peer thread leaves it locked in the child.
    pub fn with_locked<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = self.state.lock().unwrap();
        f()
    }

    /// Block until the epoch advances past `since` or `deadline` expires.
    pub fn wait_until(&self, since: u64, deadline: Option<Instant>) {
        let mut gen = self.state.lock().unwrap();
        while *gen == since {
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        break;
                    }
                    let (g, res) = self.cvar.wait_timeout(gen, dl - now).unwrap();
                    gen = g;
                    if res.timed_out() {
                        break;
                    }
                }
                None => {
                    gen = self.cvar.wait(gen).unwrap();
                }
            }
        }
    }
}

struct FutexWaiter {
    bitset: u32,
    woken: Mutex<bool>,
    cvar: Condvar,
}

impl FutexWaiter {
    fn new(bitset: u32) -> Arc<Self> {
        Arc::new(Self {
            bitset,
            woken: Mutex::new(false),
            cvar: Condvar::new(),
        })
    }

    fn wake(&self) {
        let mut g = self.woken.lock().unwrap();
        *g = true;
        self.cvar.notify_one();
    }
}

/// Process-shared futex wait-queue table backing `FUTEX_WAIT`, `FUTEX_WAIT_BITSET`,
/// `FUTEX_WAKE`, `FUTEX_WAKE_BITSET`, `FUTEX_REQUEUE`, and `FUTEX_CMP_REQUEUE`.
pub struct FutexTable {
    queues: Mutex<BTreeMap<u64, Vec<Arc<FutexWaiter>>>>,
    process_exiting: AtomicBool,
}

impl Default for FutexTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FutexTable {
    pub fn new() -> Self {
        Self {
            queues: Mutex::new(BTreeMap::new()),
            process_exiting: AtomicBool::new(false),
        }
    }

    pub fn is_exiting(&self) -> bool {
        self.process_exiting.load(Ordering::Acquire)
    }

    /// Mark the process as exiting (`exit_group`) and wake all blocked futex waiters.
    pub fn wake_all_for_exit(&self) {
        self.process_exiting.store(true, Ordering::Release);
        let mut qs = self.queues.lock().unwrap();
        for list in qs.values_mut() {
            for w in list.drain(..) {
                w.wake();
            }
        }
        qs.clear();
    }

    /// `FUTEX_WAIT` / `FUTEX_WAIT_BITSET` with atomic check-and-enqueue under the
    /// queue mutex so a concurrent `FUTEX_WAKE` can never be lost.
    #[allow(clippy::too_many_arguments)]
    pub fn wait<F>(
        &self,
        read_word: F,
        uaddr: u64,
        expected: u32,
        bitset: u32,
        timeout: Option<Duration>,
        signals: &SignalState,
        tid: u32,
        sigmask: u64,
    ) -> i64
    where
        F: FnOnce() -> Result<u32, ()>,
    {
        if bitset == 0 {
            return errno::neg(EINVAL);
        }
        if (uaddr & 3) != 0 {
            return errno::neg(EINVAL);
        }

        let waiter = FutexWaiter::new(bitset);
        {
            let mut qs = self.queues.lock().unwrap();
            if self.is_exiting() {
                return errno::neg(EINTR);
            }
            if signals.has_unblocked_pending(tid, sigmask) {
                return errno::neg(EINTR);
            }
            let cur = match read_word() {
                Ok(v) => v,
                Err(()) => return errno::neg(EFAULT),
            };
            if cur != expected {
                return errno::neg(EAGAIN);
            }
            qs.entry(uaddr).or_default().push(Arc::clone(&waiter));
        }

        let deadline = timeout.map(|d| Instant::now() + d);
        let mut woken = waiter.woken.lock().unwrap();
        while !*woken {
            if self.is_exiting() || signals.has_unblocked_pending(tid, sigmask) {
                drop(woken);
                self.remove_waiter(uaddr, &waiter);
                return errno::neg(EINTR);
            }
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        drop(woken);
                        self.remove_waiter(uaddr, &waiter);
                        return errno::neg(ETIMEDOUT);
                    }
                    let slice = (dl - now).min(Duration::from_millis(10));
                    let (g, _) = waiter.cvar.wait_timeout(woken, slice).unwrap();
                    woken = g;
                }
                None => {
                    // Periodically re-check pending signals / exit_group if needed.
                    let (g, _) = waiter
                        .cvar
                        .wait_timeout(woken, Duration::from_millis(25))
                        .unwrap();
                    woken = g;
                }
            }
        }
        0
    }

    fn remove_waiter(&self, uaddr: u64, waiter: &Arc<FutexWaiter>) {
        let mut qs = self.queues.lock().unwrap();
        // Waiter might have been requeued to another address, so check `uaddr` first, then scan.
        let mut removed = false;
        if let Some(list) = qs.get_mut(&uaddr) {
            if let Some(pos) = list.iter().position(|w| Arc::ptr_eq(w, waiter)) {
                list.remove(pos);
                removed = true;
            }
            if list.is_empty() {
                qs.remove(&uaddr);
            }
        }
        if !removed {
            let mut empty_key = None;
            for (&k, list) in qs.iter_mut() {
                if let Some(pos) = list.iter().position(|w| Arc::ptr_eq(w, waiter)) {
                    list.remove(pos);
                    if list.is_empty() {
                        empty_key = Some(k);
                    }
                    break;
                }
            }
            if let Some(k) = empty_key {
                qs.remove(&k);
            }
        }
    }

    /// `FUTEX_WAKE` / `FUTEX_WAKE_BITSET`: wake up to `max_wake` waiters matching `bitset`.
    pub fn wake(&self, uaddr: u64, max_wake: u32, bitset: u32) -> i64 {
        if bitset == 0 {
            return errno::neg(EINVAL);
        }
        if (uaddr & 3) != 0 {
            return errno::neg(EINVAL);
        }
        let mut to_wake = Vec::new();
        {
            let mut qs = self.queues.lock().unwrap();
            if let Some(list) = qs.get_mut(&uaddr) {
                let mut i = 0usize;
                while i < list.len() && (to_wake.len() as u32) < max_wake {
                    if (list[i].bitset & bitset) != 0 {
                        to_wake.push(list.remove(i));
                    } else {
                        i += 1;
                    }
                }
                if list.is_empty() {
                    qs.remove(&uaddr);
                }
            }
        }
        let count = to_wake.len() as i64;
        for w in to_wake {
            w.wake();
        }
        count
    }

    /// `FUTEX_REQUEUE` / `FUTEX_CMP_REQUEUE`.
    pub fn requeue<F>(
        &self,
        read_word: Option<F>,
        uaddr: u64,
        uaddr2: u64,
        nr_wake: u32,
        nr_requeue: u32,
        cmp_expected: Option<u32>,
    ) -> i64
    where
        F: FnOnce() -> Result<u32, ()>,
    {
        if (uaddr & 3) != 0 || (uaddr2 & 3) != 0 {
            return errno::neg(EINVAL);
        }
        let mut to_wake = Vec::new();
        let requeued;
        {
            let mut qs = self.queues.lock().unwrap();
            if let (Some(reader), Some(expected)) = (read_word, cmp_expected) {
                match reader() {
                    Ok(cur) if cur == expected => {}
                    Ok(_) => return errno::neg(EAGAIN),
                    Err(()) => return errno::neg(EFAULT),
                }
            }
            let mut to_move = Vec::new();
            if let Some(list) = qs.get_mut(&uaddr) {
                while !list.is_empty() && (to_wake.len() as u32) < nr_wake {
                    to_wake.push(list.remove(0));
                }
                while !list.is_empty() && (to_move.len() as u32) < nr_requeue {
                    to_move.push(list.remove(0));
                }
                if list.is_empty() {
                    qs.remove(&uaddr);
                }
            }
            requeued = to_move.len() as i64;
            if !to_move.is_empty() {
                qs.entry(uaddr2).or_default().extend(to_move);
            }
        }
        let woken = to_wake.len() as i64;
        for w in to_wake {
            w.wake();
        }
        if cmp_expected.is_some() {
            woken + requeued
        } else {
            woken
        }
    }
}

/// Queued POSIX signal metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingSignal {
    pub signum: u32,
    pub si_code: i32,
    pub si_pid: i32,
    pub si_uid: u32,
}

/// Disposition when delivering a pending signal at a Ring-3 return boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalDelivery {
    /// Deliver to a Ring-3 user handler with updated `GuestRegs` and updated `sigmask`.
    InvokeHandler {
        handler_regs: GuestRegs,
        new_sigmask: u64,
    },
    /// Default fatal signal action: terminate process with `128 + signum`.
    Terminate(i32),
}

/// Process-shared signal disposition table and per-thread pending signal queues.
pub struct SignalState {
    actions: Mutex<BTreeMap<u32, LinuxSigAction>>,
    threads: Mutex<BTreeSet<u32>>,
    pending_by_tid: Mutex<BTreeMap<u32, Vec<PendingSignal>>>,
    pending_process: Mutex<Vec<PendingSignal>>,
    event_bus: Arc<EventBus>,
}

impl SignalState {
    pub fn new(initial_tid: u32, event_bus: Arc<EventBus>) -> Self {
        let mut threads = BTreeSet::new();
        threads.insert(initial_tid);
        Self {
            actions: Mutex::new(BTreeMap::new()),
            threads: Mutex::new(threads),
            pending_by_tid: Mutex::new(BTreeMap::new()),
            pending_process: Mutex::new(Vec::new()),
            event_bus,
        }
    }

    pub fn register_thread(&self, tid: u32) {
        self.threads.lock().unwrap().insert(tid);
    }

    pub fn unregister_thread(&self, tid: u32) {
        self.threads.lock().unwrap().remove(&tid);
        self.pending_by_tid.lock().unwrap().remove(&tid);
    }

    pub fn has_thread(&self, tid: u32) -> bool {
        self.threads.lock().unwrap().contains(&tid)
    }

    pub fn get_action(&self, signum: u32) -> LinuxSigAction {
        self.actions
            .lock()
            .unwrap()
            .get(&signum)
            .copied()
            .unwrap_or_default()
    }

    pub fn set_action(&self, signum: u32, act: LinuxSigAction) {
        self.actions.lock().unwrap().insert(signum, act);
    }

    pub fn clear_actions(&self) {
        self.actions.lock().unwrap().clear();
    }

    /// Reset signal dispositions for `execve`: keep `SIG_IGN`, reset custom handlers to `SIG_DFL`.
    pub fn reset_for_exec(&self) {
        let mut acts = self.actions.lock().unwrap();
        acts.retain(|_, act| act.sa_handler == SIG_IGN);
    }

    /// Hold the signal disposition lock across host `fork()` so no peer thread leaves it locked in the child.
    pub fn with_actions_locked<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = self.actions.lock().unwrap();
        f()
    }

    /// Create child `SignalState` for `fork()`: inherit parent's signal dispositions,
    /// clear pending signal queues, and register only `child_tid`.
    pub fn fork_child(&self, child_tid: u32, event_bus: Arc<EventBus>) -> Self {
        let inherited = self.actions.lock().unwrap().clone();
        let mut threads = BTreeSet::new();
        threads.insert(child_tid);
        Self {
            actions: Mutex::new(inherited),
            threads: Mutex::new(threads),
            pending_by_tid: Mutex::new(BTreeMap::new()),
            pending_process: Mutex::new(Vec::new()),
            event_bus,
        }
    }

    pub fn queue_to_thread(&self, tid: u32, sig: PendingSignal) -> Result<(), i32> {
        if !self.has_thread(tid) {
            return Err(ESRCH);
        }
        self.pending_by_tid
            .lock()
            .unwrap()
            .entry(tid)
            .or_default()
            .push(sig);
        self.event_bus.notify();
        Ok(())
    }

    pub fn queue_to_process(&self, sig: PendingSignal) {
        self.pending_process.lock().unwrap().push(sig);
        self.event_bus.notify();
    }

    #[inline]
    pub const fn sig_bit(signum: u32) -> u64 {
        if signum >= 1 && signum <= 64 {
            1u64 << (signum - 1)
        } else {
            0
        }
    }

    /// Mask out unmaskable signals (`SIGKILL`, `SIGSTOP`).
    #[inline]
    pub const fn sanitize_mask(mask: u64) -> u64 {
        mask & !(Self::sig_bit(SIGKILL) | Self::sig_bit(SIGSTOP))
    }

    /// True if `signum` has a non-ignored disposition (either a custom handler or fatal default).
    fn is_actionable(&self, signum: u32) -> bool {
        if signum == SIGKILL {
            return true;
        }
        let act = self.get_action(signum);
        if act.sa_handler == SIG_IGN {
            return false;
        }
        if act.sa_handler == SIG_DFL && matches!(signum, SIGCHLD | SIGURG | SIGWINCH) {
            return false;
        }
        true
    }

    /// True if `tid` has any actionable pending signal not blocked by `sigmask`.
    pub fn has_unblocked_pending(&self, tid: u32, sigmask: u64) -> bool {
        let effective_mask = Self::sanitize_mask(sigmask);
        {
            let map = self.pending_by_tid.lock().unwrap();
            if let Some(list) = map.get(&tid) {
                if list.iter().any(|s| {
                    (effective_mask & Self::sig_bit(s.signum)) == 0
                        && self.is_actionable(s.signum)
                }) {
                    return true;
                }
            }
        }
        let proc_q = self.pending_process.lock().unwrap();
        proc_q.iter().any(|s| {
            (effective_mask & Self::sig_bit(s.signum)) == 0 && self.is_actionable(s.signum)
        })
    }

    /// Bitmask of all currently pending signals for `tid` and the process (`rt_sigpending`).
    pub fn pending_mask(&self, tid: u32) -> u64 {
        let mut mask = 0u64;
        {
            let map = self.pending_by_tid.lock().unwrap();
            if let Some(list) = map.get(&tid) {
                for s in list {
                    mask |= Self::sig_bit(s.signum);
                }
            }
        }
        let proc_q = self.pending_process.lock().unwrap();
        for s in proc_q.iter() {
            mask |= Self::sig_bit(s.signum);
        }
        mask
    }

    /// True if any pending signal for `tid` or the process matches `watch_mask` (used by `signalfd`).
    pub fn has_matching_pending(&self, tid: u32, watch_mask: u64) -> bool {
        {
            let map = self.pending_by_tid.lock().unwrap();
            if let Some(list) = map.get(&tid) {
                if list
                    .iter()
                    .any(|s| (watch_mask & Self::sig_bit(s.signum)) != 0)
                {
                    return true;
                }
            }
        }
        let proc_q = self.pending_process.lock().unwrap();
        proc_q
            .iter()
            .any(|s| (watch_mask & Self::sig_bit(s.signum)) != 0)
    }

    /// Consume one pending signal matching `watch_mask` (for `signalfd` read).
    pub fn pop_matching_for_signalfd(&self, tid: u32, watch_mask: u64) -> Option<PendingSignal> {
        {
            let mut map = self.pending_by_tid.lock().unwrap();
            if let Some(list) = map.get_mut(&tid) {
                if let Some(pos) = list
                    .iter()
                    .position(|s| (watch_mask & Self::sig_bit(s.signum)) != 0)
                {
                    return Some(list.remove(pos));
                }
            }
        }
        let mut proc_q = self.pending_process.lock().unwrap();
        if let Some(pos) = proc_q
            .iter()
            .position(|s| (watch_mask & Self::sig_bit(s.signum)) != 0)
        {
            return Some(proc_q.remove(pos));
        }
        None
    }

    fn pop_deliverable(&self, tid: u32, sigmask: u64) -> Option<PendingSignal> {
        let effective_mask = Self::sanitize_mask(sigmask);
        {
            let mut map = self.pending_by_tid.lock().unwrap();
            if let Some(list) = map.get_mut(&tid) {
                if let Some(pos) = list
                    .iter()
                    .position(|s| (effective_mask & Self::sig_bit(s.signum)) == 0)
                {
                    return Some(list.remove(pos));
                }
            }
        }
        let mut proc_q = self.pending_process.lock().unwrap();
        if let Some(pos) = proc_q
            .iter()
            .position(|s| (effective_mask & Self::sig_bit(s.signum)) == 0)
        {
            return Some(proc_q.remove(pos));
        }
        None
    }

    /// Attempt to deliver a pending unblocked signal for `tid` onto the Ring-3 guest stack.
    ///
    /// `interrupted_regs` must already contain the post-syscall return value in `rax`,
    /// the return user instruction pointer in `rcx` (and `rip`), and user flags in `r11`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_deliver<M: GuestMemory>(
        &self,
        mem: &mut M,
        tid: u32,
        delivery_sigmask: u64,
        restore_sigmask: u64,
        interrupted_regs: &GuestRegs,
        default_restorer: u64,
        restartable_syscall_nr: Option<u64>,
        altstack: (u64, u64, u32),
    ) -> Result<Option<SignalDelivery>, i32> {
        while let Some(sig) = self.pop_deliverable(tid, delivery_sigmask) {
            if sig.signum == SIGKILL {
                return Ok(Some(SignalDelivery::Terminate(128 + SIGKILL as i32)));
            }
            let act = self.get_action(sig.signum);
            if act.sa_handler == SIG_IGN {
                continue;
            }
            if act.sa_handler == SIG_DFL {
                if matches!(sig.signum, SIGCHLD | SIGURG | SIGWINCH) {
                    continue;
                }
                return Ok(Some(SignalDelivery::Terminate(128 + sig.signum as i32)));
            }

            // Reset handler to SIG_DFL if SA_RESETHAND was requested.
            if (act.sa_flags & SA_RESETHAND) != 0 {
                self.set_action(sig.signum, LinuxSigAction::default());
            }

            let mut saved = *interrupted_regs;
            // After `syscall`, hardware saved user RIP in RCX and user RFLAGS in R11.
            // If an interruptible syscall returned `-EINTR` and this handler has `SA_RESTART`,
            // rewind RIP by 2 bytes (the `0f 05` `syscall` instruction) and restore `rax` to
            // the original syscall number so `rt_sigreturn` transparently restarts it.
            if let Some(orig_nr) = restartable_syscall_nr {
                if (act.sa_flags & SA_RESTART) != 0
                    && interrupted_regs.rax == (errno::neg(EINTR) as u64)
                    && interrupted_regs.rcx >= 2
                {
                    saved.rip = interrupted_regs.rcx - 2;
                    saved.rcx = saved.rip;
                    saved.rax = orig_nr;
                } else {
                    saved.rip = interrupted_regs.rcx;
                }
            } else {
                saved.rip = interrupted_regs.rcx;
            }
            saved.rflags = interrupted_regs.r11 | 0x202;

            // Construct x86_64 rt_sigframe (using SA_ONSTACK altstack when configured):
            //   [frame_base + 0]   : pretcode (8 bytes) -> RSP on handler entry
            //   [frame_base + 8]   : ucontext_t (304 bytes) -> RDX on handler entry
            //   [frame_base + 312] : siginfo_t (128 bytes) -> RSI on handler entry
            let total_frame: u64 =
                8 + LinuxUcontextX86_64::SIZE as u64 + LinuxSigInfo::SIZE as u64;
            let (ss_sp, ss_size, ss_flags) = altstack;
            let use_alt = (act.sa_flags & SA_ONSTACK) != 0
                && (ss_flags & SS_DISABLE) == 0
                && ss_sp != 0
                && ss_size >= total_frame + 64
                && !(saved.rsp >= ss_sp && saved.rsp < ss_sp.saturating_add(ss_size));
            let stack_top = if use_alt {
                ss_sp.saturating_add(ss_size)
            } else {
                saved.rsp.checked_sub(128).ok_or(EFAULT)?
            };
            let raw_sp = stack_top.checked_sub(total_frame).ok_or(EFAULT)?;
            // x86_64 SysV ABI requires `(rsp + 8) % 16 == 0` on function entry (`rsp % 16 == 8`).
            let frame_base = (raw_sp & !0xFu64).checked_sub(8).ok_or(EFAULT)?;
            let ucontext_addr = frame_base + 8;
            let siginfo_addr = ucontext_addr + LinuxUcontextX86_64::SIZE as u64;

            let pretcode = if (act.sa_flags & SA_RESTORER) != 0 && act.sa_restorer != 0 {
                act.sa_restorer
            } else {
                default_restorer
            };
            if pretcode == 0 {
                return Err(EFAULT);
            }

            let uc = LinuxUcontextX86_64 {
                regs: saved,
                err: 0,
                trapno: 0,
                oldmask: restore_sigmask,
                cr2: 0,
            };
            let si = LinuxSigInfo {
                si_signo: sig.signum as i32,
                si_errno: 0,
                si_code: sig.si_code,
                si_pid: sig.si_pid,
                si_uid: sig.si_uid,
                si_status: 0,
                si_addr: None,
            };

            mem.write_u64(frame_base, pretcode).map_err(|_| EFAULT)?;
            mem.write_bytes(ucontext_addr, &uc.to_bytes())
                .map_err(|_| EFAULT)?;
            mem.write_bytes(siginfo_addr, &si.to_bytes())
                .map_err(|_| EFAULT)?;

            let mut new_mask = restore_sigmask | act.sa_mask;
            if (act.sa_flags & SA_NODEFER) == 0 {
                new_mask |= Self::sig_bit(sig.signum);
            }
            new_mask = Self::sanitize_mask(new_mask);

            let handler_regs = GuestRegs {
                rax: 0,
                rdi: u64::from(sig.signum),
                rsi: siginfo_addr,
                rdx: ucontext_addr,
                rsp: frame_base,
                rcx: act.sa_handler,
                rip: act.sa_handler,
                r11: 0x202,
                rflags: 0x202,
                ..saved
            };

            return Ok(Some(SignalDelivery::InvokeHandler {
                handler_regs,
                new_sigmask: new_mask,
            }));
        }
        Ok(None)
    }

    /// Attempt to deliver a synchronous hardware fault (`#PF` -> `SIGSEGV`, `#GP` -> `SIGSEGV`,
    /// `#UD` -> `SIGILL`, `#DE` -> `SIGFPE`, `#BP` -> `SIGTRAP`) to a registered Ring-3 signal
    /// handler with exact `ucontext_t` (`cr2`/`err`/`trapno`) and `siginfo_t` (`si_addr`).
    ///
    /// Returns `Ok(None)` if no custom handler is installed so unhandled faults still surface
    /// cleanly as `GuestFault`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_deliver_fault<M: GuestMemory>(
        &self,
        mem: &mut M,
        vector: u8,
        cr2: u64,
        error_code: u64,
        current_sigmask: u64,
        fault_regs: &GuestRegs,
        default_restorer: u64,
        altstack: (u64, u64, u32),
    ) -> Result<Option<SignalDelivery>, i32> {
        let Some((signum, si_code)) = (match vector {
            14 => Some((
                SIGSEGV,
                if (error_code & 1) == 0 {
                    SEGV_MAPERR
                } else {
                    SEGV_ACCERR
                },
            )),
            13 => Some((SIGSEGV, 128)), // SI_KERNEL
            6 => Some((SIGILL, 1)),     // ILL_ILLOPC
            0 => Some((SIGFPE, 1)),     // FPE_INTDIV
            3 => Some((SIGTRAP, 1)),    // TRAP_BRKPT
            _ => None,
        }) else {
            return Ok(None);
        };

        let act = self.get_action(signum);
        if act.sa_handler == SIG_DFL || act.sa_handler == SIG_IGN {
            return Ok(None);
        }
        if (current_sigmask & Self::sig_bit(signum)) != 0 {
            return Ok(None);
        }

        if (act.sa_flags & SA_RESETHAND) != 0 {
            self.set_action(signum, LinuxSigAction::default());
        }

        let mut saved = *fault_regs;
        saved.rflags |= 0x202;

        let total_frame: u64 = 8 + LinuxUcontextX86_64::SIZE as u64 + LinuxSigInfo::SIZE as u64;
        let (ss_sp, ss_size, ss_flags) = altstack;
        let use_alt = (act.sa_flags & SA_ONSTACK) != 0
            && (ss_flags & SS_DISABLE) == 0
            && ss_sp != 0
            && ss_size >= total_frame + 64
            && !(saved.rsp >= ss_sp && saved.rsp < ss_sp.saturating_add(ss_size));
        let stack_top = if use_alt {
            ss_sp.saturating_add(ss_size)
        } else {
            saved.rsp.checked_sub(128).ok_or(EFAULT)?
        };
        let raw_sp = stack_top.checked_sub(total_frame).ok_or(EFAULT)?;
        let frame_base = (raw_sp & !0xFu64).checked_sub(8).ok_or(EFAULT)?;
        let ucontext_addr = frame_base + 8;
        let siginfo_addr = ucontext_addr + LinuxUcontextX86_64::SIZE as u64;

        let pretcode = if (act.sa_flags & SA_RESTORER) != 0 && act.sa_restorer != 0 {
            act.sa_restorer
        } else {
            default_restorer
        };
        if pretcode == 0 {
            return Err(EFAULT);
        }

        let uc = LinuxUcontextX86_64 {
            regs: saved,
            err: error_code,
            trapno: u64::from(vector),
            oldmask: current_sigmask,
            cr2,
        };
        let si = LinuxSigInfo {
            si_signo: signum as i32,
            si_errno: 0,
            si_code,
            si_pid: 0,
            si_uid: 0,
            si_status: 0,
            si_addr: Some(cr2),
        };

        mem.write_u64(frame_base, pretcode).map_err(|_| EFAULT)?;
        mem.write_bytes(ucontext_addr, &uc.to_bytes())
            .map_err(|_| EFAULT)?;
        mem.write_bytes(siginfo_addr, &si.to_bytes())
            .map_err(|_| EFAULT)?;

        let mut new_mask = current_sigmask | act.sa_mask;
        if (act.sa_flags & SA_NODEFER) == 0 {
            new_mask |= Self::sig_bit(signum);
        }
        new_mask = Self::sanitize_mask(new_mask);

        let handler_regs = GuestRegs {
            rax: 0,
            rdi: u64::from(signum),
            rsi: siginfo_addr,
            rdx: ucontext_addr,
            rsp: frame_base,
            rcx: act.sa_handler,
            rip: act.sa_handler,
            r11: 0x202,
            rflags: 0x202,
            ..saved
        };

        Ok(Some(SignalDelivery::InvokeHandler {
            handler_regs,
            new_sigmask: new_mask,
        }))
    }

    /// Restore saved Ring-3 `GuestRegs` and `sigmask` from the `ucontext_t` at `rsp`
    /// when the guest invokes `rt_sigreturn` (after `ret` popped `pretcode`).
    pub fn restore_from_sigreturn<M: GuestMemory>(
        mem: &M,
        rsp: u64,
    ) -> Result<(GuestRegs, u64), i32> {
        let mut raw = [0u8; LinuxUcontextX86_64::SIZE];
        mem.read_bytes(rsp, &mut raw).map_err(|_| EFAULT)?;
        let uc = LinuxUcontextX86_64::from_bytes(&raw);
        Ok((uc.regs, Self::sanitize_mask(uc.oldmask)))
    }
}
