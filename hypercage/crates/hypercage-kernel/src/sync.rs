//! Thread synchronization (`FutexTable`), broadcast `EventBus`, and POSIX signal
//! delivery (`SignalState`, x86_64 `rt_sigframe` injection & `rt_sigreturn` restore).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hypercage_abi::errno::{self, EAGAIN, EDEADLK, EFAULT, EINTR, EINVAL, EPERM, ESRCH, ETIMEDOUT};
use hypercage_abi::hypervisor::Aarch64Regs;
use hypercage_abi::memory::{GuestMemory, SharedGuestMemory};
use hypercage_abi::structs::{GuestRegs, LinuxSigAction, LinuxSigInfo, LinuxUcontextX86_64};
use hypercage_abi::syscall::{
    FUTEX_BITSET_MATCH_ANY, FUTEX_TID_MASK, FUTEX_WAITERS, SA_NODEFER, SA_ONSTACK, SA_RESETHAND,
    SA_RESTART, SA_RESTORER, SEGV_ACCERR, SEGV_MAPERR, SIGABRT, SIGALRM, SIGBUS, SIGCHLD,
    SIGCONT, SIGFPE, SIGILL, SIGKILL, SIGPROF, SIGQUIT, SIGSEGV, SIGSTOP, SIGSYS, SIGTRAP,
    SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGVTALRM, SIGWINCH, SIGXCPU, SIGXFSZ, SIG_DFL, SIG_IGN,
    SI_TIMER, SS_DISABLE,
};

/// Map an ARM64 ESR_EL1 Exception Class (`vector`) to the Linux signal number.
#[inline]
pub fn aarch64_fault_vector_to_signal(vector: u8) -> Option<u32> {
    match vector {
        // EC_IABT_LOW (0x20=32), EC_IABT_CUR (0x21=33), EC_DABT_LOW (0x24=36), EC_DABT_CUR (0x25=37)
        32 | 33 | 36 | 37 => Some(SIGSEGV),
        // EC_PC_ALIGN (0x22=34), EC_SP_ALIGN (0x26=38)
        34 | 38 => Some(SIGBUS),
        // EC_UNKNOWN (0x00=0), EC_ILLEGAL_EXEC (0x0E=14)
        0 | 14 => Some(SIGILL),
        // EC_FP_TRAP (0x2C=44)
        44 => Some(SIGFPE),
        // EC_BRK64 (0x3C=60)
        60 => Some(SIGTRAP),
        _ => None,
    }
}

/// Returns `true` for POSIX/Linux signals whose default action produces a core dump.
#[inline]
pub fn signal_dumps_core(signum: u32) -> bool {
    matches!(
        signum,
        SIGQUIT | SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGXCPU | SIGXFSZ | SIGSYS
    )
}

/// Lightweight generation-counted broadcast notification bus waking `poll`,
/// `ppoll`, `epoll_wait`, `epoll_pwait`, and `signalfd` readers without spinning.
#[derive(Debug, Default)]
pub struct EventBus {
    epoch: std::sync::atomic::AtomicU64,
    waiters: std::sync::atomic::AtomicU32,
    state: Mutex<()>,
    cvar: Condvar,
}

impl EventBus {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Current notification epoch (lock-free).
    #[inline]
    pub fn snapshot(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Advance the epoch and wake any blocked waiters (lock-free when `waiters == 0`).
    #[inline]
    pub fn notify(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        if self.waiters.load(Ordering::SeqCst) > 0 {
            let _guard = self.state.lock().unwrap();
            self.cvar.notify_all();
        }
    }

    /// Hold the `EventBus` lock across host `fork()` so no peer thread leaves it locked in the child.
    pub fn with_locked<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = self.state.lock().unwrap();
        f()
    }

    /// Block until the epoch advances past `since` or `deadline` expires (zero-CPU sleep).
    pub fn wait_until(&self, since: u64, deadline: Option<Instant>) {
        if self.epoch.load(Ordering::Acquire) != since {
            return;
        }
        let mut guard = self.state.lock().unwrap();
        self.waiters.fetch_add(1, Ordering::SeqCst);
        while self.epoch.load(Ordering::SeqCst) == since {
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        break;
                    }
                    let (g, res) = self.cvar.wait_timeout(guard, dl - now).unwrap();
                    guard = g;
                    if res.timed_out() {
                        break;
                    }
                }
                None => {
                    guard = self.cvar.wait(guard).unwrap();
                }
            }
        }
        self.waiters.fetch_sub(1, Ordering::SeqCst);
    }

    /// High-precision wait until the epoch advances past `since` or `deadline` expires.
    ///
    /// On hosts with coarse timer coalescing (such as macOS XNU `pthread_cond_timedwait`),
    /// sleeping directly to a short deadline can overshoot by 1–5 ms. We sleep via the
    /// condvar up to a 2 ms guard band before `deadline` (0% CPU for long waits) and
    /// finish the final sub-2ms window lock-free with `spin_loop` / `yield_now` so
    /// `nanosleep`, `poll`, `epoll_wait`, and `select` wake within a few microseconds.
    pub fn wait_until_precise(&self, since: u64, deadline: Instant) {
        #[cfg(target_os = "macos")]
        const SPIN_GUARD: Duration = Duration::from_millis(10);
        #[cfg(not(target_os = "macos"))]
        const SPIN_GUARD: Duration = Duration::from_millis(3);
        if self.epoch.load(Ordering::Acquire) != since {
            return;
        }
        let mut guard = self.state.lock().unwrap();
        self.waiters.fetch_add(1, Ordering::SeqCst);
        while self.epoch.load(Ordering::SeqCst) == since {
            let now = Instant::now();
            if now >= deadline {
                self.waiters.fetch_sub(1, Ordering::SeqCst);
                return;
            }
            let rem = deadline - now;
            if rem > SPIN_GUARD {
                let (g, _res) = self.cvar.wait_timeout(guard, rem - SPIN_GUARD).unwrap();
                guard = g;
            } else {
                self.waiters.fetch_sub(1, Ordering::SeqCst);
                drop(guard);
                let mut spins: u32 = 0;
                loop {
                    let cur = Instant::now();
                    if cur >= deadline || self.snapshot() != since {
                        return;
                    }
                    spins = spins.wrapping_add(1);
                    #[cfg(not(target_os = "macos"))]
                    if (spins & 63) == 0
                        && deadline.saturating_duration_since(cur) > Duration::from_micros(200)
                    {
                        std::thread::yield_now();
                        continue;
                    }
                    std::hint::spin_loop();
                }
            }
        }
        self.waiters.fetch_sub(1, Ordering::SeqCst);
    }
}

struct FutexWaiter {
    tid: u32,
    bitset: u32,
    woken: Mutex<bool>,
    requeued: AtomicBool,
    cvar: Condvar,
    waitv_slot: Option<(Arc<(Mutex<Option<usize>>, Condvar)>, usize)>,
}

impl FutexWaiter {
    fn new(tid: u32, bitset: u32) -> Arc<Self> {
        Arc::new(Self {
            tid,
            bitset,
            woken: Mutex::new(false),
            requeued: AtomicBool::new(false),
            cvar: Condvar::new(),
            waitv_slot: None,
        })
    }

    fn new_waitv(
        tid: u32,
        shared: Arc<(Mutex<Option<usize>>, Condvar)>,
        index: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            tid,
            bitset: FUTEX_BITSET_MATCH_ANY,
            woken: Mutex::new(false),
            requeued: AtomicBool::new(false),
            cvar: Condvar::new(),
            waitv_slot: Some((shared, index)),
        })
    }

    fn wake(&self) {
        if let Some((ref shared, idx)) = self.waitv_slot {
            let mut g = shared.0.lock().unwrap();
            if g.is_none() {
                *g = Some(idx);
            }
            shared.1.notify_all();
        }
        let mut g = self.woken.lock().unwrap();
        *g = true;
        self.cvar.notify_one();
    }

    fn notify_signal(&self) {
        if let Some((ref shared, _)) = self.waitv_slot {
            shared.1.notify_all();
        }
        self.cvar.notify_one();
    }
}

/// Process-shared futex wait-queue table backing `FUTEX_WAIT`, `FUTEX_WAIT_BITSET`,
/// `FUTEX_WAKE`, `FUTEX_WAKE_BITSET`, `FUTEX_REQUEUE`, and `FUTEX_CMP_REQUEUE`.
pub struct FutexTable {
    queues: Mutex<BTreeMap<u64, Vec<Arc<FutexWaiter>>>>,
    process_exiting: AtomicBool,
    kicker: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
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
            kicker: Mutex::new(None),
        }
    }

    /// Install an optional backend kicker invoked whenever signals arrive or the
    /// process exits, waking threads parked inside host-shared `SYS_FUTEX`.
    pub fn set_kicker(&self, kicker: Arc<dyn Fn() + Send + Sync>) {
        *self.kicker.lock().unwrap() = Some(kicker);
    }

    fn invoke_kicker(&self) {
        let cb = self.kicker.lock().unwrap().clone();
        if let Some(cb) = cb {
            cb();
        }
    }

    pub fn is_exiting(&self) -> bool {
        self.process_exiting.load(Ordering::Acquire)
    }

    /// Return the guest TIDs currently blocked inside `futex_wait` / `futex_wait_bitset`
    /// so `/proc/self/task/<tid>/stat` and `/proc/<tid>/stat` report state `'S'`.
    pub fn sleeping_tids(&self) -> Vec<u32> {
        let qs = self.queues.lock().unwrap();
        let mut out = Vec::new();
        for list in qs.values() {
            for w in list {
                if !out.contains(&w.tid) {
                    out.push(w.tid);
                }
            }
        }
        out
    }

    /// Wake all blocked futex waiters so they re-check pending signals (`SIGALRM`, etc.)
    /// without marking them as futex-woken.
    pub fn notify_signals(&self) {
        {
            let qs = self.queues.lock().unwrap();
            for list in qs.values() {
                for w in list {
                    w.notify_signal();
                }
            }
        }
        self.invoke_kicker();
    }

    /// Mark the process as exiting (`exit_group`) and wake all blocked futex waiters.
    pub fn wake_all_for_exit(&self) {
        self.process_exiting.store(true, Ordering::Release);
        {
            let mut qs = self.queues.lock().unwrap();
            for list in qs.values_mut() {
                for w in list.drain(..) {
                    w.wake();
                }
            }
            qs.clear();
        }
        self.invoke_kicker();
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
        F: Fn() -> Result<u32, ()>,
    {
        self.wait_ex(
            read_word, uaddr, expected, bitset, timeout, signals, tid, sigmask, false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn wait_ex<F>(
        &self,
        read_word: F,
        uaddr: u64,
        expected: u32,
        bitset: u32,
        timeout: Option<Duration>,
        signals: &SignalState,
        tid: u32,
        sigmask: u64,
        poll_shared_mem: bool,
    ) -> i64
    where
        F: Fn() -> Result<u32, ()>,
    {
        if bitset == 0 {
            return errno::neg(EINVAL);
        }
        if (uaddr & 3) != 0 {
            return errno::neg(EINVAL);
        }

        let waiter = FutexWaiter::new(tid, bitset);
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
            if poll_shared_mem && !waiter.requeued.load(Ordering::Acquire) {
                if let Ok(cur) = read_word() {
                    if cur != expected {
                        drop(woken);
                        self.remove_waiter(uaddr, &waiter);
                        return 0;
                    }
                }
            }
            let poll_cap = if poll_shared_mem {
                Duration::from_millis(2)
            } else {
                Duration::from_millis(10)
            };
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        drop(woken);
                        self.remove_waiter(uaddr, &waiter);
                        return errno::neg(ETIMEDOUT);
                    }
                    let rem = dl - now;
                    #[cfg(target_os = "macos")]
                    const SPIN_GUARD: Duration = Duration::from_millis(10);
                    #[cfg(not(target_os = "macos"))]
                    const SPIN_GUARD: Duration = Duration::from_millis(0);
                    if !SPIN_GUARD.is_zero() && rem <= SPIN_GUARD {
                        drop(woken);
                        while Instant::now() < dl {
                            if self.is_exiting() || signals.has_unblocked_pending(tid, sigmask) {
                                self.remove_waiter(uaddr, &waiter);
                                return errno::neg(EINTR);
                            }
                            if poll_shared_mem && !waiter.requeued.load(Ordering::Acquire) {
                                if let Ok(cur) = read_word() {
                                    if cur != expected {
                                        self.remove_waiter(uaddr, &waiter);
                                        return 0;
                                    }
                                }
                            }
                            if *waiter.woken.lock().unwrap() {
                                return 0;
                            }
                            #[cfg(target_os = "macos")]
                            std::hint::spin_loop();
                            #[cfg(not(target_os = "macos"))]
                            std::thread::yield_now();
                        }
                        self.remove_waiter(uaddr, &waiter);
                        return errno::neg(ETIMEDOUT);
                    }
                    let sleep_rem = if !SPIN_GUARD.is_zero() {
                        rem - SPIN_GUARD
                    } else {
                        rem
                    };
                    let slice = sleep_rem.min(poll_cap);
                    let (g, _) = waiter.cvar.wait_timeout(woken, slice).unwrap();
                    woken = g;
                }
                None => {
                    let wait_dur = if poll_shared_mem {
                        Duration::from_millis(2)
                    } else {
                        Duration::from_millis(25)
                    };
                    let (g, _) = waiter.cvar.wait_timeout(woken, wait_dur).unwrap();
                    woken = g;
                }
            }
        }
        0
    }

    /// Linux 5.16+ `futex_waitv(2)`: atomically verify every `(uaddr, expected)` and wait
    /// until any one of them is woken, returning the woken waiter index `0..entries.len()`.
    #[allow(clippy::too_many_arguments)]
    pub fn waitv<F>(
        &self,
        read_word: F,
        entries: &[(u64, u32)],
        timeout: Option<Duration>,
        signals: &SignalState,
        tid: u32,
        sigmask: u64,
        poll_shared_mem: bool,
    ) -> i64
    where
        F: Fn(u64) -> Result<u32, ()>,
    {
        let shared = Arc::new((Mutex::new(None::<usize>), Condvar::new()));
        let mut waiters: Vec<(u64, Arc<FutexWaiter>)> = Vec::with_capacity(entries.len());
        {
            let mut qs = self.queues.lock().unwrap();
            if self.is_exiting() || signals.has_unblocked_pending(tid, sigmask) {
                return errno::neg(EINTR);
            }
            for &(uaddr, expected) in entries {
                let cur = match read_word(uaddr) {
                    Ok(v) => v,
                    Err(()) => return errno::neg(EFAULT),
                };
                if cur != expected {
                    return errno::neg(EAGAIN);
                }
            }
            for (idx, &(uaddr, _)) in entries.iter().enumerate() {
                let w = FutexWaiter::new_waitv(tid, Arc::clone(&shared), idx);
                qs.entry(uaddr).or_default().push(Arc::clone(&w));
                waiters.push((uaddr, w));
            }
        }

        let cleanup = |this: &Self, ws: &[(u64, Arc<FutexWaiter>)]| {
            for (uaddr, w) in ws {
                this.remove_waiter(*uaddr, w);
            }
        };

        let deadline = timeout.map(|d| Instant::now() + d);
        let mut woken = shared.0.lock().unwrap();
        loop {
            if let Some(idx) = *woken {
                drop(woken);
                cleanup(self, &waiters);
                return idx as i64;
            }
            if self.is_exiting() || signals.has_unblocked_pending(tid, sigmask) {
                drop(woken);
                cleanup(self, &waiters);
                return errno::neg(EINTR);
            }
            if poll_shared_mem {
                for (idx, &(uaddr, expected)) in entries.iter().enumerate() {
                    if let Ok(cur) = read_word(uaddr) {
                        if cur != expected {
                            drop(woken);
                            cleanup(self, &waiters);
                            return idx as i64;
                        }
                    }
                }
            }
            let poll_cap = if poll_shared_mem {
                Duration::from_millis(2)
            } else {
                Duration::from_millis(10)
            };
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        drop(woken);
                        cleanup(self, &waiters);
                        return errno::neg(ETIMEDOUT);
                    }
                    let slice = (dl - now).min(poll_cap);
                    let (g, _) = shared.1.wait_timeout(woken, slice).unwrap();
                    woken = g;
                }
                None => {
                    let (g, _) = shared.1.wait_timeout(woken, poll_cap).unwrap();
                    woken = g;
                }
            }
        }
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
                    let w = list.remove(0);
                    w.requeued.store(true, Ordering::Release);
                    to_move.push(w);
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

    /// Requeue up to `nr_requeue` waiters from `uaddr` to `uaddr2` after waking up
    /// to `nr_wake` waiters, returning `(woken, requeued)` without reading guest RAM.
    pub fn requeue_counts(
        &self,
        uaddr: u64,
        uaddr2: u64,
        nr_wake: u32,
        nr_requeue: u32,
    ) -> (u32, u32) {
        let mut to_wake = Vec::new();
        let requeued: u32;
        {
            let mut qs = self.queues.lock().unwrap();
            let mut to_move = Vec::new();
            if let Some(list) = qs.get_mut(&uaddr) {
                while !list.is_empty() && (to_wake.len() as u32) < nr_wake {
                    to_wake.push(list.remove(0));
                }
                while !list.is_empty() && (to_move.len() as u32) < nr_requeue {
                    let w = list.remove(0);
                    w.requeued.store(true, Ordering::Release);
                    to_move.push(w);
                }
                if list.is_empty() {
                    qs.remove(&uaddr);
                }
            }
            requeued = to_move.len() as u32;
            if !to_move.is_empty() {
                qs.entry(uaddr2).or_default().extend(to_move);
            }
        }
        let woken = to_wake.len() as u32;
        for w in to_wake {
            w.wake();
        }
        (woken, requeued)
    }

    /// `FUTEX_TRYLOCK_PI`: non-blocking acquisition of a priority-inheritance futex word.
    pub fn trylock_pi<M: GuestMemory>(
        &self,
        mem: &mut M,
        shared: Option<&Arc<dyn SharedGuestMemory>>,
        uaddr: u64,
        tid: u32,
    ) -> i64 {
        if (uaddr & 3) != 0 {
            return errno::neg(EINVAL);
        }
        let owner_tid = tid & FUTEX_TID_MASK;
        if let Some(s) = shared {
            let Ok(cur) = s.atomic_load_u32(uaddr, Ordering::Acquire) else {
                return errno::neg(EFAULT);
            };
            if (cur & FUTEX_TID_MASK) == owner_tid {
                return errno::neg(EDEADLK);
            }
            if cur == 0 {
                return match s.atomic_compare_exchange_u32(uaddr, 0, owner_tid) {
                    Ok(Ok(_)) => 0,
                    Ok(Err(_)) => errno::neg(EAGAIN),
                    Err(_) => errno::neg(EFAULT),
                };
            }
            return errno::neg(EAGAIN);
        }
        let _g = self.queues.lock().unwrap();
        let Ok(cur) = mem.read_u32(uaddr) else {
            return errno::neg(EFAULT);
        };
        if (cur & FUTEX_TID_MASK) == owner_tid {
            return errno::neg(EDEADLK);
        }
        if cur == 0 {
            if mem.write_u32(uaddr, owner_tid).is_err() {
                return errno::neg(EFAULT);
            }
            0
        } else {
            errno::neg(EAGAIN)
        }
    }

    /// `FUTEX_UNLOCK_PI`: release ownership of a PI futex word and wake one waiter if queued.
    /// Returns `-EPERM` if the calling thread does not own the futex (also used by glibc
    /// `pthread_mutex_init(PTHREAD_PRIO_INHERIT)` to probe kernel PI-futex support).
    pub fn unlock_pi<M: GuestMemory>(
        &self,
        mem: &mut M,
        shared: Option<&Arc<dyn SharedGuestMemory>>,
        uaddr: u64,
        tid: u32,
    ) -> i64 {
        if (uaddr & 3) != 0 {
            return errno::neg(EINVAL);
        }
        let owner_tid = tid & FUTEX_TID_MASK;
        let to_wake = {
            let mut qs = self.queues.lock().unwrap();
            let cur = if let Some(s) = shared {
                match s.atomic_load_u32(uaddr, Ordering::Acquire) {
                    Ok(v) => v,
                    Err(_) => return errno::neg(EFAULT),
                }
            } else {
                match mem.read_u32(uaddr) {
                    Ok(v) => v,
                    Err(_) => return errno::neg(EFAULT),
                }
            };
            if (cur & FUTEX_TID_MASK) != owner_tid {
                return errno::neg(EPERM);
            }
            let waiter = if let Some(list) = qs.get_mut(&uaddr) {
                let w = if !list.is_empty() {
                    Some(list.remove(0))
                } else {
                    None
                };
                if list.is_empty() {
                    qs.remove(&uaddr);
                }
                w
            } else {
                None
            };
            if let Some(s) = shared {
                if s.atomic_store_u32(uaddr, 0, Ordering::Release).is_err() {
                    return errno::neg(EFAULT);
                }
            } else if mem.write_u32(uaddr, 0).is_err() {
                return errno::neg(EFAULT);
            }
            waiter
        };
        if let Some(w) = to_wake {
            w.wake();
        }
        0
    }

    /// `FUTEX_LOCK_PI` / `FUTEX_LOCK_PI2`: acquire a PI futex word, blocking until owned,
    /// timed out (`-ETIMEDOUT`), or interrupted by a signal (`-EINTR`).
    #[allow(clippy::too_many_arguments)]
    pub fn lock_pi<M: GuestMemory>(
        &self,
        mem: &mut M,
        shared: Option<&Arc<dyn SharedGuestMemory>>,
        uaddr: u64,
        tid: u32,
        timeout: Option<Duration>,
        signals: &SignalState,
        sigmask: u64,
    ) -> i64 {
        if (uaddr & 3) != 0 {
            return errno::neg(EINVAL);
        }
        let owner_tid = tid & FUTEX_TID_MASK;
        let deadline = timeout.map(|d| Instant::now() + d);

        loop {
            let waiter = {
                let mut qs = self.queues.lock().unwrap();
                let cur = if let Some(s) = shared {
                    match s.atomic_load_u32(uaddr, Ordering::Acquire) {
                        Ok(v) => v,
                        Err(_) => return errno::neg(EFAULT),
                    }
                } else {
                    match mem.read_u32(uaddr) {
                        Ok(v) => v,
                        Err(_) => return errno::neg(EFAULT),
                    }
                };
                if (cur & FUTEX_TID_MASK) == owner_tid {
                    return errno::neg(EDEADLK);
                }
                if (cur & FUTEX_TID_MASK) == 0 {
                    let has_more = qs.get(&uaddr).is_some_and(|l| !l.is_empty());
                    let new_val = owner_tid | if has_more { FUTEX_WAITERS } else { 0 };
                    let acquired = if let Some(s) = shared {
                        match s.atomic_compare_exchange_u32(uaddr, cur, new_val) {
                            Ok(Ok(_)) => true,
                            Ok(Err(_)) => false,
                            Err(_) => return errno::neg(EFAULT),
                        }
                    } else {
                        if mem.write_u32(uaddr, new_val).is_err() {
                            return errno::neg(EFAULT);
                        }
                        true
                    };
                    if acquired {
                        return 0;
                    }
                    continue;
                }
                if (cur & FUTEX_WAITERS) == 0 {
                    let with_waiters = cur | FUTEX_WAITERS;
                    if let Some(s) = shared {
                        match s.atomic_compare_exchange_u32(uaddr, cur, with_waiters) {
                            Ok(Ok(_)) => {}
                            Ok(Err(_)) => continue,
                            Err(_) => return errno::neg(EFAULT),
                        }
                    } else if mem.write_u32(uaddr, with_waiters).is_err() {
                        return errno::neg(EFAULT);
                    }
                }
                let w = FutexWaiter::new(tid, FUTEX_BITSET_MATCH_ANY);
                qs.entry(uaddr).or_default().push(Arc::clone(&w));
                w
            };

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
                        let (g, _) = waiter
                            .cvar
                            .wait_timeout(woken, Duration::from_millis(25))
                            .unwrap();
                        woken = g;
                    }
                }
            }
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
    pub si_value: Option<u64>,
    /// Optional `SECCOMP_RET_TRAP` `SIGSYS` payload:
    /// `(si_errno, si_call_addr, si_syscall, si_arch)`.
    pub si_sigsys: Option<(i32, u64, i32, u32)>,
}

impl PendingSignal {
    /// Construct a standard queued signal without `SIGSYS` seccomp metadata.
    pub const fn new(
        signum: u32,
        si_code: i32,
        si_pid: i32,
        si_uid: u32,
        si_value: Option<u64>,
    ) -> Self {
        Self {
            signum,
            si_code,
            si_pid,
            si_uid,
            si_value,
            si_sigsys: None,
        }
    }
}

/// Disposition when delivering a pending signal at a Ring-3 return boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalDelivery {
    /// Deliver to a Ring-3 x86_64 user handler with updated `GuestRegs` and `sigmask`.
    InvokeHandler {
        handler_regs: GuestRegs,
        new_sigmask: u64,
    },
    /// Deliver to an EL0 AArch64 user handler with updated `Aarch64Regs` and `sigmask`.
    InvokeAarch64Handler {
        handler_regs: Aarch64Regs,
        new_sigmask: u64,
    },
    /// Default fatal signal action: terminate process with `128 + signum`.
    Terminate(i32),
    /// Default job-control stop action (`SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`).
    Stop(u32),
}

/// Process-shared signal disposition table and per-thread pending signal queues.
pub struct SignalState {
    actions: Mutex<BTreeMap<u32, LinuxSigAction>>,
    threads: Mutex<BTreeSet<u32>>,
    pending_by_tid: Mutex<BTreeMap<u32, Vec<PendingSignal>>>,
    pending_process: Mutex<Vec<PendingSignal>>,
    has_any_pending: AtomicBool,
    ptrace_traced: AtomicBool,
    ptrace_bypass_sig: AtomicU32,
    ptrace_resume_cmd: Mutex<Option<u32>>,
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
            has_any_pending: AtomicBool::new(false),
            ptrace_traced: AtomicBool::new(false),
            ptrace_bypass_sig: AtomicU32::new(0),
            ptrace_resume_cmd: Mutex::new(None),
            event_bus,
        }
    }

    pub fn set_ptrace_traced(&self, traced: bool) {
        self.ptrace_traced.store(traced, Ordering::Release);
        if !traced {
            self.ptrace_bypass_sig.store(0, Ordering::Release);
            *self.ptrace_resume_cmd.lock().unwrap() = Some(0);
            self.event_bus.notify();
        }
    }

    pub fn is_ptrace_traced(&self) -> bool {
        self.ptrace_traced.load(Ordering::Acquire)
    }

    /// Resume a ptrace-stopped tracee (`inject_sig == 0` suppresses the signal;
    /// `1..=64` delivers `inject_sig` directly without stopping again).
    pub fn ptrace_continue(&self, inject_sig: u32) {
        *self.ptrace_resume_cmd.lock().unwrap() = Some(inject_sig);
        self.event_bus.notify();
    }

    #[inline]
    pub fn has_any_pending_fast(&self) -> bool {
        self.has_any_pending.load(Ordering::Acquire)
    }

    fn refresh_pending_flag(&self) {
        let has_tid = self
            .pending_by_tid
            .lock()
            .unwrap()
            .values()
            .any(|v| !v.is_empty());
        let has_proc = !self.pending_process.lock().unwrap().is_empty();
        self.has_any_pending
            .store(has_tid || has_proc, Ordering::Release);
    }

    pub fn register_thread(&self, tid: u32) {
        self.threads.lock().unwrap().insert(tid);
    }

    pub fn unregister_thread(&self, tid: u32) {
        self.threads.lock().unwrap().remove(&tid);
        self.pending_by_tid.lock().unwrap().remove(&tid);
        self.refresh_pending_flag();
    }

    pub fn snapshot_actions(&self) -> Vec<(u32, LinuxSigAction)> {
        self.actions
            .lock()
            .unwrap()
            .iter()
            .map(|(&sig, &act)| (sig, act))
            .collect()
    }

    pub fn restore_actions(&self, saved: &[(u32, LinuxSigAction)]) {
        let mut g = self.actions.lock().unwrap();
        g.clear();
        for &(sig, act) in saved {
            g.insert(sig, act);
        }
    }

    pub fn has_thread(&self, tid: u32) -> bool {
        self.threads.lock().unwrap().contains(&tid)
    }

    pub fn live_tids(&self) -> Vec<u32> {
        self.threads.lock().unwrap().iter().copied().collect()
    }

    pub fn count_pending_rt(&self, tid: u32) -> u64 {
        let mut cnt = 0u64;
        if let Some(list) = self.pending_by_tid.lock().unwrap().get(&tid) {
            cnt += list.iter().filter(|s| s.signum >= 32).count() as u64;
        }
        cnt += self
            .pending_process
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.signum >= 32)
            .count() as u64;
        cnt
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
            has_any_pending: AtomicBool::new(false),
            ptrace_traced: AtomicBool::new(false),
            ptrace_bypass_sig: AtomicU32::new(0),
            ptrace_resume_cmd: Mutex::new(None),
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
        self.has_any_pending.store(true, Ordering::Release);
        self.event_bus.notify();
        Ok(())
    }

    pub fn queue_to_process(&self, sig: PendingSignal) {
        self.pending_process.lock().unwrap().push(sig);
        self.has_any_pending.store(true, Ordering::Release);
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

    /// True if `signum` has a non-ignored disposition (custom handler, stop, or fatal default).
    fn is_actionable(&self, signum: u32) -> bool {
        if signum == SIGKILL || signum == SIGSTOP {
            return true;
        }
        if self.ptrace_traced.load(Ordering::Acquire) && (1..=64).contains(&signum) {
            return true;
        }
        let act = self.get_action(signum);
        if act.sa_handler == SIG_IGN {
            return false;
        }
        if act.sa_handler == SIG_DFL && matches!(signum, SIGCHLD | SIGURG | SIGWINCH | SIGCONT) {
            return false;
        }
        true
    }

    /// Remove and return one pending instance of `target_sig` for `tid` (if present).
    pub fn pop_specific(&self, tid: u32, target_sig: u32) -> Option<PendingSignal> {
        if !self.has_any_pending_fast() {
            return None;
        }
        let found = {
            let mut map = self.pending_by_tid.lock().unwrap();
            if let Some(list) = map.get_mut(&tid) {
                list.iter()
                    .position(|s| s.signum == target_sig)
                    .map(|pos| list.remove(pos))
            } else {
                None
            }
        }
        .or_else(|| {
            let mut proc_q = self.pending_process.lock().unwrap();
            proc_q
                .iter()
                .position(|s| s.signum == target_sig)
                .map(|pos| proc_q.remove(pos))
        });
        if found.is_some() {
            self.refresh_pending_flag();
        }
        found
    }

    /// Check whether `tid` has a pending `SECCOMP_RET_TRAP` `SIGSYS` queued.
    pub fn has_pending_seccomp_sigsys(&self, tid: u32) -> bool {
        if !self.has_any_pending_fast() {
            return false;
        }
        if let Some(list) = self.pending_by_tid.lock().unwrap().get(&tid) {
            if list.iter().any(|s| s.signum == SIGSYS && s.si_sigsys.is_some()) {
                return true;
            }
        }
        false
    }

    /// Check whether `target_sig` is currently pending for `tid` or the process.
    pub fn has_pending_signal(&self, tid: u32, target_sig: u32) -> bool {
        if !self.has_any_pending_fast() {
            return false;
        }
        if let Some(list) = self.pending_by_tid.lock().unwrap().get(&tid) {
            if list.iter().any(|s| s.signum == target_sig) {
                return true;
            }
        }
        self.pending_process
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.signum == target_sig)
    }

    /// Block a job-control-stopped or ptrace-stopped thread until resumed (`Ok(())`)
    /// or `SIGKILL` / abort (`Err(exit_code)`).
    pub fn wait_for_continue(
        &self,
        tid: u32,
        should_abort: impl Fn() -> bool,
    ) -> Result<(), i32> {
        loop {
            let epoch = self.event_bus.snapshot();
            if self.pop_specific(tid, SIGKILL).is_some() {
                return Err(128 + SIGKILL as i32);
            }
            if let Some(inject_sig) = self.ptrace_resume_cmd.lock().unwrap().take() {
                if (1..=64).contains(&inject_sig) {
                    if inject_sig == SIGKILL {
                        return Err(128 + SIGKILL as i32);
                    }
                    self.ptrace_bypass_sig.store(inject_sig, Ordering::Release);
                    let _ = self.queue_to_thread(
                        tid,
                        PendingSignal {
                            signum: inject_sig,
                            si_code: 0,
                            si_pid: 0,
                            si_uid: 0,
                            si_value: None,
                            si_sigsys: None,
                        },
                    );
                }
                return Ok(());
            }
            if !self.ptrace_traced.load(Ordering::Acquire) && self.has_pending_signal(tid, SIGCONT) {
                let act = self.get_action(SIGCONT);
                if act.sa_handler == SIG_DFL || act.sa_handler == SIG_IGN {
                    let _ = self.pop_specific(tid, SIGCONT);
                }
                return Ok(());
            }
            if should_abort() {
                return Err(124);
            }
            self.event_bus
                .wait_until(epoch, Some(Instant::now() + Duration::from_millis(5)));
        }
    }

    /// True if `tid` has any actionable pending signal not blocked by `sigmask`.
    pub fn has_unblocked_pending(&self, tid: u32, sigmask: u64) -> bool {
        if !self.has_any_pending_fast() {
            return false;
        }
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
    fn find_lowest_matching(list: &[PendingSignal], accept: impl Fn(u32) -> bool) -> Option<usize> {
        let mut best: Option<(usize, u32)> = None;
        for (idx, sig) in list.iter().enumerate() {
            if !accept(sig.signum) {
                continue;
            }
            if best.is_none_or(|(_, best_sig)| sig.signum < best_sig) {
                best = Some((idx, sig.signum));
            }
        }
        best.map(|(idx, _)| idx)
    }

    pub fn pop_matching_for_signalfd(&self, tid: u32, watch_mask: u64) -> Option<PendingSignal> {
        if !self.has_any_pending_fast() {
            return None;
        }
        let found = {
            let mut map = self.pending_by_tid.lock().unwrap();
            let mut proc_q = self.pending_process.lock().unwrap();
            let accept = |signum: u32| (watch_mask & Self::sig_bit(signum)) != 0;
            let tid_cand = map
                .get(&tid)
                .and_then(|list| Self::find_lowest_matching(list, accept).map(|pos| (pos, list[pos].signum)));
            let proc_cand =
                Self::find_lowest_matching(&proc_q, accept).map(|pos| (pos, proc_q[pos].signum));
            match (tid_cand, proc_cand) {
                (Some((tpos, tsig)), Some((_, psig))) if tsig <= psig => {
                    map.get_mut(&tid).map(|l| l.remove(tpos))
                }
                (Some((tpos, _)), None) => map.get_mut(&tid).map(|l| l.remove(tpos)),
                (_, Some((ppos, _))) => Some(proc_q.remove(ppos)),
                (None, None) => None,
            }
        };
        if found.is_some() {
            self.refresh_pending_flag();
        }
        found
    }

    fn pop_deliverable(&self, tid: u32, sigmask: u64) -> Option<PendingSignal> {
        if !self.has_any_pending_fast() {
            return None;
        }
        let effective_mask = Self::sanitize_mask(sigmask);
        let found = {
            let mut map = self.pending_by_tid.lock().unwrap();
            let mut proc_q = self.pending_process.lock().unwrap();
            let accept = |signum: u32| (effective_mask & Self::sig_bit(signum)) == 0;
            let tid_cand = map
                .get(&tid)
                .and_then(|list| Self::find_lowest_matching(list, accept).map(|pos| (pos, list[pos].signum)));
            let proc_cand =
                Self::find_lowest_matching(&proc_q, accept).map(|pos| (pos, proc_q[pos].signum));
            match (tid_cand, proc_cand) {
                (Some((tpos, tsig)), Some((_, psig))) if tsig <= psig => {
                    map.get_mut(&tid).map(|l| l.remove(tpos))
                }
                (Some((tpos, _)), None) => map.get_mut(&tid).map(|l| l.remove(tpos)),
                (_, Some((ppos, _))) => Some(proc_q.remove(ppos)),
                (None, None) => None,
            }
        };
        if found.is_some() {
            self.refresh_pending_flag();
        }
        found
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
        self.try_deliver_inner(
            mem,
            tid,
            delivery_sigmask,
            restore_sigmask,
            interrupted_regs,
            default_restorer,
            restartable_syscall_nr,
            altstack,
            true,
        )
    }

    /// Deliver an asynchronous signal that interrupted Ring-3 execution directly
    /// (preserving `interrupted_regs.rip`, `rflags`, and `rcx` verbatim).
    pub fn try_deliver_async_interrupt<M: GuestMemory>(
        &self,
        mem: &mut M,
        tid: u32,
        delivery_sigmask: u64,
        restore_sigmask: u64,
        interrupted_regs: &GuestRegs,
        default_restorer: u64,
        altstack: (u64, u64, u32),
    ) -> Result<Option<SignalDelivery>, i32> {
        self.try_deliver_inner(
            mem,
            tid,
            delivery_sigmask,
            restore_sigmask,
            interrupted_regs,
            default_restorer,
            None,
            altstack,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn try_deliver_inner<M: GuestMemory>(
        &self,
        mem: &mut M,
        tid: u32,
        delivery_sigmask: u64,
        restore_sigmask: u64,
        interrupted_regs: &GuestRegs,
        default_restorer: u64,
        restartable_syscall_nr: Option<u64>,
        altstack: (u64, u64, u32),
        from_syscall: bool,
    ) -> Result<Option<SignalDelivery>, i32> {
        while let Some(sig) = self.pop_deliverable(tid, delivery_sigmask) {
            if sig.signum == SIGKILL {
                return Ok(Some(SignalDelivery::Terminate(128 + SIGKILL as i32)));
            }
            if self.ptrace_traced.load(Ordering::Acquire)
                && self
                    .ptrace_bypass_sig
                    .compare_exchange(sig.signum, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
            {
                return Ok(Some(SignalDelivery::Stop(sig.signum)));
            }
            if sig.signum == SIGSTOP {
                return Ok(Some(SignalDelivery::Stop(SIGSTOP)));
            }
            let act = self.get_action(sig.signum);
            if act.sa_handler == SIG_IGN {
                continue;
            }
            if act.sa_handler == SIG_DFL {
                if matches!(sig.signum, SIGCHLD | SIGURG | SIGWINCH | SIGCONT) {
                    continue;
                }
                if matches!(sig.signum, SIGTSTP | SIGTTIN | SIGTTOU) {
                    return Ok(Some(SignalDelivery::Stop(sig.signum)));
                }
                return Ok(Some(SignalDelivery::Terminate(128 + sig.signum as i32)));
            }

            // Reset handler to SIG_DFL if SA_RESETHAND was requested (preserving sa_flags
            // such as SA_SIGINFO, matching Linux kernel `SA_RESETHAND` / `sigaction01`).
            if (act.sa_flags & SA_RESETHAND) != 0 {
                let mut reset_act = act;
                reset_act.sa_handler = SIG_DFL;
                self.set_action(sig.signum, reset_act);
            }

            let mut saved = *interrupted_regs;
            if from_syscall {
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
            } else {
                saved.rflags |= 0x202;
            }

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
            let (si_errno, si_sigsys) = match sig.si_sigsys {
                Some((err_data, call_addr, sys_nr, arch)) => (err_data, Some((call_addr, sys_nr, arch))),
                None => (0, None),
            };
            let si = LinuxSigInfo {
                si_signo: sig.signum as i32,
                si_errno,
                si_code: sig.si_code,
                si_pid: sig.si_pid,
                si_uid: sig.si_uid,
                si_status: 0,
                si_addr: None,
                si_value: sig.si_value,
                si_sigsys,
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
            17 => Some((SIGBUS, 1)),    // BUS_ADRALN (#AC)
            18 => Some((SIGBUS, 2)),    // BUS_ADRERR (MAP_SHARED past EOF / HWPOISON)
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
            let mut reset_act = act;
            reset_act.sa_handler = SIG_DFL;
            self.set_action(signum, reset_act);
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
            si_value: None,
            si_sigsys: None,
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

    /// Deliver a pending POSIX signal to an AArch64 EL0 user handler using Linux
    /// arm64 `rt_sigframe` (`[0..128) = siginfo_t`, `[128..608) = ucontext_t`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_deliver_aarch64<M: GuestMemory>(
        &self,
        mem: &mut M,
        tid: u32,
        delivery_sigmask: u64,
        restore_sigmask: u64,
        interrupted_regs: &Aarch64Regs,
        default_restorer: u64,
        restartable_aarch64: Option<(u64, u64)>,
        altstack: (u64, u64, u32),
    ) -> Result<Option<SignalDelivery>, i32> {
        const AARCH64_MCONTEXT_OFF: usize = 176;
        const AARCH64_UCONTEXT_SIZE: usize = AARCH64_MCONTEXT_OFF + 304; // 480 bytes
        const TOTAL_FRAME: u64 = (LinuxSigInfo::SIZE + AARCH64_UCONTEXT_SIZE) as u64; // 608 bytes

        while let Some(sig) = self.pop_deliverable(tid, delivery_sigmask) {
            if sig.signum == SIGKILL {
                return Ok(Some(SignalDelivery::Terminate(128 + SIGKILL as i32)));
            }
            if self.ptrace_traced.load(Ordering::Acquire)
                && self
                    .ptrace_bypass_sig
                    .compare_exchange(sig.signum, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
            {
                return Ok(Some(SignalDelivery::Stop(sig.signum)));
            }
            if sig.signum == SIGSTOP {
                return Ok(Some(SignalDelivery::Stop(SIGSTOP)));
            }
            let act = self.get_action(sig.signum);
            if act.sa_handler == SIG_IGN {
                continue;
            }
            if act.sa_handler == SIG_DFL {
                if matches!(sig.signum, SIGCHLD | SIGURG | SIGWINCH | SIGCONT) {
                    continue;
                }
                if matches!(sig.signum, SIGTSTP | SIGTTIN | SIGTTOU) {
                    return Ok(Some(SignalDelivery::Stop(sig.signum)));
                }
                return Ok(Some(SignalDelivery::Terminate(128 + sig.signum as i32)));
            }
            if (act.sa_flags & SA_RESETHAND) != 0 {
                let mut reset_act = act;
                reset_act.sa_handler = SIG_DFL;
                self.set_action(sig.signum, reset_act);
            }

            let mut saved = *interrupted_regs;
            if let Some((orig_nr, orig_x0)) = restartable_aarch64 {
                if (act.sa_flags & SA_RESTART) != 0
                    && interrupted_regs.x[0] == (errno::neg(EINTR) as u64)
                    && interrupted_regs.pc >= 4
                {
                    saved.pc = interrupted_regs.pc - 4;
                    saved.x[8] = orig_nr;
                    saved.x[0] = orig_x0;
                }
            }

            let (ss_sp, ss_size, ss_flags) = altstack;
            let use_alt = (act.sa_flags & SA_ONSTACK) != 0
                && (ss_flags & SS_DISABLE) == 0
                && ss_sp != 0
                && ss_size >= TOTAL_FRAME + 64
                && !(saved.sp >= ss_sp && saved.sp < ss_sp.saturating_add(ss_size));
            let stack_top = if use_alt {
                ss_sp.saturating_add(ss_size)
            } else {
                saved.sp
            };
            let frame_sp = stack_top.checked_sub(TOTAL_FRAME).ok_or(EFAULT)? & !0xFu64;
            let siginfo_addr = frame_sp;
            let ucontext_addr = frame_sp + LinuxSigInfo::SIZE as u64;

            let restorer_pc = if (act.sa_flags & SA_RESTORER) != 0 && act.sa_restorer != 0 {
                act.sa_restorer
            } else {
                default_restorer
            };
            if restorer_pc == 0 {
                return Err(EFAULT);
            }

            let (si_errno, si_sigsys) = match sig.si_sigsys {
                Some((err_data, call_addr, sys_nr, arch)) => (err_data, Some((call_addr, sys_nr, arch))),
                None => (0, None),
            };
            let si = LinuxSigInfo {
                si_signo: sig.signum as i32,
                si_errno,
                si_code: sig.si_code,
                si_pid: sig.si_pid,
                si_uid: sig.si_uid,
                si_status: 0,
                si_addr: None,
                si_value: sig.si_value,
                si_sigsys,
            };

            let mut uc = [0u8; AARCH64_UCONTEXT_SIZE];
            uc[16..24].copy_from_slice(&ss_sp.to_le_bytes());
            uc[24..28].copy_from_slice(&ss_flags.to_le_bytes());
            uc[32..40].copy_from_slice(&ss_size.to_le_bytes());
            uc[40..48].copy_from_slice(&restore_sigmask.to_le_bytes());
            // uc_mcontext (`struct sigcontext` at offset 176):
            // 0..8 fault_address=0, 8..256 x[0..31], 256..264 sp, 264..272 pc, 272..280 pstate
            let mc = &mut uc[AARCH64_MCONTEXT_OFF..];
            for (i, &val) in saved.x.iter().enumerate() {
                mc[8 + i * 8..16 + i * 8].copy_from_slice(&val.to_le_bytes());
            }
            mc[256..264].copy_from_slice(&saved.sp.to_le_bytes());
            mc[264..272].copy_from_slice(&saved.pc.to_le_bytes());
            mc[272..280].copy_from_slice(&saved.pstate.to_le_bytes());

            mem.write_bytes(siginfo_addr, &si.to_bytes())
                .map_err(|_| EFAULT)?;
            mem.write_bytes(ucontext_addr, &uc).map_err(|_| EFAULT)?;

            let mut new_mask = restore_sigmask | act.sa_mask;
            if (act.sa_flags & SA_NODEFER) == 0 {
                new_mask |= Self::sig_bit(sig.signum);
            }
            new_mask = Self::sanitize_mask(new_mask);

            let mut handler_regs = saved;
            handler_regs.x[0] = u64::from(sig.signum);
            handler_regs.x[1] = siginfo_addr;
            handler_regs.x[2] = ucontext_addr;
            handler_regs.x[30] = restorer_pc; // LR -> `__kernel_rt_sigreturn`
            handler_regs.sp = frame_sp;
            handler_regs.pc = act.sa_handler;
            handler_regs.pstate &= !0x1F; // EL0t

            return Ok(Some(SignalDelivery::InvokeAarch64Handler {
                handler_regs,
                new_sigmask: new_mask,
            }));
        }
        Ok(None)
    }

    /// Attempt to deliver a synchronous AArch64 hardware fault (Data Abort / Instruction Abort ->
    /// `SIGSEGV`, alignment fault -> `SIGBUS`, illegal instruction -> `SIGILL`, BRK -> `SIGTRAP`)
    /// to a registered EL0 signal handler using the 608-byte Linux arm64 `rt_sigframe`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_deliver_fault_aarch64<M: GuestMemory>(
        &self,
        mem: &mut M,
        vector: u8,
        fault_addr: u64,
        error_code: u64,
        current_sigmask: u64,
        fault_regs: &Aarch64Regs,
        default_restorer: u64,
        altstack: (u64, u64, u32),
    ) -> Result<Option<SignalDelivery>, i32> {
        const AARCH64_MCONTEXT_OFF: usize = 176;
        const AARCH64_UCONTEXT_SIZE: usize = AARCH64_MCONTEXT_OFF + 304;
        const TOTAL_FRAME: u64 = (LinuxSigInfo::SIZE + AARCH64_UCONTEXT_SIZE) as u64;

        let Some((signum, si_code)) = (match vector {
            // EC_IABT_LOW (0x20=32), EC_IABT_CUR (0x21=33), EC_DABT_LOW (0x24=36), EC_DABT_CUR (0x25=37)
            32 | 33 | 36 | 37 => {
                // DFSC/IFSC bits [5:0]: 0x04..=0x07 are translation faults (unmapped),
                // 0x0C..=0x0F are permission faults (PROT_NONE / RO write).
                let fsc = error_code & 0x3F;
                let code = if (0x0C..=0x0F).contains(&fsc) {
                    SEGV_ACCERR
                } else {
                    SEGV_MAPERR
                };
                Some((SIGSEGV, code))
            }
            // EC_PC_ALIGN (0x22=34), EC_SP_ALIGN (0x26=38)
            34 | 38 => Some((SIGBUS, 1)),
            // EC_UNKNOWN (0x00=0), EC_ILLEGAL_EXEC (0x0E=14)
            0 | 14 => Some((SIGILL, 1)),
            // EC_FP_TRAP (0x2C=44)
            44 => Some((SIGFPE, 1)),
            // EC_BRK64 (0x3C=60)
            60 => Some((SIGTRAP, 1)),
            _ => None,
        }) else {
            return Ok(None);
        };

        let act = self.get_action(signum);
        if act.sa_handler == SIG_DFL || act.sa_handler == SIG_IGN {
            return Ok(Some(SignalDelivery::Terminate(128 + signum as i32)));
        }
        if (current_sigmask & Self::sig_bit(signum)) != 0 {
            return Ok(Some(SignalDelivery::Terminate(128 + signum as i32)));
        }

        if (act.sa_flags & SA_RESETHAND) != 0 {
            let mut reset_act = act;
            reset_act.sa_handler = SIG_DFL;
            self.set_action(signum, reset_act);
        }

        let saved = *fault_regs;
        let (ss_sp, ss_size, ss_flags) = altstack;
        let use_alt = (act.sa_flags & SA_ONSTACK) != 0
            && (ss_flags & SS_DISABLE) == 0
            && ss_sp != 0
            && ss_size >= TOTAL_FRAME + 64
            && !(saved.sp >= ss_sp && saved.sp < ss_sp.saturating_add(ss_size));
        let stack_top = if use_alt {
            ss_sp.saturating_add(ss_size)
        } else {
            saved.sp
        };
        let frame_sp = stack_top.checked_sub(TOTAL_FRAME).ok_or(EFAULT)? & !0xFu64;
        let siginfo_addr = frame_sp;
        let ucontext_addr = frame_sp + LinuxSigInfo::SIZE as u64;

        let restorer_pc = if (act.sa_flags & SA_RESTORER) != 0 && act.sa_restorer != 0 {
            act.sa_restorer
        } else {
            default_restorer
        };
        if restorer_pc == 0 {
            return Err(EFAULT);
        }

        let si = LinuxSigInfo {
            si_signo: signum as i32,
            si_errno: 0,
            si_code,
            si_pid: 0,
            si_uid: 0,
            si_status: 0,
            si_addr: Some(fault_addr),
            si_value: None,
            si_sigsys: None,
        };

        let mut uc = [0u8; AARCH64_UCONTEXT_SIZE];
        uc[16..24].copy_from_slice(&ss_sp.to_le_bytes());
        uc[24..28].copy_from_slice(&ss_flags.to_le_bytes());
        uc[32..40].copy_from_slice(&ss_size.to_le_bytes());
        uc[40..48].copy_from_slice(&current_sigmask.to_le_bytes());
        let mc = &mut uc[AARCH64_MCONTEXT_OFF..];
        mc[0..8].copy_from_slice(&fault_addr.to_le_bytes());
        for (i, &val) in saved.x.iter().enumerate() {
            mc[8 + i * 8..16 + i * 8].copy_from_slice(&val.to_le_bytes());
        }
        mc[256..264].copy_from_slice(&saved.sp.to_le_bytes());
        mc[264..272].copy_from_slice(&saved.pc.to_le_bytes());
        mc[272..280].copy_from_slice(&saved.pstate.to_le_bytes());

        mem.write_bytes(siginfo_addr, &si.to_bytes())
            .map_err(|_| EFAULT)?;
        mem.write_bytes(ucontext_addr, &uc).map_err(|_| EFAULT)?;

        let mut new_mask = current_sigmask | act.sa_mask;
        if (act.sa_flags & SA_NODEFER) == 0 {
            new_mask |= Self::sig_bit(signum);
        }
        new_mask = Self::sanitize_mask(new_mask);

        let mut handler_regs = saved;
        handler_regs.x[0] = u64::from(signum);
        handler_regs.x[1] = siginfo_addr;
        handler_regs.x[2] = ucontext_addr;
        handler_regs.x[30] = restorer_pc;
        handler_regs.sp = frame_sp;
        handler_regs.pc = act.sa_handler;
        handler_regs.pstate &= !0x1F;

        Ok(Some(SignalDelivery::InvokeAarch64Handler {
            handler_regs,
            new_sigmask: new_mask,
        }))
    }

    /// Restore saved AArch64 EL0 `Aarch64Regs` and `sigmask` on `SYS_RT_SIGRETURN` (`X8 = 139`).
    pub fn restore_from_aarch64_sigreturn<M: GuestMemory>(
        mem: &M,
        frame_sp: u64,
        current_tpidr_el0: u64,
    ) -> Result<(Aarch64Regs, u64), i32> {
        const AARCH64_MCONTEXT_OFF: usize = 176;
        const AARCH64_UCONTEXT_SIZE: usize = AARCH64_MCONTEXT_OFF + 304;
        let ucontext_addr = frame_sp.checked_add(LinuxSigInfo::SIZE as u64).ok_or(EFAULT)?;
        let mut uc = [0u8; AARCH64_UCONTEXT_SIZE];
        mem.read_bytes(ucontext_addr, &mut uc).map_err(|_| EFAULT)?;
        let oldmask = u64::from_le_bytes(uc[40..48].try_into().unwrap());
        let mc = &uc[AARCH64_MCONTEXT_OFF..];
        let mut x = [0u64; 31];
        for (i, slot) in x.iter_mut().enumerate() {
            *slot = u64::from_le_bytes(mc[8 + i * 8..16 + i * 8].try_into().unwrap());
        }
        let sp = u64::from_le_bytes(mc[256..264].try_into().unwrap());
        let pc = u64::from_le_bytes(mc[264..272].try_into().unwrap());
        let pstate = u64::from_le_bytes(mc[272..280].try_into().unwrap()) & !0x1F;
        Ok((
            Aarch64Regs {
                x,
                sp,
                pc,
                pstate,
                tpidr_el0: current_tpidr_el0,
            },
            Self::sanitize_mask(oldmask),
        ))
    }
}

pub type CpuClockReader = Arc<dyn Fn() -> Option<u128> + Send + Sync>;

struct ArmedPosixTimer {
    deadline: Instant,
    interval: Duration,
    signum: u32,
    sigev_value: u64,
    overrun: Arc<AtomicI32>,
    /// Optional real CPU-time deadline `(target_cpu_ns, reader)` for
    /// `CLOCK_PROCESS_CPUTIME_ID` / `CLOCK_THREAD_CPUTIME_ID` POSIX timers so they
    /// never fire before the target CPU clock actually reaches the armed expiry.
    cpu_clock: Option<(u128, CpuClockReader)>,
}

struct AlarmState {
    deadline: Option<Instant>,
    interval: Duration,
    cpu_soft_deadline: Option<Instant>,
    cpu_hard_deadline: Option<Instant>,
    virt_deadline: Option<Instant>,
    virt_interval: Duration,
    prof_deadline: Option<Instant>,
    prof_interval: Duration,
    posix_timers: BTreeMap<i32, ArmedPosixTimer>,
    shutdown: bool,
    worker_started: bool,
}

type KickCallback = Arc<dyn Fn() + Send + Sync>;

/// Process-wide `alarm(2)` / `setitimer(ITIMER_REAL/VIRTUAL/PROF)` / `RLIMIT_CPU` /
/// POSIX `timer_settime` worker delivering signals into `SignalState`, waking blocked
/// syscalls (`futex`/`poll`/`epoll`/`sigsuspend`), and kicking any spinning vCPU.
pub struct AlarmTimer {
    inner: Arc<(Mutex<AlarmState>, Condvar)>,
    signals: Arc<SignalState>,
    futex: Arc<FutexTable>,
    event_bus: Arc<EventBus>,
    kicker: Arc<Mutex<Option<KickCallback>>>,
}

impl AlarmTimer {
    pub fn new(
        signals: Arc<SignalState>,
        futex: Arc<FutexTable>,
        event_bus: Arc<EventBus>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new((
                Mutex::new(AlarmState {
                    deadline: None,
                    interval: Duration::ZERO,
                    cpu_soft_deadline: None,
                    cpu_hard_deadline: None,
                    virt_deadline: None,
                    virt_interval: Duration::ZERO,
                    prof_deadline: None,
                    prof_interval: Duration::ZERO,
                    posix_timers: BTreeMap::new(),
                    shutdown: false,
                    worker_started: false,
                }),
                Condvar::new(),
            )),
            signals,
            futex,
            event_bus,
            kicker: Arc::new(Mutex::new(None)),
        })
    }

    /// Install a host vCPU kicker callback invoked whenever a timer queues a signal.
    pub fn set_kicker(&self, kick: KickCallback) {
        *self.kicker.lock().unwrap() = Some(kick);
    }

    /// Trigger the installed vCPU kicker immediately (e.g. for an already-expired `TIMER_ABSTIME`).
    pub fn kick_now(&self) {
        self.futex.notify_signals();
        self.event_bus.notify();
        if let Some(ref k) = *self.kicker.lock().unwrap() {
            k();
        }
    }

    fn ensure_worker_spawned(&self) {
        let spawn_worker = {
            let (lock, cvar) = &*self.inner;
            let mut st = lock.lock().unwrap();
            let has_any = st.deadline.is_some()
                || st.cpu_soft_deadline.is_some()
                || st.cpu_hard_deadline.is_some()
                || st.virt_deadline.is_some()
                || st.prof_deadline.is_some()
                || !st.posix_timers.is_empty();
            let need_spawn = has_any && !st.worker_started && !st.shutdown;
            if need_spawn {
                st.worker_started = true;
            }
            cvar.notify_all();
            need_spawn
        };
        if !spawn_worker {
            return;
        }
        let inner = Arc::clone(&self.inner);
        let signals = Arc::clone(&self.signals);
        let futex = Arc::clone(&self.futex);
        let event_bus = Arc::clone(&self.event_bus);
        let kicker = Arc::clone(&self.kicker);
        let _ = std::thread::Builder::new()
            .name("hypercage-alarm".to_string())
            .spawn(move || {
                let (lock, cvar) = &*inner;
                let mut st = lock.lock().unwrap();
                loop {
                    if st.shutdown {
                        break;
                    }
                    let posix_min = st.posix_timers.values().map(|t| t.deadline).min();
                    let next_dl = [
                        st.deadline,
                        st.cpu_soft_deadline,
                        st.cpu_hard_deadline,
                        st.virt_deadline,
                        st.prof_deadline,
                        posix_min,
                    ]
                    .into_iter()
                    .flatten()
                    .min();
                    let Some(dl) = next_dl else {
                        st = cvar.wait(st).unwrap();
                        continue;
                    };
                    let now = Instant::now();
                    if now >= dl {
                        let mut to_send: Vec<PendingSignal> = Vec::new();
                        if st.deadline.is_some_and(|d| now >= d) {
                            if !st.interval.is_zero() {
                                st.deadline = Some(now + st.interval);
                            } else {
                                st.deadline = None;
                            }
                            to_send.push(PendingSignal {
                                signum: SIGALRM,
                                si_code: 0x80, // SI_KERNEL
                                si_pid: 0,
                                si_uid: 0,
                                si_value: None,
                                si_sigsys: None,
                            });
                        }
                        if st.virt_deadline.is_some_and(|d| now >= d) {
                            if !st.virt_interval.is_zero() {
                                let step = st.virt_interval.max(Duration::from_millis(1));
                                st.virt_deadline = Some(now + step);
                            } else {
                                st.virt_deadline = None;
                            }
                            to_send.push(PendingSignal {
                                signum: SIGVTALRM,
                                si_code: 0x80,
                                si_pid: 0,
                                si_uid: 0,
                                si_value: None,
                                si_sigsys: None,
                            });
                        }
                        if st.prof_deadline.is_some_and(|d| now >= d) {
                            if !st.prof_interval.is_zero() {
                                let step = st.prof_interval.max(Duration::from_millis(1));
                                st.prof_deadline = Some(now + step);
                            } else {
                                st.prof_deadline = None;
                            }
                            to_send.push(PendingSignal {
                                signum: SIGPROF,
                                si_code: 0x80,
                                si_pid: 0,
                                si_uid: 0,
                                si_value: None,
                                si_sigsys: None,
                            });
                        }
                        if st.cpu_hard_deadline.is_some_and(|d| now >= d) {
                            st.cpu_hard_deadline = None;
                            st.cpu_soft_deadline = None;
                            to_send.push(PendingSignal {
                                signum: SIGKILL,
                                si_code: 0x80,
                                si_pid: 0,
                                si_uid: 0,
                                si_value: None,
                                si_sigsys: None,
                            });
                        } else if st.cpu_soft_deadline.is_some_and(|d| now >= d) {
                            st.cpu_soft_deadline = Some(now + Duration::from_secs(1));
                            to_send.push(PendingSignal {
                                signum: SIGXCPU,
                                si_code: 0x80,
                                si_pid: 0,
                                si_uid: 0,
                                si_value: None,
                                si_sigsys: None,
                            });
                        }
                        let mut expired_posix: Vec<i32> = Vec::new();
                        for (&tid, pt) in st.posix_timers.iter_mut() {
                            if now >= pt.deadline {
                                if let Some((ref mut target_cpu_ns, ref read_cpu)) = pt.cpu_clock {
                                    if let Some(cur_cpu_ns) = read_cpu() {
                                        if cur_cpu_ns < *target_cpu_ns {
                                            let deficit = (*target_cpu_ns - cur_cpu_ns)
                                                .clamp(200_000, 5_000_000) as u64;
                                            pt.deadline = now + Duration::from_nanos(deficit);
                                            continue;
                                        }
                                        if !pt.interval.is_zero() {
                                            *target_cpu_ns = cur_cpu_ns
                                                .saturating_add(pt.interval.as_nanos());
                                        }
                                    }
                                }
                                to_send.push(PendingSignal {
                                    signum: pt.signum,
                                    si_code: SI_TIMER,
                                    si_pid: 0,
                                    si_uid: 0,
                                    si_value: Some(pt.sigev_value),
                                    si_sigsys: None,
                                });
                                if !pt.interval.is_zero() {
                                    let late = now.saturating_duration_since(pt.deadline);
                                    let interval_ns = pt.interval.as_nanos().max(1);
                                    let extra = (late.as_nanos() / interval_ns)
                                        .min(i32::MAX as u128) as i32;
                                    if extra > 0 && pt.cpu_clock.is_none() {
                                        let cur = pt.overrun.load(Ordering::Acquire);
                                        pt.overrun.store(cur.saturating_add(extra), Ordering::Release);
                                    }
                                    let step = pt.interval.max(Duration::from_millis(1));
                                    pt.deadline = now + step;
                                } else {
                                    expired_posix.push(tid);
                                }
                            }
                        }
                        for tid in expired_posix {
                            st.posix_timers.remove(&tid);
                        }
                        if to_send.is_empty() {
                            continue;
                        }
                        drop(st);
                        for sig in to_send {
                            signals.queue_to_process(sig);
                        }
                        futex.notify_signals();
                        event_bus.notify();
                        if let Some(ref k) = *kicker.lock().unwrap() {
                            k();
                        }
                        st = lock.lock().unwrap();
                        continue;
                    }
                    let wait_dur = dl.saturating_duration_since(now);
                    let (g, _) = cvar.wait_timeout(st, wait_dur).unwrap();
                    st = g;
                }
            });
    }

    /// Arm or clear `RLIMIT_CPU` soft (`SIGXCPU`) and hard (`SIGKILL`) timers.
    pub fn set_cpu_limit(&self, cur_secs: u64, max_secs: u64) {
        let now = Instant::now();
        {
            let (lock, cvar) = &*self.inner;
            let mut st = lock.lock().unwrap();
            let soft_dur = if cur_secs == u64::MAX {
                None
            } else if cur_secs == 0 {
                Some(Duration::from_millis(50))
            } else {
                Some(Duration::from_secs(cur_secs))
            };
            st.cpu_soft_deadline = soft_dur.map(|d| now + d);
            st.cpu_hard_deadline = if max_secs == u64::MAX {
                None
            } else {
                let mut hard_dur = if max_secs == 0 {
                    Duration::from_millis(50)
                } else {
                    Duration::from_secs(max_secs)
                };
                if let Some(sd) = soft_dur {
                    if max_secs > cur_secs {
                        hard_dur = hard_dur.max(sd + Duration::from_secs(1));
                    }
                }
                Some(now + hard_dur)
            };
            cvar.notify_all();
        }
        self.ensure_worker_spawned();
    }

    /// Query current `ITIMER_REAL` `(remaining, interval)`.
    pub fn get_real(&self) -> (Duration, Duration) {
        let now = Instant::now();
        let (lock, _) = &*self.inner;
        let st = lock.lock().unwrap();
        let rem = st
            .deadline
            .map(|dl| dl.saturating_duration_since(now))
            .unwrap_or(Duration::ZERO);
        (rem, st.interval)
    }

    /// Query current `ITIMER_VIRTUAL` / `ITIMER_PROF` `(remaining, interval)`.
    pub fn get_soft_timer(&self, is_prof: bool) -> (Duration, Duration) {
        let now = Instant::now();
        let (lock, _) = &*self.inner;
        let st = lock.lock().unwrap();
        let (dl, intv) = if is_prof {
            (st.prof_deadline, st.prof_interval)
        } else {
            (st.virt_deadline, st.virt_interval)
        };
        let rem = dl
            .map(|d| d.saturating_duration_since(now))
            .unwrap_or(Duration::ZERO);
        (rem, intv)
    }

    pub fn set_soft_timer(
        &self,
        is_prof: bool,
        value: Duration,
        interval: Duration,
    ) -> (Duration, Duration) {
        let now = Instant::now();
        let prev = {
            let (lock, cvar) = &*self.inner;
            let mut st_guard = lock.lock().unwrap();
            let st = &mut *st_guard;
            let (dl, intv) = if is_prof {
                (&mut st.prof_deadline, &mut st.prof_interval)
            } else {
                (&mut st.virt_deadline, &mut st.virt_interval)
            };
            let prev_rem = dl
                .map(|d| d.saturating_duration_since(now))
                .unwrap_or(Duration::ZERO);
            let prev_int = *intv;
            if value.is_zero() {
                *dl = None;
                *intv = Duration::ZERO;
            } else {
                *dl = Some(now + value);
                *intv = interval;
            }
            cvar.notify_all();
            (prev_rem, prev_int)
        };
        self.ensure_worker_spawned();
        prev
    }

    /// Arm or cancel a POSIX interval timer (`timer_settime`) for signal delivery.
    #[allow(clippy::too_many_arguments)]
    pub fn set_posix_timer(
        &self,
        timer_id: i32,
        delay: Option<Duration>,
        interval: Duration,
        signum: u32,
        sigev_value: u64,
        overrun: Arc<AtomicI32>,
        cpu_clock: Option<(u128, CpuClockReader)>,
    ) {
        {
            let (lock, cvar) = &*self.inner;
            let mut st = lock.lock().unwrap();
            if let Some(d) = delay {
                st.posix_timers.insert(
                    timer_id,
                    ArmedPosixTimer {
                        deadline: Instant::now() + d,
                        interval,
                        signum,
                        sigev_value,
                        overrun,
                        cpu_clock,
                    },
                );
            } else {
                st.posix_timers.remove(&timer_id);
            }
            cvar.notify_all();
        }
        self.ensure_worker_spawned();
    }

    pub fn cancel_posix_timer(&self, timer_id: i32) {
        let (lock, cvar) = &*self.inner;
        let mut st = lock.lock().unwrap();
        st.posix_timers.remove(&timer_id);
        cvar.notify_all();
    }

    /// Schedule or cancel an `ITIMER_REAL` / `alarm()` timer, returning `(prev_remaining, prev_interval)`.
    pub fn set_real(&self, delay: Option<Duration>, interval: Duration) -> (Duration, Duration) {
        let now = Instant::now();
        let (prev_rem, prev_int) = {
            let (lock, cvar) = &*self.inner;
            let mut st = lock.lock().unwrap();
            let rem = st
                .deadline
                .map(|dl| dl.saturating_duration_since(now))
                .unwrap_or(Duration::ZERO);
            let old_int = st.interval;
            st.deadline = delay.filter(|d| !d.is_zero()).map(|d| now + d);
            st.interval = if st.deadline.is_some() {
                interval
            } else {
                Duration::ZERO
            };
            cvar.notify_all();
            (rem, old_int)
        };
        self.ensure_worker_spawned();
        (prev_rem, prev_int)
    }

    pub fn shutdown(&self) {
        let (lock, cvar) = &*self.inner;
        let mut st = lock.lock().unwrap();
        st.shutdown = true;
        st.deadline = None;
        st.cpu_soft_deadline = None;
        st.cpu_hard_deadline = None;
        st.virt_deadline = None;
        st.prof_deadline = None;
        st.posix_timers.clear();
        cvar.notify_all();
    }
}

impl Drop for AlarmTimer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod aarch64_fault_signal_tests {
    use super::*;
    use hypercage_abi::memory::{MemoryError, PagePerms};

    struct TestMem(Vec<u8>);

    impl GuestMemory for TestMem {
        fn ram_size(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
            let s = addr as usize;
            let e = s.checked_add(buf.len()).ok_or(MemoryError::OutOfBounds { addr, len: buf.len() })?;
            if e > self.0.len() {
                return Err(MemoryError::OutOfBounds { addr, len: buf.len() });
            }
            buf.copy_from_slice(&self.0[s..e]);
            Ok(())
        }
        fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
            let s = addr as usize;
            let e = s.checked_add(data.len()).ok_or(MemoryError::OutOfBounds { addr, len: data.len() })?;
            if e > self.0.len() {
                return Err(MemoryError::OutOfBounds { addr, len: data.len() });
            }
            self.0[s..e].copy_from_slice(data);
            Ok(())
        }
        fn map_pages(&mut self, _addr: u64, _len: u64, _perms: PagePerms) -> Result<(), MemoryError> {
            Ok(())
        }
        fn unmap_pages(&mut self, _addr: u64, _len: u64) -> Result<(), MemoryError> {
            Ok(())
        }
        fn set_fs_base(&mut self, _base: u64) -> Result<(), MemoryError> {
            Ok(())
        }
        fn fs_base(&self) -> u64 {
            0
        }
    }

    #[test]
    fn fatal_aarch64_fault_vectors_map_to_terminating_signals() {
        assert_eq!(aarch64_fault_vector_to_signal(0x24), Some(SIGSEGV));
        assert_eq!(aarch64_fault_vector_to_signal(0x25), Some(SIGSEGV));
        assert_eq!(aarch64_fault_vector_to_signal(0x20), Some(SIGSEGV));
        assert_eq!(aarch64_fault_vector_to_signal(0x22), Some(SIGBUS));
        assert_eq!(aarch64_fault_vector_to_signal(0x26), Some(SIGBUS));
        assert_eq!(aarch64_fault_vector_to_signal(0x00), Some(SIGILL));
        assert_eq!(aarch64_fault_vector_to_signal(0x0E), Some(SIGILL));
        assert_eq!(aarch64_fault_vector_to_signal(0x2C), Some(SIGFPE));
        assert_eq!(aarch64_fault_vector_to_signal(0x3C), Some(SIGTRAP));

        let signals = SignalState::new(1000, EventBus::new());
        let mut mem = TestMem(vec![0u8; 64 * 1024]);
        let regs = Aarch64Regs::default();

        // Fatal DataAbort (write to PROT_READ page, DFSC=0x0F permission fault) -> Terminate(128 + SIGSEGV)
        let delivery = signals
            .try_deliver_fault_aarch64(&mut mem, 0x24, 0x4000, 0x0F, 0, &regs, 0, (0, 0, SS_DISABLE))
            .unwrap();
        assert_eq!(delivery, Some(SignalDelivery::Terminate(128 + SIGSEGV as i32)));

        // Computing wstatus from term_sig = code - 128 yields WIFSIGNALED && WTERMSIG == SIGSEGV,
        // never WIFEXITED(139)!
        let term_sig = match delivery {
            Some(SignalDelivery::Terminate(code)) if code > 128 => code - 128,
            other => panic!("unexpected delivery: {other:?}"),
        };
        let wstatus = term_sig & 0x7F;
        assert_ne!(wstatus & 0x7F, 0);
        assert_ne!(wstatus & 0x7F, 0x7F);
        assert_eq!(wstatus & 0x7F, SIGSEGV as i32);
    }
}
