#![forbid(unsafe_code)]

//! Cross-platform non-blocking reactor (`UringReactor`) managing `POLL_ADD`,
//! `POLL_REMOVE` / `POLL_UPDATE`, `TIMEOUT` (one-shot & multishot), `TIMEOUT_REMOVE`,
//! and cancelable async readiness waiters (`ACCEPT`/`RECV`) over `sys::OsReactor`
//! (`epoll` on Linux, `kqueue` on macOS).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::backend::UringBackend;
use crate::errno::{ECANCELED, ENOENT, ENOMEM, ETIME};
use crate::sys::{OsReactor, ReactorEvent};
use crate::uapi::{
    IoUringCqe, IORING_CQE_F_MORE, MAX_PENDING_POLLS, MAX_PENDING_TIMEOUTS, POLLNVAL,
};

pub type CqeSink = Arc<dyn Fn(IoUringCqe, bool) + Send + Sync>;

struct PendingPoll {
    token: u64,
    user_data: u64,
    fd: i32,
    os_fd: Option<i32>,
    mask: u32,
    multishot: bool,
    level_triggered: bool,
    last_ready: u32,
    cqe_skip_success: bool,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
}

struct PendingTimeout {
    user_data: u64,
    deadline: Instant,
    interval: Duration,
    multishot: bool,
    remaining_shots: Option<u64>,
    target_completed: Option<u64>,
    etime_success: bool,
    cqe_skip_success: bool,
}

struct ReactorState {
    polls: HashMap<u64, PendingPoll>,
    timeouts: Vec<PendingTimeout>,
    completed_count: u64,
}

/// Background non-blocking reactor wrapping `OsReactor` (`epoll` / `kqueue`).
pub struct UringReactor {
    os: Arc<OsReactor>,
    state: Arc<Mutex<ReactorState>>,
    next_token: AtomicU64,
    shutdown: Arc<AtomicBool>,
    handle: Mutex<Option<JoinHandle<()>>>,
    sink: CqeSink,
    backend: Arc<dyn UringBackend>,
}

impl UringReactor {
    pub fn new(backend: Arc<dyn UringBackend>, sink: CqeSink) -> Result<Self, i32> {
        let os = Arc::new(OsReactor::new()?);
        let state = Arc::new(Mutex::new(ReactorState {
            polls: HashMap::new(),
            timeouts: Vec::new(),
            completed_count: 0,
        }));
        let shutdown = Arc::new(AtomicBool::new(false));
        let reactor = Self {
            os,
            state,
            next_token: AtomicU64::new(1),
            shutdown,
            handle: Mutex::new(None),
            sink,
            backend,
        };
        reactor.start_thread();
        Ok(reactor)
    }

    fn start_thread(&self) {
        let mut h = self.handle.lock().unwrap();
        if h.is_some() {
            return;
        }
        let os = Arc::clone(&self.os);
        let state = Arc::clone(&self.state);
        let shutdown = Arc::clone(&self.shutdown);
        let sink = Arc::clone(&self.sink);
        let backend = Arc::clone(&self.backend);

        let join = thread::Builder::new()
            .name("hc-uring-reactor".to_string())
            .spawn(move || {
                let mut events = Vec::<ReactorEvent>::with_capacity(64);
                while !shutdown.load(Ordering::Acquire) {
                    // 1. Check virtual polls and fire expired timeouts.
                    let mut expired_timeouts: Vec<(u64, i32, u32, bool, bool)> = Vec::new();
                    let virt_list: Vec<(u64, i32, u32)>;
                    let mut min_wait_ms: i32 = -1;
                    {
                        let mut st = state.lock().unwrap();
                        let now = Instant::now();

                        // Fire expired timers (supporting both one-shot and multishot).
                        let mut i = 0;
                        while i < st.timeouts.len() {
                            if st.timeouts[i].deadline <= now {
                                if st.timeouts[i].multishot {
                                    let t = &mut st.timeouts[i];
                                    let res = if t.etime_success { 0 } else { -ETIME };
                                    let is_final = match t.remaining_shots {
                                        Some(rem) if rem <= 1 => true,
                                        Some(rem) => {
                                            t.remaining_shots = Some(rem - 1);
                                            false
                                        }
                                        None => false,
                                    };
                                    let ud = t.user_data;
                                    let skip = t.cqe_skip_success;
                                    if is_final {
                                        st.timeouts.swap_remove(i);
                                        expired_timeouts.push((ud, res, 0, true, skip));
                                        continue;
                                    } else {
                                        let step = t.interval.max(Duration::from_millis(1));
                                        t.deadline = now + step;
                                        expired_timeouts.push((
                                            ud,
                                            res,
                                            IORING_CQE_F_MORE,
                                            false,
                                            skip,
                                        ));
                                    }
                                } else {
                                    let t = st.timeouts.swap_remove(i);
                                    let res = if t.etime_success { 0 } else { -ETIME };
                                    expired_timeouts.push((
                                        t.user_data,
                                        res,
                                        0,
                                        true,
                                        t.cqe_skip_success,
                                    ));
                                    continue;
                                }
                            }
                            i += 1;
                        }

                        // Collect virtual polls to check without holding the lock across backend.
                        virt_list = st
                            .polls
                            .values()
                            .filter(|p| p.os_fd.is_none())
                            .map(|p| (p.token, p.fd, p.mask))
                            .collect();

                        for t in &st.timeouts {
                            let rem = t.deadline.saturating_duration_since(now);
                            let ms = rem.as_millis().clamp(1, i32::MAX as u128) as i32;
                            min_wait_ms = if min_wait_ms < 0 {
                                ms
                            } else {
                                min_wait_ms.min(ms)
                            };
                        }
                        if !virt_list.is_empty() {
                            min_wait_ms = if min_wait_ms < 0 { 2 } else { min_wait_ms.min(2) };
                        }
                    }

                    for (ud, res, flags, done, skip) in expired_timeouts {
                        if !(skip && res >= 0) {
                            (sink)(IoUringCqe::new(ud, res, flags), done);
                        } else if done {
                            (sink)(IoUringCqe::new(ud, res, u32::MAX), true);
                        }
                    }

                    if !virt_list.is_empty() {
                        let mut checks = Vec::with_capacity(virt_list.len());
                        for (tok, fd, mask) in virt_list {
                            checks.push((tok, backend.check_virtual_poll(fd, mask)));
                        }
                        let mut to_emit = Vec::new();
                        let mut ready_callbacks: Vec<Box<dyn FnOnce() + Send>> = Vec::new();
                        {
                            let mut st = state.lock().unwrap();
                            for (tok, res) in checks {
                                let Some(p) = st.polls.get_mut(&tok) else {
                                    continue;
                                };
                                if p.on_ready.is_some() {
                                    let triggered = match res {
                                        Ok(mask) => mask != 0,
                                        Err(_) => true,
                                    };
                                    if triggered {
                                        if let Some(mut removed) = st.polls.remove(&tok) {
                                            if let Some(cb) = removed.on_ready.take() {
                                                ready_callbacks.push(cb);
                                            }
                                        }
                                    }
                                    continue;
                                }
                                let multishot = p.multishot;
                                let level = p.level_triggered;
                                let ud = p.user_data;
                                let skip = p.cqe_skip_success;
                                match res {
                                    Ok(mask) => {
                                        if mask == 0 {
                                            p.last_ready = 0;
                                        } else if multishot {
                                            if (mask & POLLNVAL) != 0 {
                                                st.polls.remove(&tok);
                                                to_emit.push((ud, mask as i32, 0, true, skip));
                                            } else {
                                                let rising = (mask & !p.last_ready) != 0;
                                                p.last_ready = mask;
                                                if level || rising {
                                                    to_emit.push((
                                                        ud,
                                                        mask as i32,
                                                        IORING_CQE_F_MORE,
                                                        false,
                                                        skip,
                                                    ));
                                                }
                                            }
                                        } else {
                                            st.polls.remove(&tok);
                                            to_emit.push((ud, mask as i32, 0, true, skip));
                                        }
                                    }
                                    Err(e) => {
                                        st.polls.remove(&tok);
                                        to_emit.push((ud, -e, 0, true, skip));
                                    }
                                }
                            }
                        }
                        for cb in ready_callbacks {
                            cb();
                        }
                        for (ud, res, flags, done, skip) in to_emit {
                            if !(skip && res >= 0) {
                                (sink)(IoUringCqe::new(ud, res, flags), done);
                            } else if done {
                                (sink)(IoUringCqe::new(ud, res, u32::MAX), true);
                            }
                        }
                    }

                    // 2. Block in real OS `epoll_wait` / `kevent` until FD ready, timer due, or wake().
                    events.clear();
                    let _ = os.wait(&mut events, min_wait_ms);
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }

                    if !events.is_empty() {
                        let mut to_emit = Vec::new();
                        let mut ready_callbacks: Vec<Box<dyn FnOnce() + Send>> = Vec::new();
                        {
                            let mut st = state.lock().unwrap();
                            for ev in &events {
                                let is_cb = st
                                    .polls
                                    .get(&ev.token)
                                    .is_some_and(|p| p.on_ready.is_some());
                                if is_cb {
                                    if let Some(mut removed) = st.polls.remove(&ev.token) {
                                        if let Some(raw) = removed.os_fd {
                                            let _ = os.deregister_fd(raw);
                                        }
                                        if let Some(cb) = removed.on_ready.take() {
                                            ready_callbacks.push(cb);
                                        }
                                    }
                                    continue;
                                }
                                if let Some(p) = st.polls.get(&ev.token) {
                                    let multishot = p.multishot;
                                    let ud = p.user_data;
                                    let os_fd = p.os_fd;
                                    let skip = p.cqe_skip_success;
                                    let terminal = !multishot || (ev.events & POLLNVAL) != 0;
                                    let cqe_flags = if terminal { 0 } else { IORING_CQE_F_MORE };
                                    if terminal {
                                        st.polls.remove(&ev.token);
                                        if let Some(raw) = os_fd {
                                            let _ = os.deregister_fd(raw);
                                        }
                                    }
                                    to_emit.push((
                                        ud,
                                        ev.events as i32,
                                        cqe_flags,
                                        terminal,
                                        skip,
                                    ));
                                }
                            }
                        }
                        for cb in ready_callbacks {
                            cb();
                        }
                        for (ud, res, flags, done, skip) in to_emit {
                            if !(skip && res >= 0) {
                                (sink)(IoUringCqe::new(ud, res, flags), done);
                            } else if done {
                                (sink)(IoUringCqe::new(ud, res, u32::MAX), true);
                            }
                        }
                    }
                }
            })
            .expect("failed to spawn hypercage-uring reactor thread");
        *h = Some(join);
    }

    /// Register a host OS FD poll on `epoll` / `kqueue`.
    pub fn add_os_poll(
        &self,
        user_data: u64,
        fd: i32,
        os_fd: i32,
        mask: u32,
        multishot: bool,
        level_triggered: bool,
        cqe_skip_success: bool,
    ) -> Result<(), i32> {
        {
            let st = self.state.lock().unwrap();
            if st.polls.len() >= MAX_PENDING_POLLS {
                return Err(ENOMEM);
            }
        }
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let edge_triggered = multishot && !level_triggered;
        self.os.register_fd(os_fd, mask, token, edge_triggered)?;
        {
            let mut st = self.state.lock().unwrap();
            if st.polls.len() >= MAX_PENDING_POLLS {
                drop(st);
                let _ = self.os.deregister_fd(os_fd);
                return Err(ENOMEM);
            }
            st.polls.insert(
                token,
                PendingPoll {
                    token,
                    user_data,
                    fd,
                    os_fd: Some(os_fd),
                    mask,
                    multishot,
                    level_triggered,
                    last_ready: 0,
                    cqe_skip_success,
                    on_ready: None,
                },
            );
        }
        self.os.wake();
        Ok(())
    }

    /// Register a virtual FD poll (e.g. `VirtSocketRouter` socket or pipe).
    pub fn add_virtual_poll(
        &self,
        user_data: u64,
        fd: i32,
        mask: u32,
        multishot: bool,
        level_triggered: bool,
        cqe_skip_success: bool,
    ) -> Result<(), i32> {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        {
            let mut st = self.state.lock().unwrap();
            if st.polls.len() >= MAX_PENDING_POLLS {
                return Err(ENOMEM);
            }
            st.polls.insert(
                token,
                PendingPoll {
                    token,
                    user_data,
                    fd,
                    os_fd: None,
                    mask,
                    multishot,
                    level_triggered,
                    last_ready: 0,
                    cqe_skip_success,
                    on_ready: None,
                },
            );
        }
        self.os.wake();
        Ok(())
    }

    /// Register a cancelable one-shot virtual readiness waiter that invokes `on_ready`
    /// when `fd` satisfies `mask` (or emits `-ECANCELED` if canceled first).
    pub fn add_virtual_waiter(
        &self,
        user_data: u64,
        fd: i32,
        mask: u32,
        on_ready: Box<dyn FnOnce() + Send>,
    ) -> Result<(), i32> {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        {
            let mut st = self.state.lock().unwrap();
            if st.polls.len() >= MAX_PENDING_POLLS {
                return Err(ENOMEM);
            }
            st.polls.insert(
                token,
                PendingPoll {
                    token,
                    user_data,
                    fd,
                    os_fd: None,
                    mask,
                    multishot: false,
                    level_triggered: false,
                    last_ready: 0,
                    cqe_skip_success: false,
                    on_ready: Some(on_ready),
                },
            );
        }
        self.os.wake();
        Ok(())
    }

    /// Register a cancelable one-shot OS FD readiness waiter that invokes `on_ready`
    /// when `os_fd` satisfies `mask` (or emits `-ECANCELED` if canceled first).
    pub fn add_os_waiter(
        &self,
        user_data: u64,
        fd: i32,
        os_fd: i32,
        mask: u32,
        on_ready: Box<dyn FnOnce() + Send>,
    ) -> Result<(), i32> {
        {
            let st = self.state.lock().unwrap();
            if st.polls.len() >= MAX_PENDING_POLLS {
                return Err(ENOMEM);
            }
        }
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        self.os.register_fd(os_fd, mask, token, false)?;
        {
            let mut st = self.state.lock().unwrap();
            if st.polls.len() >= MAX_PENDING_POLLS {
                drop(st);
                let _ = self.os.deregister_fd(os_fd);
                return Err(ENOMEM);
            }
            st.polls.insert(
                token,
                PendingPoll {
                    token,
                    user_data,
                    fd,
                    os_fd: Some(os_fd),
                    mask,
                    multishot: false,
                    level_triggered: false,
                    last_ready: 0,
                    cqe_skip_success: false,
                    on_ready: Some(on_ready),
                },
            );
        }
        self.os.wake();
        Ok(())
    }

    /// Cancel a pending `POLL_ADD` matching `target_user_data` (`IORING_OP_POLL_REMOVE`).
    pub fn remove_poll(&self, target_user_data: u64) -> Result<(), i32> {
        let removed = {
            let mut st = self.state.lock().unwrap();
            let tok = st
                .polls
                .values()
                .find(|p| p.user_data == target_user_data && p.on_ready.is_none())
                .map(|p| p.token);
            match tok {
                Some(t) => st.polls.remove(&t),
                None => None,
            }
        };
        let Some(poll) = removed else {
            return Err(ENOENT);
        };
        if let Some(os_fd) = poll.os_fd {
            let _ = self.os.deregister_fd(os_fd);
        }
        (self.sink)(IoUringCqe::new(poll.user_data, -ECANCELED, 0), true);
        self.os.wake();
        Ok(())
    }

    /// Update an existing `POLL_ADD` (`IORING_POLL_UPDATE_EVENTS` / `IORING_POLL_UPDATE_USER_DATA`).
    pub fn update_poll(
        &self,
        target_user_data: u64,
        new_user_data: Option<u64>,
        new_mask: Option<u32>,
    ) -> Result<(), i32> {
        let os_update = {
            let mut st = self.state.lock().unwrap();
            let Some(p) = st
                .polls
                .values_mut()
                .find(|p| p.user_data == target_user_data && p.on_ready.is_none())
            else {
                return Err(ENOENT);
            };
            if let Some(ud) = new_user_data {
                p.user_data = ud;
            }
            if let Some(m) = new_mask {
                p.mask = m;
                p.last_ready = 0;
            }
            p.os_fd
                .map(|raw| (raw, p.mask, p.token, p.multishot && !p.level_triggered))
        };
        if let Some((raw, mask, token, edge)) = os_update {
            self.os.modify_fd(raw, mask, token, edge)?;
        }
        self.os.wake();
        Ok(())
    }

    /// Register an `IORING_OP_TIMEOUT` timer (one-shot or multishot, with optional CQE count).
    #[allow(clippy::too_many_arguments)]
    pub fn add_timeout(
        &self,
        user_data: u64,
        duration: Duration,
        wait_count: u64,
        multishot: bool,
        etime_success: bool,
        cqe_skip_success: bool,
    ) -> Result<(), i32> {
        let deadline = Instant::now() + duration;
        {
            let mut st = self.state.lock().unwrap();
            if st.timeouts.len() >= MAX_PENDING_TIMEOUTS {
                return Err(ENOMEM);
            }
            let (target_completed, remaining_shots) = if multishot {
                let rem = if wait_count > 0 {
                    Some(wait_count)
                } else {
                    None
                };
                (None, rem)
            } else if wait_count > 0 {
                (Some(st.completed_count.saturating_add(wait_count)), None)
            } else {
                (None, None)
            };
            st.timeouts.push(PendingTimeout {
                user_data,
                deadline,
                interval: duration,
                multishot,
                remaining_shots,
                target_completed,
                etime_success,
                cqe_skip_success,
            });
        }
        self.os.wake();
        Ok(())
    }

    /// Cancel a pending `IORING_OP_TIMEOUT` matching `target_user_data`.
    pub fn remove_timeout(&self, target_user_data: u64) -> Result<(), i32> {
        let removed = {
            let mut st = self.state.lock().unwrap();
            st.timeouts
                .iter()
                .position(|t| t.user_data == target_user_data)
                .map(|pos| st.timeouts.swap_remove(pos))
        };
        let Some(t) = removed else {
            return Err(ENOENT);
        };
        (self.sink)(IoUringCqe::new(t.user_data, -ECANCELED, 0), true);
        self.os.wake();
        Ok(())
    }

    /// Update the deadline of a pending `IORING_OP_TIMEOUT` (`IORING_TIMEOUT_UPDATE`).
    pub fn update_timeout(&self, target_user_data: u64, duration: Duration) -> Result<(), i32> {
        {
            let mut st = self.state.lock().unwrap();
            let Some(t) = st
                .timeouts
                .iter_mut()
                .find(|t| t.user_data == target_user_data)
            else {
                return Err(ENOENT);
            };
            t.deadline = Instant::now() + duration;
            t.interval = duration;
        }
        self.os.wake();
        Ok(())
    }

    /// Cancel pending polls, async waiters (`ACCEPT`/`RECV`), and/or timeouts matching
    /// `IORING_OP_ASYNC_CANCEL` criteria.
    /// Returns the number of canceled requests (`>= 1`), or `Err(ENOENT)` if none matched.
    pub fn async_cancel(
        &self,
        target_user_data: Option<u64>,
        target_fd: Option<i32>,
        cancel_all: bool,
    ) -> Result<usize, i32> {
        let mut canceled_polls = Vec::new();
        let mut canceled_timeouts = Vec::new();
        {
            let mut st = self.state.lock().unwrap();
            let poll_tokens: Vec<u64> = st
                .polls
                .values()
                .filter(|p| {
                    let ud_ok = target_user_data.is_none_or(|u| p.user_data == u);
                    let fd_ok = target_fd.is_none_or(|f| p.fd == f);
                    ud_ok && fd_ok
                })
                .map(|p| p.token)
                .collect();
            for tok in poll_tokens {
                if let Some(p) = st.polls.remove(&tok) {
                    canceled_polls.push(p);
                    if !cancel_all {
                        break;
                    }
                }
            }
            if target_fd.is_none() && (cancel_all || canceled_polls.is_empty()) {
                let mut i = 0;
                while i < st.timeouts.len() {
                    let ud_ok = target_user_data.is_none_or(|u| st.timeouts[i].user_data == u);
                    if ud_ok {
                        canceled_timeouts.push(st.timeouts.swap_remove(i));
                        if !cancel_all {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
        }
        let total = canceled_polls.len() + canceled_timeouts.len();
        if total == 0 {
            return Err(ENOENT);
        }
        for poll in canceled_polls {
            if let Some(os_fd) = poll.os_fd {
                let _ = self.os.deregister_fd(os_fd);
            }
            // Drop any `on_ready` callback without executing it and emit `-ECANCELED`.
            (self.sink)(IoUringCqe::new(poll.user_data, -ECANCELED, 0), true);
        }
        for t in canceled_timeouts {
            (self.sink)(IoUringCqe::new(t.user_data, -ECANCELED, 0), true);
        }
        self.os.wake();
        Ok(total)
    }

    /// Called whenever a non-timeout CQE completes so count-based `IORING_OP_TIMEOUT`s
    /// fire immediately with `res = 0` once their count threshold is satisfied.
    pub fn on_cqe_completed(&self) {
        let mut satisfied = Vec::new();
        {
            let mut st = self.state.lock().unwrap();
            st.completed_count = st.completed_count.saturating_add(1);
            let cur = st.completed_count;
            let mut i = 0;
            while i < st.timeouts.len() {
                if let Some(target) = st.timeouts[i].target_completed {
                    if cur >= target {
                        satisfied.push(st.timeouts.swap_remove(i));
                        continue;
                    }
                }
                i += 1;
            }
        }
        for t in satisfied {
            if !t.cqe_skip_success {
                (self.sink)(IoUringCqe::new(t.user_data, 0, 0), true);
            } else {
                (self.sink)(IoUringCqe::new(t.user_data, 0, u32::MAX), true);
            }
        }
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.os.wake();
        if let Some(h) = self.handle.lock().unwrap().take() {
            let _ = h.join();
        }
        let mut st = self.state.lock().unwrap();
        for (_, p) in st.polls.drain() {
            if let Some(raw) = p.os_fd {
                let _ = self.os.deregister_fd(raw);
            }
        }
        st.timeouts.clear();
    }
}

impl Drop for UringReactor {
    fn drop(&mut self) {
        self.shutdown();
    }
}
