#![forbid(unsafe_code)]

//! Cross-platform non-blocking reactor (`UringReactor`) managing `POLL_ADD`,
//! `POLL_REMOVE`, `TIMEOUT`, and `TIMEOUT_REMOVE` over `sys::OsReactor`
//! (`epoll` on Linux, `kqueue` on macOS).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::backend::UringBackend;
use crate::errno::{ECANCELED, ENOENT, ETIME};
use crate::sys::{OsReactor, ReactorEvent};
use crate::uapi::{IoUringCqe, IORING_CQE_F_MORE};

pub type CqeSink = Arc<dyn Fn(IoUringCqe, bool) + Send + Sync>;

struct PendingPoll {
    token: u64,
    user_data: u64,
    fd: i32,
    os_fd: Option<i32>,
    mask: u32,
    multishot: bool,
    cqe_skip_success: bool,
}

struct PendingTimeout {
    user_data: u64,
    deadline: Instant,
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
                    // 1. Check virtual polls and compute earliest timeout deadline.
                    let mut virtual_ready = Vec::new();
                    let mut expired_timeouts = Vec::new();
                    let wait_ms = {
                        let mut st = state.lock().unwrap();
                        let now = Instant::now();

                        // Fire expired timers.
                        let mut i = 0;
                        while i < st.timeouts.len() {
                            if st.timeouts[i].deadline <= now {
                                let t = st.timeouts.swap_remove(i);
                                expired_timeouts.push(t);
                            } else {
                                i += 1;
                            }
                        }

                        // Collect virtual polls to check without holding the lock across backend.
                        let virt_list: Vec<(u64, i32, u32)> = st
                            .polls
                            .values()
                            .filter(|p| p.os_fd.is_none())
                            .map(|p| (p.token, p.fd, p.mask))
                            .collect();

                        let mut min_wait_ms: i32 = -1;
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
                        drop(st);

                        for (tok, fd, mask) in virt_list {
                            match backend.check_virtual_poll(fd, mask) {
                                Ok(ready) if ready != 0 => virtual_ready.push((tok, Ok(ready))),
                                Ok(_) => {}
                                Err(e) => virtual_ready.push((tok, Err(e))),
                            }
                        }
                        min_wait_ms
                    };

                    for t in expired_timeouts {
                        let res = if t.etime_success { 0 } else { -ETIME };
                        if !(t.cqe_skip_success && res >= 0) {
                            (sink)(IoUringCqe::new(t.user_data, res, 0), true);
                        } else {
                            (sink)(IoUringCqe::new(t.user_data, res, u32::MAX), true);
                        }
                    }

                    if !virtual_ready.is_empty() {
                        let mut to_emit = Vec::new();
                        {
                            let mut st = state.lock().unwrap();
                            for (tok, res) in virtual_ready {
                                if let Some(p) = st.polls.get(&tok) {
                                    let multishot = p.multishot;
                                    let ud = p.user_data;
                                    let skip = p.cqe_skip_success;
                                    let (cqe_res, cqe_flags, done) = match res {
                                        Ok(mask) => {
                                            if multishot {
                                                (mask as i32, IORING_CQE_F_MORE, false)
                                            } else {
                                                (mask as i32, 0, true)
                                            }
                                        }
                                        Err(e) => (-e, 0, true),
                                    };
                                    if done {
                                        st.polls.remove(&tok);
                                    }
                                    to_emit.push((ud, cqe_res, cqe_flags, done, skip));
                                }
                            }
                        }
                        for (ud, res, flags, done, skip) in to_emit {
                            if !(skip && res >= 0) {
                                (sink)(IoUringCqe::new(ud, res, flags), done);
                            } else if done {
                                (sink)(IoUringCqe::new(ud, res, u32::MAX), true);
                            }
                        }
                        continue;
                    }

                    // 2. Block in real OS `epoll_wait` / `kevent` until FD ready, timer due, or wake().
                    events.clear();
                    let _ = os.wait(&mut events, wait_ms);
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }

                    if !events.is_empty() {
                        let mut to_emit = Vec::new();
                        {
                            let mut st = state.lock().unwrap();
                            for ev in &events {
                                if let Some(p) = st.polls.get(&ev.token) {
                                    let multishot = p.multishot;
                                    let ud = p.user_data;
                                    let os_fd = p.os_fd;
                                    let skip = p.cqe_skip_success;
                                    let cqe_flags = if multishot { IORING_CQE_F_MORE } else { 0 };
                                    if !multishot {
                                        st.polls.remove(&ev.token);
                                        if let Some(raw) = os_fd {
                                            let _ = os.deregister_fd(raw);
                                        }
                                    }
                                    to_emit.push((ud, ev.events as i32, cqe_flags, !multishot, skip));
                                }
                            }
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
        cqe_skip_success: bool,
    ) -> Result<(), i32> {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        self.os.register_fd(os_fd, mask, token)?;
        {
            let mut st = self.state.lock().unwrap();
            st.polls.insert(
                token,
                PendingPoll {
                    token,
                    user_data,
                    fd,
                    os_fd: Some(os_fd),
                    mask,
                    multishot,
                    cqe_skip_success,
                },
            );
        }
        self.os.wake();
        Ok(())
    }

    /// Register a virtual FD poll (e.g. `VirtSocketRouter` socket).
    pub fn add_virtual_poll(
        &self,
        user_data: u64,
        fd: i32,
        mask: u32,
        multishot: bool,
        cqe_skip_success: bool,
    ) {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        {
            let mut st = self.state.lock().unwrap();
            st.polls.insert(
                token,
                PendingPoll {
                    token,
                    user_data,
                    fd,
                    os_fd: None,
                    mask,
                    multishot,
                    cqe_skip_success,
                },
            );
        }
        self.os.wake();
    }

    /// Cancel a pending `POLL_ADD` matching `target_user_data` (`IORING_OP_POLL_REMOVE`).
    pub fn remove_poll(&self, target_user_data: u64) -> Result<(), i32> {
        let removed = {
            let mut st = self.state.lock().unwrap();
            let tok = st
                .polls
                .values()
                .find(|p| p.user_data == target_user_data)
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

    /// Register an `IORING_OP_TIMEOUT` timer (with optional CQE completion count `wait_count`).
    pub fn add_timeout(
        &self,
        user_data: u64,
        duration: Duration,
        wait_count: u64,
        etime_success: bool,
        cqe_skip_success: bool,
    ) {
        let deadline = Instant::now() + duration;
        {
            let mut st = self.state.lock().unwrap();
            let target_completed = if wait_count > 0 {
                Some(st.completed_count.saturating_add(wait_count))
            } else {
                None
            };
            st.timeouts.push(PendingTimeout {
                user_data,
                deadline,
                target_completed,
                etime_success,
                cqe_skip_success,
            });
        }
        self.os.wake();
    }

    /// Cancel (or update) a pending `IORING_OP_TIMEOUT` matching `target_user_data`.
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
        }
        self.os.wake();
        Ok(())
    }

    /// Cancel pending polls and/or timeouts matching `IORING_OP_ASYNC_CANCEL` criteria.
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
            if !(t.cqe_skip_success && true) {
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
    }
}

impl Drop for UringReactor {
    fn drop(&mut self) {
        self.shutdown();
    }
}
