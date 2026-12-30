#![forbid(unsafe_code)]

//! Bounded async disk/blocking I/O worker pool (`UringWorkerPool`) and
//! in-flight request tracker for `IOSQE_IO_DRAIN`.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use crate::uapi::MAX_WORKER_QUEUE_JOBS;

pub const DEFAULT_WORKER_THREADS: usize = 4;

type Job = Box<dyn FnOnce() + Send + 'static>;

/// Tracks in-flight async/reactor operations so `IOSQE_IO_DRAIN` can wait
/// until every previously submitted SQE has posted its CQE.
#[derive(Default)]
pub struct InFlightTracker {
    count: AtomicUsize,
    aborted: AtomicBool,
    lock: Mutex<()>,
    cv: Condvar,
}

impl InFlightTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Increment the in-flight counter before dispatching an async operation.
    pub fn inc(&self) {
        self.count.fetch_add(1, Ordering::AcqRel);
    }

    /// Decrement the in-flight counter after posting a CQE, waking any `DRAIN` waiters.
    pub fn dec(&self) {
        let prev = self.count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            let _g = self.lock.lock().unwrap();
            self.cv.notify_all();
        }
    }

    /// Abort any pending `wait_drained()` callers during engine shutdown so teardown
    /// can never deadlock behind idle polls or timers.
    pub fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        let _g = self.lock.lock().unwrap();
        self.cv.notify_all();
    }

    pub fn current(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    /// Block until all prior in-flight operations have completed (`IOSQE_IO_DRAIN`).
    pub fn wait_drained(&self) {
        if self.count.load(Ordering::Acquire) == 0 || self.aborted.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self.lock.lock().unwrap();
        while self.count.load(Ordering::Acquire) > 0 && !self.aborted.load(Ordering::Acquire) {
            guard = self.cv.wait(guard).unwrap();
        }
    }
}

struct PoolInner {
    queue: Mutex<PoolQueue>,
    cv: Condvar,
}

struct PoolQueue {
    jobs: VecDeque<Job>,
    shutdown: bool,
}

/// Bounded worker thread pool for blocking file I/O (`pread`, `pwrite`, `fsync`,
/// `openat`, `statx`, etc.) executing directly against shared guest memory.
pub struct UringWorkerPool {
    num_threads: usize,
    inner: Arc<PoolInner>,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl UringWorkerPool {
    /// Create a lazy-initialized worker pool with `num_threads` threads (clamped to `1..=64`).
    pub fn new(num_threads: usize) -> Self {
        let num_threads = num_threads.clamp(1, 64);
        let inner = Arc::new(PoolInner {
            queue: Mutex::new(PoolQueue {
                jobs: VecDeque::new(),
                shutdown: false,
            }),
            cv: Condvar::new(),
        });
        Self {
            num_threads,
            inner,
            handles: Mutex::new(Vec::new()),
        }
    }

    fn ensure_started(&self) {
        let mut handles = self.handles.lock().unwrap();
        if !handles.is_empty() {
            return;
        }
        for idx in 0..self.num_threads {
            let inner = Arc::clone(&self.inner);
            let builder = thread::Builder::new().name(format!("hc-uring-w{idx}"));
            let h = builder
                .spawn(move || loop {
                    let job = {
                        let mut q = inner.queue.lock().unwrap();
                        while q.jobs.is_empty() && !q.shutdown {
                            q = inner.cv.wait(q).unwrap();
                        }
                        if q.shutdown && q.jobs.is_empty() {
                            return;
                        }
                        q.jobs.pop_front()
                    };
                    if let Some(f) = job {
                        f();
                    }
                })
                .expect("failed to spawn hypercage-uring worker thread");
            handles.push(h);
        }
    }

    /// Enqueue a blocking I/O job onto the bounded worker pool.
    /// Returns `false` if the pool is shut down or at its `MAX_WORKER_QUEUE_JOBS` cap.
    pub fn try_spawn<F>(&self, job: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        self.ensure_started();
        let mut q = self.inner.queue.lock().unwrap();
        if q.shutdown || q.jobs.len() >= MAX_WORKER_QUEUE_JOBS {
            return false;
        }
        q.jobs.push_back(Box::new(job));
        self.inner.cv.notify_one();
        true
    }

    /// Enqueue a blocking I/O job onto the bounded worker pool (dropping silently on shutdown/cap).
    pub fn spawn<F>(&self, job: F)
    where
        F: FnOnce() + Send + 'static,
    {
        let _ = self.try_spawn(job);
    }

    /// Gracefully drain queued work and join all worker threads.
    pub fn shutdown(&self) {
        {
            let mut q = self.inner.queue.lock().unwrap();
            q.shutdown = true;
            self.inner.cv.notify_all();
        }
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.handles.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for UringWorkerPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}
