//! Pure-safe (`#![forbid(unsafe_code)]`) Linux IPC and event-multiplexing FD objects:
//! `pipe2`, `eventfd2`, `timerfd`, `signalfd4`, `socketpair(AF_UNIX)`, `inotify`, and `epoll`.

use std::any::Any;
use std::collections::{BTreeMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hypercage_abi::errno::{
    self, EAGAIN, EBADF, EBUSY, EEXIST, EINTR, EINVAL, ENOENT, ENOTCONN, EOPNOTSUPP, EPERM, EPIPE,
};
use hypercage_abi::HostFileLockBackend;
use hypercage_abi::structs::{LinuxItimerspec, LinuxSignalfdSiginfo, LinuxTimespec};
use hypercage_abi::syscall::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_REALTIME, EPOLLERR, EPOLLET, EPOLLEXCLUSIVE, EPOLLHUP,
    EPOLLIN, EPOLLONESHOT, EPOLLOUT, EPOLLRDHUP, IN_CREATE, IN_DELETE, IN_IGNORED, IN_MASK_ADD,
    IN_MASK_CREATE, IN_MOVED_FROM, IN_MOVED_TO, IN_ONESHOT, IN_Q_OVERFLOW, POLLERR, POLLHUP,
    POLLIN, POLLOUT, POLLRDHUP, TFD_TIMER_ABSTIME,
};

use crate::sync::{EventBus, SignalState};

const PIPE_CAPACITY: usize = 65_536;
const UNIX_SOCK_CAPACITY: usize = 65_536;

static NEXT_IPC_INO: AtomicU64 = AtomicU64::new(50_000);

fn alloc_ipc_ino() -> u64 {
    NEXT_IPC_INO.fetch_add(1, Ordering::Relaxed)
}

// ============================================================================
// 1. Pipe (`pipe` / `pipe2`)
//    Backed by a real OS `UnixStream::pair()` so pipes work transparently across
//    `fork()` + `execve()` shell pipelines (e.g. `echo ... | cat`) AND multi-threaded
//    `poll`/`epoll`/`FIONREAD`, with automatic in-memory fallback when host
//    `socketpair` is blocked by an already-installed `DenyNetwork` seccomp filter.
// ============================================================================

struct PipeState {
    buf: VecDeque<u8>,
    capacity: usize,
    readers: usize,
    writers: usize,
    seq: u64,
}

pub struct PipeCore {
    ino: u64,
    state: Mutex<PipeState>,
    cvar: Condvar,
    bus: Arc<EventBus>,
}

struct OsPipeReader {
    ino: u64,
    pipe_size: Arc<AtomicU64>,
    cross_process: Arc<AtomicBool>,
    queued: Arc<AtomicU64>,
    stream: UnixStream,
    peek_buf: Mutex<VecDeque<u8>>,
    eof: AtomicBool,
    seq: Arc<AtomicU64>,
    bus: Arc<EventBus>,
}

impl OsPipeReader {
    fn probe_into_peek(&self) -> (usize, bool, u64) {
        let mut q = self.peek_buf.lock().unwrap();
        if q.len() < 4096 && !self.eof.load(Ordering::Acquire) {
            let mut tmp = [0u8; 4096];
            match (&self.stream).read(&mut tmp) {
                Ok(0) => {
                    self.eof.store(true, Ordering::Release);
                    self.seq.fetch_add(1, Ordering::Release);
                }
                Ok(n) => {
                    q.extend(&tmp[..n]);
                    self.seq.fetch_add(1, Ordering::Release);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(_) => {
                    self.eof.store(true, Ordering::Release);
                    self.seq.fetch_add(1, Ordering::Release);
                }
            }
        }
        (
            q.len(),
            self.eof.load(Ordering::Acquire),
            self.seq.load(Ordering::Acquire),
        )
    }
}

impl Drop for OsPipeReader {
    fn drop(&mut self) {
        self.bus.notify();
    }
}

struct OsPipeWriter {
    ino: u64,
    pipe_size: Arc<AtomicU64>,
    cross_process: Arc<AtomicBool>,
    queued: Arc<AtomicU64>,
    seq: Arc<AtomicU64>,
    stream: UnixStream,
    bus: Arc<EventBus>,
}

impl Drop for OsPipeWriter {
    fn drop(&mut self) {
        self.bus.notify();
    }
}

enum PipeReaderKind {
    Os(Arc<OsPipeReader>),
    InMem(Arc<PipeCore>),
}

enum PipeWriterKind {
    Os(Arc<OsPipeWriter>),
    InMem(Arc<PipeCore>),
}

/// Read end of a pipe (reference-counted across `dup` and OS-shared across `fork`).
pub struct PipeReader {
    kind: PipeReaderKind,
}

/// Write end of a pipe (reference-counted across `dup` and OS-shared across `fork`).
pub struct PipeWriter {
    kind: PipeWriterKind,
}

pub fn create_pipe_pair(bus: Arc<EventBus>) -> (PipeReader, PipeWriter) {
    let ino = alloc_ipc_ino();
    let pipe_size = Arc::new(AtomicU64::new(PIPE_CAPACITY as u64));
    let cross_process = Arc::new(AtomicBool::new(false));
    let queued = Arc::new(AtomicU64::new(0));
    let seq = Arc::new(AtomicU64::new(0));
    if let Ok((r_sock, w_sock)) = UnixStream::pair() {
        if r_sock.set_nonblocking(true).is_ok() && w_sock.set_nonblocking(true).is_ok() {
            let reader = PipeReader {
                kind: PipeReaderKind::Os(Arc::new(OsPipeReader {
                    ino,
                    pipe_size: Arc::clone(&pipe_size),
                    cross_process: Arc::clone(&cross_process),
                    queued: Arc::clone(&queued),
                    stream: r_sock,
                    peek_buf: Mutex::new(VecDeque::new()),
                    eof: AtomicBool::new(false),
                    seq: Arc::clone(&seq),
                    bus: Arc::clone(&bus),
                })),
            };
            let writer = PipeWriter {
                kind: PipeWriterKind::Os(Arc::new(OsPipeWriter {
                    ino,
                    pipe_size,
                    cross_process,
                    queued,
                    seq,
                    stream: w_sock,
                    bus,
                })),
            };
            return (reader, writer);
        }
    }

    let core = Arc::new(PipeCore {
        ino,
        state: Mutex::new(PipeState {
            buf: VecDeque::with_capacity(4096),
            capacity: PIPE_CAPACITY,
            readers: 1,
            writers: 1,
            seq: 0,
        }),
        cvar: Condvar::new(),
        bus,
    });
    (
        PipeReader {
            kind: PipeReaderKind::InMem(Arc::clone(&core)),
        },
        PipeWriter {
            kind: PipeWriterKind::InMem(core),
        },
    )
}

impl PipeReader {
    pub fn os_raw_fd(&self) -> Option<i32> {
        match &self.kind {
            PipeReaderKind::Os(r) => Some(r.stream.as_raw_fd()),
            PipeReaderKind::InMem(_) => None,
        }
    }

    pub fn ino(&self) -> u64 {
        match &self.kind {
            PipeReaderKind::Os(r) => r.ino,
            PipeReaderKind::InMem(c) => c.ino,
        }
    }

    pub fn pipe_size(&self) -> usize {
        match &self.kind {
            PipeReaderKind::Os(r) => r.pipe_size.load(Ordering::Relaxed) as usize,
            PipeReaderKind::InMem(c) => c.state.lock().unwrap().capacity,
        }
    }

    pub fn set_pipe_size(&self, req: u64) -> Result<usize, i32> {
        const PIPE_MAX_UNPRIV: u64 = 1024 * 1024;
        if req > i32::MAX as u64 {
            return Err(EINVAL);
        }
        let rounded = (req.max(4096) as usize).next_power_of_two();
        if (rounded as u64) > PIPE_MAX_UNPRIV {
            return Err(EPERM);
        }
        match &self.kind {
            PipeReaderKind::Os(r) => {
                let cur_q = r.queued.load(Ordering::Acquire) as usize;
                if rounded < cur_q {
                    return Err(EBUSY);
                }
                r.pipe_size.store(rounded as u64, Ordering::Release);
                Ok(rounded)
            }
            PipeReaderKind::InMem(c) => {
                let mut st = c.state.lock().unwrap();
                if rounded < st.buf.len() {
                    return Err(EBUSY);
                }
                st.capacity = rounded;
                Ok(rounded)
            }
        }
    }

    pub fn mark_cross_process(&self) {
        if let PipeReaderKind::Os(r) = &self.kind {
            r.cross_process.store(true, Ordering::Release);
        }
    }

    pub fn raw_fd(&self) -> Option<i32> {
        match &self.kind {
            PipeReaderKind::Os(r) => Some(r.stream.as_raw_fd()),
            PipeReaderKind::InMem(_) => None,
        }
    }

    pub fn from_os_stream(stream: UnixStream, bus: Arc<EventBus>) -> Self {
        Self::from_os_stream_with_size(stream, PIPE_CAPACITY as u64, bus)
    }

    pub fn from_os_stream_with_size(stream: UnixStream, pipe_size: u64, bus: Arc<EventBus>) -> Self {
        Self::from_os_stream_with_size_and_ino(stream, pipe_size, None, bus)
    }

    pub fn from_os_stream_with_size_and_ino(
        stream: UnixStream,
        pipe_size: u64,
        ino: Option<u64>,
        bus: Arc<EventBus>,
    ) -> Self {
        let _ = stream.set_nonblocking(true);
        let sz = if pipe_size >= 4096 { pipe_size } else { PIPE_CAPACITY as u64 };
        Self {
            kind: PipeReaderKind::Os(Arc::new(OsPipeReader {
                ino: ino.unwrap_or_else(alloc_ipc_ino),
                pipe_size: Arc::new(AtomicU64::new(sz)),
                cross_process: Arc::new(AtomicBool::new(true)),
                queued: Arc::new(AtomicU64::new(0)),
                stream,
                peek_buf: Mutex::new(VecDeque::new()),
                eof: AtomicBool::new(false),
                seq: Arc::new(AtomicU64::new(0)),
                bus,
            })),
        }
    }

    pub fn try_clone(&self) -> Self {
        match &self.kind {
            PipeReaderKind::Os(r) => Self {
                kind: PipeReaderKind::Os(Arc::clone(r)),
            },
            PipeReaderKind::InMem(core) => {
                core.state.lock().unwrap().readers += 1;
                Self {
                    kind: PipeReaderKind::InMem(Arc::clone(core)),
                }
            }
        }
    }

    pub fn read(&self, out: &mut [u8], nonblocking: bool) -> Result<usize, i32> {
        self.read_interruptible(out, nonblocking, || false)
    }

    pub fn read_interruptible<F>(
        &self,
        out: &mut [u8],
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        if out.is_empty() {
            return Ok(0);
        }
        match &self.kind {
            PipeReaderKind::Os(r) => {
                let mut spins = 0u32;
                loop {
                    {
                        let mut q = r.peek_buf.lock().unwrap();
                        if !q.is_empty() {
                            let mut n = out.len().min(q.len());
                            for dst in &mut out[..n] {
                                *dst = q.pop_front().unwrap();
                            }
                            drop(q);
                            // Also drain any additional bytes immediately ready on the
                            // underlying socket so large reads (e.g. 64 KiB after epoll)
                            // don't return prematurely truncated to the 4 KiB peek chunk.
                            while n < out.len() && !r.eof.load(Ordering::Acquire) {
                                match (&r.stream).read(&mut out[n..]) {
                                    Ok(0) => {
                                        r.eof.store(true, Ordering::Release);
                                        break;
                                    }
                                    Ok(more) => n += more,
                                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                    Err(_) => break,
                                }
                            }
                            let _ = r
                                .queued
                                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                    Some(cur.saturating_sub(n as u64))
                                });
                            r.bus.notify();
                            return Ok(n);
                        }
                    }
                    if r.eof.load(Ordering::Acquire) {
                        return Ok(0);
                    }
                    let gen = r.bus.snapshot();
                    match (&r.stream).read(out) {
                        Ok(0) => {
                            r.eof.store(true, Ordering::Release);
                            r.bus.notify();
                            return Ok(0);
                        }
                        Ok(n) => {
                            let _ = r
                                .queued
                                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                    Some(cur.saturating_sub(n as u64))
                                });
                            r.bus.notify();
                            return Ok(n);
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if e.kind() == ErrorKind::WouldBlock
                                || errno::from_io_error(&e) == hypercage_abi::errno::ENOBUFS =>
                        {
                            if nonblocking {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(EINTR);
                            }
                            if spins < 16 {
                                spins += 1;
                                std::thread::yield_now();
                            } else {
                                r.bus
                                    .wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                            }
                        }
                        Err(e) => return Err(errno::from_io_error(&e)),
                    }
                }
            }
            PipeReaderKind::InMem(core) => {
                let mut st = core.state.lock().unwrap();
                while st.buf.is_empty() {
                    if st.writers == 0 {
                        return Ok(0); // EOF
                    }
                    if nonblocking {
                        return Err(EAGAIN);
                    }
                    if should_interrupt() {
                        return Err(EINTR);
                    }
                    let (g, _) = core
                        .cvar
                        .wait_timeout(st, Duration::from_millis(5))
                        .unwrap();
                    st = g;
                }
                let n = out.len().min(st.buf.len());
                for dst in &mut out[..n] {
                    *dst = st.buf.pop_front().unwrap();
                }
                core.cvar.notify_all();
                drop(st);
                core.bus.notify();
                Ok(n)
            }
        }
    }

    pub fn readable_bytes(&self) -> usize {
        match &self.kind {
            PipeReaderKind::Os(r) => r.probe_into_peek().0,
            PipeReaderKind::InMem(core) => core.state.lock().unwrap().buf.len(),
        }
    }

    /// Non-destructively copy up to `max_len` bytes currently available in this pipe (`tee(2)`).
    pub fn peek_bytes(&self, max_len: usize, nonblocking: bool) -> Result<Vec<u8>, i32> {
        if max_len == 0 {
            return Ok(Vec::new());
        }
        match &self.kind {
            PipeReaderKind::Os(r) => loop {
                let (avail, eof, _) = r.probe_into_peek();
                if avail > 0 {
                    let q = r.peek_buf.lock().unwrap();
                    let n = q.len().min(max_len);
                    return Ok(q.iter().take(n).copied().collect());
                }
                if eof {
                    return Ok(Vec::new());
                }
                if nonblocking {
                    return Err(EAGAIN);
                }
                let gen = r.bus.snapshot();
                r.bus
                    .wait_until(gen, Some(Instant::now() + Duration::from_millis(2)));
            },
            PipeReaderKind::InMem(core) => {
                let mut st = core.state.lock().unwrap();
                while st.buf.is_empty() {
                    if st.writers == 0 {
                        return Ok(Vec::new());
                    }
                    if nonblocking {
                        return Err(EAGAIN);
                    }
                    let (g, _) = core
                        .cvar
                        .wait_timeout(st, Duration::from_millis(5))
                        .unwrap();
                    st = g;
                }
                let n = st.buf.len().min(max_len);
                Ok(st.buf.iter().take(n).copied().collect())
            }
        }
    }

    pub fn poll_readiness(&self) -> u32 {
        self.poll_readiness_with_seq().0
    }

    pub fn poll_readiness_with_seq(&self) -> (u32, u64) {
        self.poll_readiness_with_seq_and_backend(None)
    }

    pub fn poll_readiness_with_seq_and_backend(
        &self,
        backend: Option<&Arc<dyn HostFileLockBackend>>,
    ) -> (u32, u64) {
        match &self.kind {
            PipeReaderKind::Os(r) => {
                if let Some(bk) = backend {
                    let q_len = r.peek_buf.lock().unwrap().len();
                    let mut mask = if q_len > 0 { POLLIN } else { 0 };
                    if r.eof.load(Ordering::Acquire) {
                        mask |= POLLHUP;
                    } else {
                        let raw_ev = bk.poll_raw_fd(r.stream.as_raw_fd(), POLLIN);
                        if (raw_ev & POLLHUP) != 0 && q_len == 0 {
                            // Linux pipes report only POLLHUP (without POLLIN) when empty
                            // and all write ends are closed; verify whether unread bytes exist.
                            let (len, eof, seq) = r.probe_into_peek();
                            let mut out = 0u32;
                            if len > 0 {
                                out |= POLLIN;
                            }
                            if eof {
                                out |= POLLHUP;
                            }
                            out |= raw_ev & POLLERR;
                            return (out, seq);
                        }
                        mask |= raw_ev & (POLLIN | POLLHUP | POLLERR);
                    }
                    let seq = r.seq.load(Ordering::Acquire);
                    return (mask, seq);
                }
                let (len, eof, seq) = r.probe_into_peek();
                let mut mask = 0u32;
                if len > 0 {
                    mask |= POLLIN;
                }
                if eof {
                    mask |= POLLHUP;
                }
                (mask, seq)
            }
            PipeReaderKind::InMem(core) => {
                let st = core.state.lock().unwrap();
                let mut mask = 0u32;
                if !st.buf.is_empty() {
                    mask |= POLLIN;
                }
                if st.writers == 0 {
                    mask |= POLLHUP;
                }
                (mask, st.seq)
            }
        }
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        if let PipeReaderKind::InMem(core) = &self.kind {
            let mut st = core.state.lock().unwrap();
            st.readers = st.readers.saturating_sub(1);
            core.cvar.notify_all();
            drop(st);
            core.bus.notify();
        }
    }
}

impl PipeWriter {
    pub fn os_raw_fd(&self) -> Option<i32> {
        match &self.kind {
            PipeWriterKind::Os(w) => Some(w.stream.as_raw_fd()),
            PipeWriterKind::InMem(_) => None,
        }
    }

    pub fn ino(&self) -> u64 {
        match &self.kind {
            PipeWriterKind::Os(w) => w.ino,
            PipeWriterKind::InMem(c) => c.ino,
        }
    }

    pub fn pipe_size(&self) -> usize {
        match &self.kind {
            PipeWriterKind::Os(w) => w.pipe_size.load(Ordering::Relaxed) as usize,
            PipeWriterKind::InMem(c) => c.state.lock().unwrap().capacity,
        }
    }

    pub fn set_pipe_size(&self, req: u64) -> Result<usize, i32> {
        const PIPE_MAX_UNPRIV: u64 = 1024 * 1024;
        if req > i32::MAX as u64 {
            return Err(EINVAL);
        }
        let rounded = (req.max(4096) as usize).next_power_of_two();
        if (rounded as u64) > PIPE_MAX_UNPRIV {
            return Err(EPERM);
        }
        match &self.kind {
            PipeWriterKind::Os(w) => {
                let cur_q = w.queued.load(Ordering::Acquire) as usize;
                if rounded < cur_q {
                    return Err(EBUSY);
                }
                w.pipe_size.store(rounded as u64, Ordering::Release);
                Ok(rounded)
            }
            PipeWriterKind::InMem(c) => {
                let mut st = c.state.lock().unwrap();
                if rounded < st.buf.len() {
                    return Err(EBUSY);
                }
                st.capacity = rounded;
                Ok(rounded)
            }
        }
    }

    pub fn queued_bytes(&self) -> usize {
        match &self.kind {
            PipeWriterKind::Os(w) => w.queued.load(Ordering::Acquire) as usize,
            PipeWriterKind::InMem(c) => c.state.lock().unwrap().buf.len(),
        }
    }

    pub fn mark_cross_process(&self) {
        if let PipeWriterKind::Os(w) = &self.kind {
            w.cross_process.store(true, Ordering::Release);
        }
    }

    pub fn raw_fd(&self) -> Option<i32> {
        match &self.kind {
            PipeWriterKind::Os(w) => Some(w.stream.as_raw_fd()),
            PipeWriterKind::InMem(_) => None,
        }
    }

    pub fn from_os_stream(stream: UnixStream, bus: Arc<EventBus>) -> Self {
        Self::from_os_stream_with_size(stream, PIPE_CAPACITY as u64, bus)
    }

    pub fn from_os_stream_with_size(stream: UnixStream, pipe_size: u64, bus: Arc<EventBus>) -> Self {
        Self::from_os_stream_with_size_and_ino(stream, pipe_size, None, bus)
    }

    pub fn from_os_stream_with_size_and_ino(
        stream: UnixStream,
        pipe_size: u64,
        ino: Option<u64>,
        bus: Arc<EventBus>,
    ) -> Self {
        let _ = stream.set_nonblocking(true);
        let sz = if pipe_size >= 4096 { pipe_size } else { PIPE_CAPACITY as u64 };
        Self {
            kind: PipeWriterKind::Os(Arc::new(OsPipeWriter {
                ino: ino.unwrap_or_else(alloc_ipc_ino),
                pipe_size: Arc::new(AtomicU64::new(sz)),
                cross_process: Arc::new(AtomicBool::new(true)),
                queued: Arc::new(AtomicU64::new(0)),
                seq: Arc::new(AtomicU64::new(0)),
                stream,
                bus,
            })),
        }
    }

    pub fn try_clone(&self) -> Self {
        match &self.kind {
            PipeWriterKind::Os(w) => Self {
                kind: PipeWriterKind::Os(Arc::clone(w)),
            },
            PipeWriterKind::InMem(core) => {
                core.state.lock().unwrap().writers += 1;
                Self {
                    kind: PipeWriterKind::InMem(Arc::clone(core)),
                }
            }
        }
    }

    pub fn write(&self, data: &[u8], nonblocking: bool) -> Result<usize, i32> {
        self.write_interruptible(data, nonblocking, || false)
    }

    pub fn write_with_backend(
        &self,
        data: &[u8],
        nonblocking: bool,
        backend: Option<&Arc<dyn HostFileLockBackend>>,
    ) -> Result<usize, i32> {
        self.write_interruptible_with_backend(data, nonblocking, backend, || false)
    }

    pub fn write_interruptible<F>(
        &self,
        data: &[u8],
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        self.write_interruptible_with_backend(data, nonblocking, None, should_interrupt)
    }

    pub fn write_interruptible_with_backend<F>(
        &self,
        data: &[u8],
        nonblocking: bool,
        backend: Option<&Arc<dyn HostFileLockBackend>>,
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        if data.is_empty() {
            return Ok(0);
        }
        match &self.kind {
            PipeWriterKind::Os(w) => {
                let mut spins = 0u32;
                loop {
                    let gen = w.bus.snapshot();
                    let cap = w.pipe_size.load(Ordering::Acquire) as usize;
                    let is_cross = w.cross_process.load(Ordering::Acquire);
                    let to_write = if !is_cross {
                        let cur = w.queued.load(Ordering::Acquire) as usize;
                        let avail = cap.saturating_sub(cur);
                        if avail == 0 {
                            if nonblocking {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(EINTR);
                            }
                            if spins < 16 {
                                spins += 1;
                                std::thread::yield_now();
                            } else {
                                w.bus
                                    .wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                            }
                            continue;
                        }
                        &data[..data.len().min(avail)]
                    } else if let Some(outq) =
                        backend.and_then(|bk| bk.unix_outq_bytes(w.stream.as_raw_fd()))
                    {
                        if outq >= cap {
                            if nonblocking {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(EINTR);
                            }
                            if spins < 16 {
                                spins += 1;
                                std::thread::yield_now();
                            } else {
                                w.bus
                                    .wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                            }
                            continue;
                        }
                        &data[..data.len().min(cap)]
                    } else {
                        data
                    };
                    match (&w.stream).write(to_write) {
                        Ok(n) => {
                            w.queued.fetch_add(n as u64, Ordering::AcqRel);
                            w.seq.fetch_add(1, Ordering::AcqRel);
                            w.bus.notify();
                            return Ok(n);
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == ErrorKind::BrokenPipe => return Err(EPIPE),
                        Err(e)
                            if e.kind() == ErrorKind::WouldBlock
                                || errno::from_io_error(&e) == hypercage_abi::errno::ENOBUFS =>
                        {
                            if nonblocking {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(EINTR);
                            }
                            if spins < 16 {
                                spins += 1;
                                std::thread::yield_now();
                            } else {
                                w.bus
                                    .wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                            }
                        }
                        Err(e) => return Err(errno::from_io_error(&e)),
                    }
                }
            }
            PipeWriterKind::InMem(core) => {
                let mut st = core.state.lock().unwrap();
                while st.buf.len() >= st.capacity {
                    if st.readers == 0 {
                        return Err(EPIPE);
                    }
                    if nonblocking {
                        return Err(EAGAIN);
                    }
                    if should_interrupt() {
                        return Err(EINTR);
                    }
                    let (g, _) = core
                        .cvar
                        .wait_timeout(st, Duration::from_millis(5))
                        .unwrap();
                    st = g;
                }
                if st.readers == 0 {
                    return Err(EPIPE);
                }
                let space = st.capacity - st.buf.len();
                let n = data.len().min(space);
                st.buf.extend(&data[..n]);
                st.seq = st.seq.wrapping_add(1);
                core.cvar.notify_all();
                drop(st);
                core.bus.notify();
                Ok(n)
            }
        }
    }

    pub fn poll_readiness(&self) -> u32 {
        self.poll_readiness_with_backend(None)
    }

    pub fn poll_readiness_with_backend(
        &self,
        backend: Option<&Arc<dyn HostFileLockBackend>>,
    ) -> u32 {
        match &self.kind {
            PipeWriterKind::Os(w) => {
                let mut b = [0u8; 1];
                match (&w.stream).read(&mut b) {
                    Ok(0) => POLLERR,
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                        ) =>
                    {
                        POLLERR
                    }
                    _ => {
                        let cap = w.pipe_size.load(Ordering::Acquire) as usize;
                        if !w.cross_process.load(Ordering::Acquire) {
                            let cur = w.queued.load(Ordering::Acquire) as usize;
                            if cap.saturating_sub(cur) < 4096 {
                                return 0;
                            }
                        } else if let Some(outq) =
                            backend.and_then(|bk| bk.unix_outq_bytes(w.stream.as_raw_fd()))
                        {
                            if outq >= cap {
                                return 0;
                            }
                        }
                        if let Some(bk) = backend {
                            let rev = bk.poll_raw_fd(w.stream.as_raw_fd(), POLLOUT);
                            if (rev & (POLLERR | POLLHUP)) != 0 {
                                return POLLERR;
                            }
                            return if (rev & POLLOUT) != 0 { POLLOUT } else { 0 };
                        }
                        POLLOUT
                    }
                }
            }
            PipeWriterKind::InMem(core) => {
                let st = core.state.lock().unwrap();
                let mut mask = 0u32;
                if st.readers == 0 {
                    mask |= POLLERR;
                } else if st.buf.len() < st.capacity {
                    mask |= POLLOUT;
                }
                mask
            }
        }
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        if let PipeWriterKind::InMem(core) = &self.kind {
            let mut st = core.state.lock().unwrap();
            st.writers = st.writers.saturating_sub(1);
            st.seq = st.seq.wrapping_add(1);
            core.cvar.notify_all();
            drop(st);
            core.bus.notify();
        }
    }
}

// ============================================================================
// 2. EventFd (`eventfd` / `eventfd2`)
// ============================================================================

struct EventFdState {
    counter: u64,
    semaphore: bool,
    seq: u64,
}

pub struct EventFd {
    state: Mutex<EventFdState>,
    cvar: Condvar,
    bus: Mutex<Arc<EventBus>>,
    /// Optional cross-fork OS socketpair carrying 8-byte LE addends so `eventfd`
    /// writes in a forked child are visible to the parent (e.g. LTP `eventfd05`).
    os_pair: Option<(UnixStream, UnixStream)>,
    /// True once this `EventFd` has been exported/imported across a cross-process
    /// `fork()` so writers post straight to `os_pair` without draining peer events.
    cross_process: AtomicBool,
}

impl EventFd {
    pub fn new(initval: u32, semaphore: bool, bus: Arc<EventBus>) -> Arc<Self> {
        let os_pair = UnixStream::pair().ok().and_then(|(r, w)| {
            if r.set_nonblocking(true).is_ok() && w.set_nonblocking(true).is_ok() {
                Some((r, w))
            } else {
                None
            }
        });
        Arc::new(Self {
            state: Mutex::new(EventFdState {
                counter: u64::from(initval),
                semaphore,
                seq: 0,
            }),
            cvar: Condvar::new(),
            bus: Mutex::new(bus),
            os_pair,
            cross_process: AtomicBool::new(false),
        })
    }

    pub fn rebind_bus(&self, new_bus: Arc<EventBus>) {
        *self.bus.lock().unwrap() = new_bus;
    }

    /// Prepare this `EventFd` for a cross-process `fork()`: flush any locally buffered
    /// counter into `os_pair` and enable `cross_process` mode so writers never drain peer events.
    pub fn prepare_for_fork(&self) {
        if let Some((_, ref w)) = self.os_pair {
            self.cross_process.store(true, Ordering::Release);
            let mut st = self.state.lock().unwrap();
            if st.counter > 0 {
                let val = st.counter;
                if (&*w).write_all(&val.to_le_bytes()).is_ok() {
                    st.counter = 0;
                }
            }
        }
    }

    /// Export raw `(read_fd, write_fd, semaphore)` for transferring an `eventfd`
    /// across Darwin `posix_spawn("--fork-child")`, flushing any locally buffered
    /// counter value into the shared OS socketpair so both parent and child see it.
    pub fn export_fork_raw_fds(&self) -> Option<(i32, i32, bool)> {
        let (ref r, ref w) = self.os_pair.as_ref()?;
        self.cross_process.store(true, Ordering::Release);
        let mut st = self.state.lock().unwrap();
        if st.counter > 0 {
            let val = st.counter;
            if (&*w).write_all(&val.to_le_bytes()).is_ok() {
                st.counter = 0;
            }
        }
        Some((r.as_raw_fd(), w.as_raw_fd(), st.semaphore))
    }

    /// Reconstruct a cross-process `EventFd` in a Darwin `--fork-child` process
    /// sharing the parent's `os_pair` socketpair.
    pub fn from_fork_os_pair(
        r: UnixStream,
        w: UnixStream,
        semaphore: bool,
        bus: Arc<EventBus>,
    ) -> Arc<Self> {
        let _ = r.set_nonblocking(true);
        let _ = w.set_nonblocking(true);
        Arc::new(Self {
            state: Mutex::new(EventFdState {
                counter: 0,
                semaphore,
                seq: 0,
            }),
            cvar: Condvar::new(),
            bus: Mutex::new(bus),
            os_pair: Some((r, w)),
            cross_process: AtomicBool::new(true),
        })
    }

    fn notify_bus(&self) {
        self.bus.lock().unwrap().notify();
    }

    fn drain_os_into(&self, st: &mut EventFdState) {
        let Some((ref r, _)) = self.os_pair else {
            return;
        };
        let mut buf = [0u8; 8];
        loop {
            match (&*r).read(&mut buf) {
                Ok(8) => {
                    let add = u64::from_le_bytes(buf);
                    st.counter = st.counter.saturating_add(add).min(u64::MAX - 1);
                    st.seq = st.seq.wrapping_add(1);
                }
                _ => break,
            }
        }
    }

    pub fn read(&self, buf: &mut [u8], nonblocking: bool) -> Result<usize, i32> {
        self.read_interruptible(buf, nonblocking, || false)
    }

    pub fn read_interruptible<F>(
        &self,
        buf: &mut [u8],
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        if buf.len() < 8 {
            return Err(EINVAL);
        }
        let mut st = self.state.lock().unwrap();
        loop {
            self.drain_os_into(&mut st);
            if st.counter > 0 {
                break;
            }
            if nonblocking {
                return Err(EAGAIN);
            }
            if should_interrupt() {
                return Err(EINTR);
            }
            let (g, _) = self
                .cvar
                .wait_timeout(st, Duration::from_millis(2))
                .unwrap();
            st = g;
        }
        let val = if st.semaphore {
            st.counter -= 1;
            1u64
        } else {
            let v = st.counter;
            st.counter = 0;
            v
        };
        buf[..8].copy_from_slice(&val.to_le_bytes());
        self.cvar.notify_all();
        drop(st);
        self.notify_bus();
        Ok(8)
    }

    pub fn write(&self, data: &[u8], nonblocking: bool) -> Result<usize, i32> {
        self.write_interruptible(data, nonblocking, || false)
    }

    pub fn write_interruptible<F>(
        &self,
        data: &[u8],
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        if data.len() < 8 {
            return Err(EINVAL);
        }
        let add = u64::from_le_bytes(data[..8].try_into().unwrap());
        if add == u64::MAX {
            return Err(EINVAL);
        }
        let mut st = self.state.lock().unwrap();
        if self.cross_process.load(Ordering::Acquire) {
            if let Some((_, ref w)) = self.os_pair {
                if add > 0 {
                    let _ = (&*w).write_all(&add.to_le_bytes());
                }
                st.seq = st.seq.wrapping_add(1);
                self.cvar.notify_all();
                drop(st);
                self.notify_bus();
                return Ok(8);
            }
        }
        loop {
            self.drain_os_into(&mut st);
            if st.counter.checked_add(add).is_some_and(|sum| sum < u64::MAX) {
                break;
            }
            if nonblocking {
                return Err(EAGAIN);
            }
            if should_interrupt() {
                return Err(EINTR);
            }
            let (g, _) = self
                .cvar
                .wait_timeout(st, Duration::from_millis(2))
                .unwrap();
            st = g;
        }
        if let Some((_, ref w)) = self.os_pair {
            let _ = (&*w).write_all(&add.to_le_bytes());
        } else {
            st.counter += add;
        }
        st.seq = st.seq.wrapping_add(1);
        self.cvar.notify_all();
        drop(st);
        self.notify_bus();
        Ok(8)
    }

    pub fn poll_readiness(&self) -> u32 {
        self.poll_readiness_with_seq().0
    }

    pub fn poll_readiness_with_seq(&self) -> (u32, u64) {
        let mut st = self.state.lock().unwrap();
        self.drain_os_into(&mut st);
        let mut mask = 0u32;
        if st.counter > 0 {
            mask |= POLLIN;
        }
        if st.counter < u64::MAX - 1 {
            mask |= POLLOUT;
        }
        (mask, st.seq)
    }
}

// ============================================================================
// 3. TimerFd (`timerfd_create` / `timerfd_settime` / `timerfd_gettime`)
// ============================================================================

struct TimerFdState {
    clock_id: i32,
    next_expiry: Option<Instant>,
    interval: Duration,
    expirations: u64,
}

impl TimerFdState {
    fn refresh(&mut self, now: Instant) {
        if let Some(exp) = self.next_expiry {
            if now >= exp {
                if self.interval.is_zero() {
                    self.expirations = self.expirations.saturating_add(1);
                    self.next_expiry = None;
                } else {
                    let elapsed = now.duration_since(exp);
                    let steps = (elapsed.as_nanos() / self.interval.as_nanos()) as u64 + 1;
                    self.expirations = self.expirations.saturating_add(steps);
                    let advance_ns = steps.saturating_mul(self.interval.as_nanos() as u64);
                    self.next_expiry = Some(exp + Duration::from_nanos(advance_ns));
                }
            }
        }
    }

    fn current_spec(&mut self, now: Instant) -> LinuxItimerspec {
        self.refresh(now);
        let rem = self
            .next_expiry
            .map(|e| e.saturating_duration_since(now))
            .unwrap_or(Duration::ZERO);
        LinuxItimerspec {
            it_interval: duration_to_timespec(self.interval),
            it_value: duration_to_timespec(rem),
        }
    }
}

pub struct TimerFd {
    state: Mutex<TimerFdState>,
    bus: Mutex<Arc<EventBus>>,
}

impl TimerFd {
    pub fn new(clock_id: i32, bus: Arc<EventBus>) -> Result<Arc<Self>, i32> {
        if !matches!(clock_id, CLOCK_MONOTONIC | CLOCK_REALTIME | CLOCK_BOOTTIME) {
            return Err(EINVAL);
        }
        Ok(Arc::new(Self {
            state: Mutex::new(TimerFdState {
                clock_id,
                next_expiry: None,
                interval: Duration::ZERO,
                expirations: 0,
            }),
            bus: Mutex::new(bus),
        }))
    }

    pub fn rebind_bus(&self, new_bus: Arc<EventBus>) {
        *self.bus.lock().unwrap() = new_bus;
    }

    pub fn settime(
        &self,
        flags: i32,
        new_spec: &LinuxItimerspec,
        mono_now: Duration,
    ) -> Result<LinuxItimerspec, i32> {
        let interval = timespec_to_duration(&new_spec.it_interval)?;
        let value = timespec_to_duration(&new_spec.it_value)?;
        let now = Instant::now();
        let mut st = self.state.lock().unwrap();
        let old = st.current_spec(now);
        st.expirations = 0;
        st.interval = interval;
        if value.is_zero() {
            st.next_expiry = None;
        } else if (flags & TFD_TIMER_ABSTIME) != 0 {
            let target = if st.clock_id == CLOCK_REALTIME {
                let sys_now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                if value <= sys_now {
                    now
                } else {
                    now + (value - sys_now)
                }
            } else if value <= mono_now {
                now
            } else {
                now + (value - mono_now)
            };
            st.next_expiry = Some(target);
        } else {
            st.next_expiry = Some(now + value);
        }
        drop(st);
        self.bus.lock().unwrap().notify();
        Ok(old)
    }

    pub fn gettime(&self) -> LinuxItimerspec {
        let mut st = self.state.lock().unwrap();
        st.current_spec(Instant::now())
    }

    pub fn read(&self, buf: &mut [u8], nonblocking: bool) -> Result<usize, i32> {
        self.read_interruptible(buf, nonblocking, || false)
    }

    pub fn read_interruptible<F>(
        &self,
        buf: &mut [u8],
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        if buf.len() < 8 {
            return Err(EINVAL);
        }
        loop {
            let sleep_dur = {
                let mut st = self.state.lock().unwrap();
                let now = Instant::now();
                st.refresh(now);
                if st.expirations > 0 {
                    let count = st.expirations;
                    st.expirations = 0;
                    buf[..8].copy_from_slice(&count.to_le_bytes());
                    return Ok(8);
                }
                if nonblocking {
                    return Err(EAGAIN);
                }
                match st.next_expiry {
                    Some(exp) => exp.saturating_duration_since(now),
                    None => Duration::from_millis(25),
                }
            };
            if should_interrupt() {
                return Err(EINTR);
            }
            let bus = Arc::clone(&self.bus.lock().unwrap());
            let gen = bus.snapshot();
            let cap = sleep_dur.min(Duration::from_millis(25)).max(Duration::from_micros(50));
            bus.wait_until(gen, Some(Instant::now() + cap));
        }
    }

    pub fn poll_readiness(&self) -> (u32, Option<Instant>) {
        let mut st = self.state.lock().unwrap();
        let now = Instant::now();
        st.refresh(now);
        if st.expirations > 0 {
            (POLLIN, None)
        } else {
            (0, st.next_expiry)
        }
    }
}

pub fn timespec_to_duration(ts: &LinuxTimespec) -> Result<Duration, i32> {
    if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return Err(EINVAL);
    }
    Ok(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
}

fn duration_to_timespec(d: Duration) -> LinuxTimespec {
    LinuxTimespec {
        tv_sec: d.as_secs() as i64,
        tv_nsec: i64::from(d.subsec_nanos()),
    }
}

// ============================================================================
// 4. SignalFd (`signalfd` / `signalfd4`)
// ============================================================================

pub struct SignalFd {
    mask: Mutex<u64>,
    signals: Mutex<Arc<SignalState>>,
    bus: Mutex<Arc<EventBus>>,
}

impl SignalFd {
    pub fn new(mask: u64, signals: Arc<SignalState>, bus: Arc<EventBus>) -> Arc<Self> {
        Arc::new(Self {
            mask: Mutex::new(SignalState::sanitize_mask(mask)),
            signals: Mutex::new(signals),
            bus: Mutex::new(bus),
        })
    }

    /// Rebind this inherited `signalfd` to the forked child's new `SignalState` and `EventBus`
    /// so signals sent to the child are delivered through inherited signalfds.
    pub fn rebind_after_fork(&self, new_signals: Arc<SignalState>, new_bus: Arc<EventBus>) {
        *self.signals.lock().unwrap() = new_signals;
        *self.bus.lock().unwrap() = new_bus;
    }

    pub fn set_mask(&self, mask: u64) {
        *self.mask.lock().unwrap() = SignalState::sanitize_mask(mask);
        self.bus.lock().unwrap().notify();
    }

    pub fn read(&self, tid: u32, buf: &mut [u8], nonblocking: bool) -> Result<usize, i32> {
        self.read_interruptible(tid, buf, nonblocking, || false)
    }

    pub fn read_interruptible<F>(
        &self,
        tid: u32,
        buf: &mut [u8],
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        if buf.len() < LinuxSignalfdSiginfo::SIZE {
            return Err(EINVAL);
        }
        loop {
            let mask = *self.mask.lock().unwrap();
            let sigs = Arc::clone(&self.signals.lock().unwrap());
            if let Some(sig) = sigs.pop_matching_for_signalfd(tid, mask) {
                let info = LinuxSignalfdSiginfo {
                    ssi_signo: sig.signum,
                    ssi_errno: 0,
                    ssi_code: sig.si_code,
                    ssi_pid: sig.si_pid as u32,
                    ssi_uid: sig.si_uid,
                };
                buf[..LinuxSignalfdSiginfo::SIZE].copy_from_slice(&info.to_bytes());
                return Ok(LinuxSignalfdSiginfo::SIZE);
            }
            if nonblocking {
                return Err(EAGAIN);
            }
            if should_interrupt() {
                return Err(EINTR);
            }
            let bus = Arc::clone(&self.bus.lock().unwrap());
            let gen = bus.snapshot();
            bus.wait_until(gen, Some(Instant::now() + Duration::from_millis(25)));
        }
    }

    pub fn poll_readiness(&self, tid: u32) -> u32 {
        let mask = *self.mask.lock().unwrap();
        let sigs = Arc::clone(&self.signals.lock().unwrap());
        if sigs.has_matching_pending(tid, mask) {
            POLLIN
        } else {
            0
        }
    }
}

// ============================================================================
// 5. Local UNIX Socket Pair (`socketpair(AF_UNIX, SOCK_STREAM | SOCK_DGRAM)`)
// ============================================================================

enum UnixQueue {
    Stream(VecDeque<u8>),
    Dgram(VecDeque<Vec<u8>>),
}

struct UnixChannelState {
    queue: UnixQueue,
    writer_closed: bool,
    reader_closed: bool,
    seq: u64,
}

struct UnixChannel {
    state: Mutex<UnixChannelState>,
    cvar: Condvar,
    bus: Arc<EventBus>,
}

impl UnixChannel {
    fn new(is_dgram: bool, bus: Arc<EventBus>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(UnixChannelState {
                queue: if is_dgram {
                    UnixQueue::Dgram(VecDeque::new())
                } else {
                    UnixQueue::Stream(VecDeque::with_capacity(4096))
                },
                writer_closed: false,
                reader_closed: false,
                seq: 0,
            }),
            cvar: Condvar::new(),
            bus,
        })
    }
}

struct OsUnixStreamEnd {
    stream: UnixStream,
    is_seqpacket: bool,
    peek_buf: Mutex<VecDeque<u8>>,
    eof: AtomicBool,
    rd_closed: AtomicBool,
    wr_closed: AtomicBool,
    seq: AtomicU64,
    bus: Arc<EventBus>,
}

impl OsUnixStreamEnd {
    fn probe_into_peek(&self) -> (usize, bool, u64) {
        let mut q = self.peek_buf.lock().unwrap();
        if q.len() < 4096
            && !self.eof.load(Ordering::Acquire)
            && !self.rd_closed.load(Ordering::Acquire)
        {
            let mut tmp = [0u8; 4096];
            match (&self.stream).read(&mut tmp) {
                Ok(0) => {
                    self.eof.store(true, Ordering::Release);
                    self.seq.fetch_add(1, Ordering::Release);
                }
                Ok(n) => {
                    q.extend(&tmp[..n]);
                    self.seq.fetch_add(1, Ordering::Release);
                }
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(_) => {
                    self.eof.store(true, Ordering::Release);
                    self.seq.fetch_add(1, Ordering::Release);
                }
            }
        }
        (
            q.len(),
            self.eof.load(Ordering::Acquire),
            self.seq.load(Ordering::Acquire),
        )
    }
}

impl Drop for OsUnixStreamEnd {
    fn drop(&mut self) {
        self.bus.notify();
    }
}

struct OsUnixDgramEnd {
    sock: UnixDatagram,
    peek_buf: Mutex<VecDeque<Vec<u8>>>,
    rd_closed: AtomicBool,
    wr_closed: AtomicBool,
    seq: AtomicU64,
    bus: Arc<EventBus>,
}

impl OsUnixDgramEnd {
    fn probe_into_peek(&self) -> (usize, u64) {
        let mut q = self.peek_buf.lock().unwrap();
        if q.len() < 32 && !self.rd_closed.load(Ordering::Acquire) {
            let mut tmp = vec![0u8; 65536];
            match self.sock.recv(&mut tmp) {
                Ok(n) => {
                    tmp.truncate(n);
                    q.push_back(tmp);
                    self.seq.fetch_add(1, Ordering::Release);
                }
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(_) => {}
            }
        }
        (
            q.front().map_or(0, Vec::len),
            self.seq.load(Ordering::Acquire),
        )
    }
}

impl Drop for OsUnixDgramEnd {
    fn drop(&mut self) {
        self.bus.notify();
    }
}

struct UnixEndInner {
    rx: Arc<UnixChannel>,
    tx: Arc<UnixChannel>,
    refs: Mutex<usize>,
}

struct HostUnixClient {
    is_dgram: bool,
    is_seqpacket: bool,
    passcred: AtomicBool,
    listening: AtomicBool,
    rd_closed: AtomicBool,
    wr_closed: AtomicBool,
    bound_vpath: Mutex<Option<Vec<u8>>>,
    stream: Mutex<Option<UnixStream>>,
    listener: Mutex<Option<UnixListener>>,
    dgram: Mutex<Option<UnixDatagram>>,
    inet_addrs: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
    seq: AtomicU64,
    bus: Arc<EventBus>,
}

enum UnixSocketKind {
    OsStream(Arc<OsUnixStreamEnd>),
    OsDgram(Arc<OsUnixDgramEnd>),
    InMem(Arc<UnixEndInner>),
    /// Unbound or host-connected `AF_UNIX` client socket (`socket(AF_UNIX, ...)` + `connect()`).
    /// Never pre-reads into a peek buffer so kernel `SCM_RIGHTS` control messages are preserved intact!
    HostClient(Arc<HostUnixClient>),
}

type RightsQueue = Arc<Mutex<VecDeque<Vec<Box<dyn Any + Send>>>>>;
type CredQueue = Arc<Mutex<VecDeque<(i32, u32, u32)>>>;

pub struct UnixSocketEnd {
    kind: UnixSocketKind,
    passcred: Arc<AtomicBool>,
    rx_bpf_prog: Arc<AtomicU32>,
    tx_peer_bpf_prog: Arc<AtomicU32>,
    tx_rights: RightsQueue,
    rx_rights: RightsQueue,
    tx_creds: CredQueue,
    rx_creds: CredQueue,
}

pub fn create_unix_socketpair(is_dgram: bool, bus: Arc<EventBus>) -> (UnixSocketEnd, UnixSocketEnd) {
    create_unix_socketpair_typed(is_dgram, false, bus)
}

pub fn create_unix_socketpair_typed(
    is_dgram: bool,
    is_seqpacket: bool,
    bus: Arc<EventBus>,
) -> (UnixSocketEnd, UnixSocketEnd) {
    let a_to_b_rights: RightsQueue = Arc::new(Mutex::new(VecDeque::new()));
    let b_to_a_rights: RightsQueue = Arc::new(Mutex::new(VecDeque::new()));
    let a_to_b_creds: CredQueue = Arc::new(Mutex::new(VecDeque::new()));
    let b_to_a_creds: CredQueue = Arc::new(Mutex::new(VecDeque::new()));
    let a_rx_bpf = Arc::new(AtomicU32::new(0));
    let b_rx_bpf = Arc::new(AtomicU32::new(0));
    if is_dgram && !is_seqpacket {
        if let Ok((a, b)) = UnixDatagram::pair() {
            if a.set_nonblocking(true).is_ok() && b.set_nonblocking(true).is_ok() {
                let end_a = UnixSocketEnd {
                    kind: UnixSocketKind::OsDgram(Arc::new(OsUnixDgramEnd {
                        sock: a,
                        peek_buf: Mutex::new(VecDeque::new()),
                        rd_closed: AtomicBool::new(false),
                        wr_closed: AtomicBool::new(false),
                        seq: AtomicU64::new(0),
                        bus: Arc::clone(&bus),
                    })),
                    passcred: Arc::new(AtomicBool::new(false)),
                    rx_bpf_prog: Arc::clone(&a_rx_bpf),
                    tx_peer_bpf_prog: Arc::clone(&b_rx_bpf),
                    tx_rights: Arc::clone(&a_to_b_rights),
                    rx_rights: Arc::clone(&b_to_a_rights),
                    tx_creds: Arc::clone(&a_to_b_creds),
                    rx_creds: Arc::clone(&b_to_a_creds),
                };
                let end_b = UnixSocketEnd {
                    kind: UnixSocketKind::OsDgram(Arc::new(OsUnixDgramEnd {
                        sock: b,
                        peek_buf: Mutex::new(VecDeque::new()),
                        rd_closed: AtomicBool::new(false),
                        wr_closed: AtomicBool::new(false),
                        seq: AtomicU64::new(0),
                        bus,
                    })),
                    passcred: Arc::new(AtomicBool::new(false)),
                    rx_bpf_prog: b_rx_bpf,
                    tx_peer_bpf_prog: a_rx_bpf,
                    tx_rights: b_to_a_rights,
                    rx_rights: a_to_b_rights,
                    tx_creds: b_to_a_creds,
                    rx_creds: a_to_b_creds,
                };
                return (end_a, end_b);
            }
        }
    } else if let Ok((a, b)) = UnixStream::pair() {
        if a.set_nonblocking(true).is_ok() && b.set_nonblocking(true).is_ok() {
            let end_a = UnixSocketEnd {
                kind: UnixSocketKind::OsStream(Arc::new(OsUnixStreamEnd {
                    stream: a,
                    is_seqpacket,
                    peek_buf: Mutex::new(VecDeque::new()),
                    eof: AtomicBool::new(false),
                    rd_closed: AtomicBool::new(false),
                    wr_closed: AtomicBool::new(false),
                    seq: AtomicU64::new(0),
                    bus: Arc::clone(&bus),
                })),
                passcred: Arc::new(AtomicBool::new(false)),
                rx_bpf_prog: Arc::clone(&a_rx_bpf),
                tx_peer_bpf_prog: Arc::clone(&b_rx_bpf),
                tx_rights: Arc::clone(&a_to_b_rights),
                rx_rights: Arc::clone(&b_to_a_rights),
                tx_creds: Arc::clone(&a_to_b_creds),
                rx_creds: Arc::clone(&b_to_a_creds),
            };
            let end_b = UnixSocketEnd {
                kind: UnixSocketKind::OsStream(Arc::new(OsUnixStreamEnd {
                    stream: b,
                    is_seqpacket,
                    peek_buf: Mutex::new(VecDeque::new()),
                    eof: AtomicBool::new(false),
                    rd_closed: AtomicBool::new(false),
                    wr_closed: AtomicBool::new(false),
                    seq: AtomicU64::new(0),
                    bus,
                })),
                passcred: Arc::new(AtomicBool::new(false)),
                rx_bpf_prog: b_rx_bpf,
                tx_peer_bpf_prog: a_rx_bpf,
                tx_rights: b_to_a_rights,
                rx_rights: a_to_b_rights,
                tx_creds: b_to_a_creds,
                rx_creds: a_to_b_creds,
            };
            return (end_a, end_b);
        }
    }

    let a_to_b = UnixChannel::new(is_dgram, Arc::clone(&bus));
    let b_to_a = UnixChannel::new(is_dgram, bus);
    let end_a = UnixSocketEnd {
        kind: UnixSocketKind::InMem(Arc::new(UnixEndInner {
            rx: Arc::clone(&b_to_a),
            tx: Arc::clone(&a_to_b),
            refs: Mutex::new(1),
        })),
        passcred: Arc::new(AtomicBool::new(false)),
        rx_bpf_prog: Arc::clone(&a_rx_bpf),
        tx_peer_bpf_prog: Arc::clone(&b_rx_bpf),
        tx_rights: Arc::clone(&a_to_b_rights),
        rx_rights: Arc::clone(&b_to_a_rights),
        tx_creds: Arc::clone(&a_to_b_creds),
        rx_creds: Arc::clone(&b_to_a_creds),
    };
    let end_b = UnixSocketEnd {
        kind: UnixSocketKind::InMem(Arc::new(UnixEndInner {
            rx: a_to_b,
            tx: b_to_a,
            refs: Mutex::new(1),
        })),
        passcred: Arc::new(AtomicBool::new(false)),
        rx_bpf_prog: b_rx_bpf,
        tx_peer_bpf_prog: a_rx_bpf,
        tx_rights: b_to_a_rights,
        rx_rights: a_to_b_rights,
        tx_creds: b_to_a_creds,
        rx_creds: a_to_b_creds,
    };
    (end_a, end_b)
}

impl UnixSocketEnd {
    /// Create a fresh unconnected `AF_UNIX` client socket (`socket(AF_UNIX, ...)`).
    pub fn new_unbound_unix(is_dgram: bool, bus: Arc<EventBus>) -> Self {
        Self {
            kind: UnixSocketKind::HostClient(Arc::new(HostUnixClient {
                is_dgram,
                is_seqpacket: false,
                passcred: AtomicBool::new(false),
                listening: AtomicBool::new(false),
                rd_closed: AtomicBool::new(false),
                wr_closed: AtomicBool::new(false),
                bound_vpath: Mutex::new(None),
                stream: Mutex::new(None),
                listener: Mutex::new(None),
                dgram: Mutex::new(None),
                inet_addrs: None,
                seq: AtomicU64::new(0),
                bus,
            })),
            passcred: Arc::new(AtomicBool::new(false)),
            rx_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_peer_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_rights: Arc::new(Mutex::new(VecDeque::new())),
            rx_rights: Arc::new(Mutex::new(VecDeque::new())),
            tx_creds: Arc::new(Mutex::new(VecDeque::new())),
            rx_creds: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    pub fn from_host_stream(stream: UnixStream, bus: Arc<EventBus>) -> Self {
        Self::from_host_stream_typed(stream, false, bus)
    }

    pub fn from_host_stream_typed(
        stream: UnixStream,
        is_seqpacket: bool,
        bus: Arc<EventBus>,
    ) -> Self {
        let _ = stream.set_nonblocking(true);
        Self {
            kind: UnixSocketKind::HostClient(Arc::new(HostUnixClient {
                is_dgram: false,
                is_seqpacket,
                passcred: AtomicBool::new(false),
                listening: AtomicBool::new(false),
                rd_closed: AtomicBool::new(false),
                wr_closed: AtomicBool::new(false),
                bound_vpath: Mutex::new(None),
                stream: Mutex::new(Some(stream)),
                listener: Mutex::new(None),
                dgram: Mutex::new(None),
                inet_addrs: None,
                seq: AtomicU64::new(0),
                bus,
            })),
            passcred: Arc::new(AtomicBool::new(false)),
            rx_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_peer_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_rights: Arc::new(Mutex::new(VecDeque::new())),
            rx_rights: Arc::new(Mutex::new(VecDeque::new())),
            tx_creds: Arc::new(Mutex::new(VecDeque::new())),
            rx_creds: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    pub fn from_host_dgram(dgram: UnixDatagram, bus: Arc<EventBus>) -> Self {
        let _ = dgram.set_nonblocking(true);
        Self {
            kind: UnixSocketKind::HostClient(Arc::new(HostUnixClient {
                is_dgram: true,
                is_seqpacket: false,
                passcred: AtomicBool::new(false),
                listening: AtomicBool::new(false),
                rd_closed: AtomicBool::new(false),
                wr_closed: AtomicBool::new(false),
                bound_vpath: Mutex::new(None),
                stream: Mutex::new(None),
                listener: Mutex::new(None),
                dgram: Mutex::new(Some(dgram)),
                inet_addrs: None,
                seq: AtomicU64::new(0),
                bus,
            })),
            passcred: Arc::new(AtomicBool::new(false)),
            rx_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_peer_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_rights: Arc::new(Mutex::new(VecDeque::new())),
            rx_rights: Arc::new(Mutex::new(VecDeque::new())),
            tx_creds: Arc::new(Mutex::new(VecDeque::new())),
            rx_creds: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Bind this `AF_UNIX` socket to a resolved host filesystem path.
    pub fn bind_host(&self, host_path: &Path, virtual_path: String) -> Result<(), i32> {
        let UnixSocketKind::HostClient(c) = &self.kind else {
            return Err(EINVAL);
        };
        if c.bound_vpath.lock().unwrap().is_some()
            || c.listener.lock().unwrap().is_some()
            || c.dgram.lock().unwrap().is_some()
            || c.stream.lock().unwrap().is_some()
        {
            return Err(EINVAL);
        }
        if c.is_dgram {
            let sock = UnixDatagram::bind(host_path).map_err(|e| errno::from_io_error(&e))?;
            let _ = sock.set_nonblocking(true);
            *c.dgram.lock().unwrap() = Some(sock);
        } else {
            let listener = UnixListener::bind(host_path).map_err(|e| errno::from_io_error(&e))?;
            let _ = listener.set_nonblocking(true);
            *c.listener.lock().unwrap() = Some(listener);
        }
        let mut sun_path = virtual_path.into_bytes();
        sun_path.truncate(107);
        sun_path.push(0);
        *c.bound_vpath.lock().unwrap() = Some(sun_path);
        c.bus.notify();
        Ok(())
    }

    /// Mark a bound `AF_UNIX` stream socket as listening.
    pub fn listen_host(&self) -> Result<(), i32> {
        let UnixSocketKind::HostClient(c) = &self.kind else {
            return Err(EINVAL);
        };
        if c.is_dgram {
            return Err(EOPNOTSUPP);
        }
        if c.listener.lock().unwrap().is_none() {
            return Err(EINVAL);
        }
        c.listening.store(true, Ordering::Release);
        c.bus.notify();
        Ok(())
    }

    /// Accept a pending connection on a listening `AF_UNIX` stream socket.
    pub fn accept_host<F>(
        &self,
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<UnixSocketEnd, i32>
    where
        F: Fn() -> bool,
    {
        let UnixSocketKind::HostClient(c) = &self.kind else {
            return Err(EINVAL);
        };
        if c.is_dgram {
            return Err(EOPNOTSUPP);
        }
        if !c.listening.load(Ordering::Acquire) {
            return Err(EINVAL);
        }
        let mut spins = 0u32;
        loop {
            let gen = c.bus.snapshot();
            let res = {
                let g = c.listener.lock().unwrap();
                let Some(ref l) = *g else {
                    return Err(EINVAL);
                };
                l.accept()
            };
            match res {
                Ok((stream, _)) => {
                    return Ok(UnixSocketEnd::from_host_stream(stream, Arc::clone(&c.bus)));
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if nonblocking {
                        return Err(EAGAIN);
                    }
                    if should_interrupt() {
                        return Err(EINTR);
                    }
                    if spins < 16 {
                        spins += 1;
                        std::thread::yield_now();
                    } else {
                        c.bus
                            .wait_until(gen, Some(Instant::now() + Duration::from_millis(2)));
                    }
                }
                Err(e) => return Err(errno::from_io_error(&e)),
            }
        }
    }

    pub fn bound_path(&self) -> Option<Vec<u8>> {
        let UnixSocketKind::HostClient(c) = &self.kind else {
            return None;
        };
        c.bound_vpath.lock().unwrap().clone()
    }

    pub fn is_listening(&self) -> bool {
        let UnixSocketKind::HostClient(c) = &self.kind else {
            return false;
        };
        c.listening.load(Ordering::Acquire)
    }

    pub fn set_passcred(&self, enabled: bool) {
        self.passcred.store(enabled, Ordering::Release);
        if let UnixSocketKind::HostClient(c) = &self.kind {
            c.passcred.store(enabled, Ordering::Release);
        }
    }

    pub fn passcred(&self) -> bool {
        match &self.kind {
            UnixSocketKind::HostClient(c) => {
                c.passcred.load(Ordering::Acquire) || self.passcred.load(Ordering::Acquire)
            }
            _ => self.passcred.load(Ordering::Acquire),
        }
    }

    pub fn push_cred(&self, cred: (i32, u32, u32)) {
        self.tx_creds.lock().unwrap().push_back(cred);
    }

    pub fn pop_cred(&self, peek: bool) -> Option<(i32, u32, u32)> {
        let mut q = self.rx_creds.lock().unwrap();
        if peek {
            q.front().copied()
        } else {
            q.pop_front()
        }
    }

    /// Connect this `AF_UNIX` client socket to a real host Unix domain socket path.
    pub fn connect_host(&self, host_path: &Path) -> Result<(), i32> {
        let UnixSocketKind::HostClient(c) = &self.kind else {
            return Err(EINVAL);
        };
        if c.is_dgram {
            let mut g = c.dgram.lock().unwrap();
            if let Some(ref sock) = *g {
                sock.connect(host_path).map_err(|e| errno::from_io_error(&e))?;
            } else {
                let sock = UnixDatagram::unbound().map_err(|e| errno::from_io_error(&e))?;
                let _ = sock.set_nonblocking(true);
                sock.connect(host_path).map_err(|e| errno::from_io_error(&e))?;
                *g = Some(sock);
            }
            c.bus.notify();
            return Ok(());
        }
        let stream = UnixStream::connect(host_path).map_err(|e| errno::from_io_error(&e))?;
        let _ = stream.set_nonblocking(true);
        *c.stream.lock().unwrap() = Some(stream);
        c.bus.notify();
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn bind_abstract(&self, name: &[u8]) -> Result<(), i32> {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;
        let UnixSocketKind::HostClient(c) = &self.kind else {
            return Err(EINVAL);
        };
        if c.bound_vpath.lock().unwrap().is_some()
            || c.listener.lock().unwrap().is_some()
            || c.dgram.lock().unwrap().is_some()
            || c.stream.lock().unwrap().is_some()
        {
            return Err(EINVAL);
        }
        let addr = SocketAddr::from_abstract_name(name).map_err(|e| errno::from_io_error(&e))?;
        if c.is_dgram {
            let sock = UnixDatagram::bind_addr(&addr).map_err(|e| errno::from_io_error(&e))?;
            let _ = sock.set_nonblocking(true);
            *c.dgram.lock().unwrap() = Some(sock);
        } else {
            let listener = UnixListener::bind_addr(&addr).map_err(|e| errno::from_io_error(&e))?;
            let _ = listener.set_nonblocking(true);
            *c.listener.lock().unwrap() = Some(listener);
        }
        let mut sun_path = Vec::with_capacity(1 + name.len().min(107));
        sun_path.push(0);
        sun_path.extend_from_slice(&name[..name.len().min(107)]);
        *c.bound_vpath.lock().unwrap() = Some(sun_path);
        c.bus.notify();
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn bind_abstract(&self, _name: &[u8]) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    #[cfg(target_os = "linux")]
    pub fn connect_abstract(&self, name: &[u8]) -> Result<(), i32> {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;
        let UnixSocketKind::HostClient(c) = &self.kind else {
            return Err(EINVAL);
        };
        let addr = SocketAddr::from_abstract_name(name).map_err(|e| errno::from_io_error(&e))?;
        if c.is_dgram {
            let mut g = c.dgram.lock().unwrap();
            if let Some(ref sock) = *g {
                sock.connect_addr(&addr).map_err(|e| errno::from_io_error(&e))?;
            } else {
                let sock = UnixDatagram::unbound().map_err(|e| errno::from_io_error(&e))?;
                let _ = sock.set_nonblocking(true);
                sock.connect_addr(&addr).map_err(|e| errno::from_io_error(&e))?;
                *g = Some(sock);
            }
            c.bus.notify();
            return Ok(());
        }
        let stream = UnixStream::connect_addr(&addr).map_err(|e| errno::from_io_error(&e))?;
        let _ = stream.set_nonblocking(true);
        *c.stream.lock().unwrap() = Some(stream);
        c.bus.notify();
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn connect_abstract(&self, _name: &[u8]) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// Return the connected host raw FD for kernel `SCM_RIGHTS` sendmsg/recvmsg.
    /// Supports both `HostClient` and OS-backed `OsStream`/`OsDgram` socketpairs
    /// (provided no bytes were pre-buffered in `peek_buf`).
    pub fn scm_raw_fd(&self) -> Option<i32> {
        match &self.kind {
            UnixSocketKind::HostClient(c) => {
                if let Some(ref s) = *c.stream.lock().unwrap() {
                    return Some(s.as_raw_fd());
                }
                if let Some(ref d) = *c.dgram.lock().unwrap() {
                    return Some(d.as_raw_fd());
                }
                None
            }
            UnixSocketKind::OsStream(s) => {
                if s.peek_buf.lock().unwrap().is_empty() {
                    Some(s.stream.as_raw_fd())
                } else {
                    None
                }
            }
            UnixSocketKind::OsDgram(d) => {
                if d.peek_buf.lock().unwrap().is_empty() {
                    Some(d.sock.as_raw_fd())
                } else {
                    None
                }
            }
            UnixSocketKind::InMem(_) => None,
        }
    }

    /// Return the connected host raw FD if this is a connected `HostClient` Unix socket.
    pub fn host_client_raw_fd(&self) -> Option<i32> {
        let UnixSocketKind::HostClient(c) = &self.kind else {
            return None;
        };
        if let Some(ref s) = *c.stream.lock().unwrap() {
            return Some(s.as_raw_fd());
        }
        if let Some(ref d) = *c.dgram.lock().unwrap() {
            return Some(d.as_raw_fd());
        }
        None
    }

    pub fn any_raw_fd(&self) -> Option<i32> {
        match &self.kind {
            UnixSocketKind::HostClient(c) => {
                if let Some(ref s) = *c.stream.lock().unwrap() {
                    return Some(s.as_raw_fd());
                }
                if let Some(ref l) = *c.listener.lock().unwrap() {
                    return Some(l.as_raw_fd());
                }
                if let Some(ref d) = *c.dgram.lock().unwrap() {
                    return Some(d.as_raw_fd());
                }
                None
            }
            UnixSocketKind::OsStream(s) => Some(s.stream.as_raw_fd()),
            UnixSocketKind::OsDgram(d) => Some(d.sock.as_raw_fd()),
            UnixSocketKind::InMem(_) => None,
        }
    }

    /// Export raw OS FD + subtype tag for cross-process Darwin `posix_spawn("--fork-child")`.
    /// Returns `(raw_fd, tag)` where `tag`:
    /// 0 = OsStream, 1 = OsSeqpacket, 2 = OsDgram, 3 = HostStream, 4 = HostListener,
    /// 5 = HostDgram, 6 = HostSeqpacket.
    pub fn fork_export_info(&self) -> Option<(i32, u8)> {
        match &self.kind {
            UnixSocketKind::OsStream(s) => Some((
                s.stream.as_raw_fd(),
                if s.is_seqpacket { 1 } else { 0 },
            )),
            UnixSocketKind::OsDgram(d) => Some((d.sock.as_raw_fd(), 2)),
            UnixSocketKind::HostClient(c) => {
                if let Some(ref s) = *c.stream.lock().unwrap() {
                    return Some((s.as_raw_fd(), if c.is_seqpacket { 6 } else { 3 }));
                }
                if let Some(ref l) = *c.listener.lock().unwrap() {
                    return Some((l.as_raw_fd(), 4));
                }
                if let Some(ref d) = *c.dgram.lock().unwrap() {
                    return Some((d.as_raw_fd(), 5));
                }
                None
            }
            UnixSocketKind::InMem(_) => None,
        }
    }

    /// Reconstruct an `OsStream` / `OsSeqpacket` `UnixSocketEnd` in a fork child.
    pub fn from_fork_os_stream(stream: UnixStream, is_seqpacket: bool, bus: Arc<EventBus>) -> Self {
        let _ = stream.set_nonblocking(true);
        Self {
            kind: UnixSocketKind::OsStream(Arc::new(OsUnixStreamEnd {
                stream,
                is_seqpacket,
                peek_buf: Mutex::new(VecDeque::new()),
                eof: AtomicBool::new(false),
                rd_closed: AtomicBool::new(false),
                wr_closed: AtomicBool::new(false),
                seq: AtomicU64::new(0),
                bus,
            })),
            passcred: Arc::new(AtomicBool::new(false)),
            rx_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_peer_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_rights: Arc::new(Mutex::new(VecDeque::new())),
            rx_rights: Arc::new(Mutex::new(VecDeque::new())),
            tx_creds: Arc::new(Mutex::new(VecDeque::new())),
            rx_creds: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Reconstruct an `OsDgram` `UnixSocketEnd` in a fork child.
    pub fn from_fork_os_dgram(sock: UnixDatagram, bus: Arc<EventBus>) -> Self {
        let _ = sock.set_nonblocking(true);
        Self {
            kind: UnixSocketKind::OsDgram(Arc::new(OsUnixDgramEnd {
                sock,
                peek_buf: Mutex::new(VecDeque::new()),
                rd_closed: AtomicBool::new(false),
                wr_closed: AtomicBool::new(false),
                seq: AtomicU64::new(0),
                bus,
            })),
            passcred: Arc::new(AtomicBool::new(false)),
            rx_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_peer_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_rights: Arc::new(Mutex::new(VecDeque::new())),
            rx_rights: Arc::new(Mutex::new(VecDeque::new())),
            tx_creds: Arc::new(Mutex::new(VecDeque::new())),
            rx_creds: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Reconstruct a connected `HostClient` stream `UnixSocketEnd` in a fork child.
    pub fn from_fork_host_stream(stream: UnixStream, bus: Arc<EventBus>) -> Self {
        Self::from_host_stream_typed(stream, false, bus)
    }

    /// Reconstruct a connected `HostClient` seqpacket `UnixSocketEnd` in a fork child.
    pub fn from_fork_host_seqpacket(stream: UnixStream, bus: Arc<EventBus>) -> Self {
        Self::from_host_stream_typed(stream, true, bus)
    }

    /// Reconstruct a listening `HostClient` `UnixSocketEnd` in a fork child.
    pub fn from_fork_host_listener(listener: UnixListener, bus: Arc<EventBus>) -> Self {
        let _ = listener.set_nonblocking(true);
        Self {
            kind: UnixSocketKind::HostClient(Arc::new(HostUnixClient {
                is_dgram: false,
                is_seqpacket: false,
                passcred: AtomicBool::new(false),
                listening: AtomicBool::new(true),
                rd_closed: AtomicBool::new(false),
                wr_closed: AtomicBool::new(false),
                bound_vpath: Mutex::new(None),
                stream: Mutex::new(None),
                listener: Mutex::new(Some(listener)),
                dgram: Mutex::new(None),
                inet_addrs: None,
                seq: AtomicU64::new(0),
                bus,
            })),
            passcred: Arc::new(AtomicBool::new(false)),
            rx_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_peer_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_rights: Arc::new(Mutex::new(VecDeque::new())),
            rx_rights: Arc::new(Mutex::new(VecDeque::new())),
            tx_creds: Arc::new(Mutex::new(VecDeque::new())),
            rx_creds: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Reconstruct a `HostClient` datagram `UnixSocketEnd` in a fork child.
    pub fn from_fork_host_dgram(dgram: UnixDatagram, bus: Arc<EventBus>) -> Self {
        Self::from_host_dgram(dgram, bus)
    }

    /// Wrap a cross-fork bridged TCP loopback `UnixStream` with its IPv4/IPv6 addresses.
    pub fn from_bridged_tcp(
        stream: UnixStream,
        local_addr: std::net::SocketAddr,
        peer_addr: std::net::SocketAddr,
        bus: Arc<EventBus>,
    ) -> Self {
        let _ = stream.set_nonblocking(true);
        Self {
            kind: UnixSocketKind::HostClient(Arc::new(HostUnixClient {
                is_dgram: false,
                is_seqpacket: false,
                passcred: AtomicBool::new(false),
                listening: AtomicBool::new(false),
                rd_closed: AtomicBool::new(false),
                wr_closed: AtomicBool::new(false),
                bound_vpath: Mutex::new(None),
                stream: Mutex::new(Some(stream)),
                listener: Mutex::new(None),
                dgram: Mutex::new(None),
                inet_addrs: Some((local_addr, peer_addr)),
                seq: AtomicU64::new(0),
                bus,
            })),
            passcred: Arc::new(AtomicBool::new(false)),
            rx_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_peer_bpf_prog: Arc::new(AtomicU32::new(0)),
            tx_rights: Arc::new(Mutex::new(VecDeque::new())),
            rx_rights: Arc::new(Mutex::new(VecDeque::new())),
            tx_creds: Arc::new(Mutex::new(VecDeque::new())),
            rx_creds: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Return `(local_addr, peer_addr)` if this socket is a cross-fork bridged TCP stream.
    pub fn inet_addrs(&self) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
        match &self.kind {
            UnixSocketKind::HostClient(c) => c.inet_addrs,
            _ => None,
        }
    }

    /// Increment the activity sequence counter for a `HostClient` socket so `EPOLLET`
    /// detects subsequent readiness edges after data is consumed or written.
    pub fn bump_host_seq(&self) {
        if let UnixSocketKind::HostClient(c) = &self.kind {
            c.seq.fetch_add(1, Ordering::Release);
            c.bus.notify();
        }
    }

    pub fn is_host_client(&self) -> bool {
        matches!(self.kind, UnixSocketKind::HostClient(_))
    }

    pub fn push_rights(&self, fds: Vec<Box<dyn Any + Send>>) {
        if !fds.is_empty() {
            self.tx_rights.lock().unwrap().push_back(fds);
        }
    }

    pub fn pop_rights(&self, peek: bool) -> Option<Vec<Box<dyn Any + Send>>> {
        if peek {
            return None;
        }
        self.rx_rights.lock().unwrap().pop_front()
    }

    pub fn is_dgram(&self) -> bool {
        match &self.kind {
            UnixSocketKind::OsStream(_) => false,
            UnixSocketKind::OsDgram(_) => true,
            UnixSocketKind::HostClient(c) => c.is_dgram,
            UnixSocketKind::InMem(inner) => {
                matches!(inner.rx.state.lock().unwrap().queue, UnixQueue::Dgram(_))
            }
        }
    }

    pub fn is_seqpacket(&self) -> bool {
        matches!(&self.kind, UnixSocketKind::OsStream(s) if s.is_seqpacket)
            || matches!(&self.kind, UnixSocketKind::HostClient(c) if c.is_seqpacket)
    }

    pub fn try_clone(&self) -> Self {
        let kind = match &self.kind {
            UnixSocketKind::OsStream(s) => UnixSocketKind::OsStream(Arc::clone(s)),
            UnixSocketKind::OsDgram(d) => UnixSocketKind::OsDgram(Arc::clone(d)),
            UnixSocketKind::HostClient(c) => UnixSocketKind::HostClient(Arc::clone(c)),
            UnixSocketKind::InMem(inner) => {
                *inner.refs.lock().unwrap() += 1;
                UnixSocketKind::InMem(Arc::clone(inner))
            }
        };
        Self {
            kind,
            passcred: Arc::clone(&self.passcred),
            rx_bpf_prog: Arc::clone(&self.rx_bpf_prog),
            tx_peer_bpf_prog: Arc::clone(&self.tx_peer_bpf_prog),
            tx_rights: Arc::clone(&self.tx_rights),
            rx_rights: Arc::clone(&self.rx_rights),
            tx_creds: Arc::clone(&self.tx_creds),
            rx_creds: Arc::clone(&self.rx_creds),
        }
    }

    pub fn link_bpf_peers(a: &mut Self, b: &mut Self) {
        a.tx_peer_bpf_prog = Arc::clone(&b.rx_bpf_prog);
        b.tx_peer_bpf_prog = Arc::clone(&a.rx_bpf_prog);
    }

    pub fn set_rx_bpf_prog(&self, prog_id: u32) {
        self.rx_bpf_prog.store(prog_id, Ordering::Release);
    }

    pub fn rx_bpf_prog(&self) -> Option<u32> {
        let id = self.rx_bpf_prog.load(Ordering::Acquire);
        if id == 0 {
            None
        } else {
            Some(id)
        }
    }

    pub fn peer_rx_bpf_prog(&self) -> Option<u32> {
        let id = self.tx_peer_bpf_prog.load(Ordering::Acquire);
        if id != 0 {
            Some(id)
        } else {
            None
        }
    }

    /// Receive a datagram from a host `AF_UNIX` `SOCK_DGRAM` socket along with the
    /// sender's host pathname (if bound), for `recvfrom(2)` (`bind05`).
    pub fn recv_from_host_dgram<F>(
        &self,
        out: &mut [u8],
        nonblocking: bool,
        should_interrupt: F,
    ) -> Option<Result<(usize, Option<PathBuf>), i32>>
    where
        F: Fn() -> bool,
    {
        let UnixSocketKind::HostClient(c) = &self.kind else {
            return None;
        };
        if !c.is_dgram {
            return None;
        }
        let mut spins = 0u32;
        loop {
            let gen = c.bus.snapshot();
            let read_res = {
                let g = c.dgram.lock().unwrap();
                let Some(ref d) = *g else {
                    return Some(Err(ENOTCONN));
                };
                d.recv_from(out)
            };
            match read_res {
                Ok((n, addr)) => {
                    let peer = addr.as_pathname().map(Path::to_path_buf);
                    return Some(Ok((n, peer)));
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock
                        || errno::from_io_error(&e) == hypercage_abi::errno::ENOBUFS =>
                {
                    if nonblocking {
                        return Some(Err(EAGAIN));
                    }
                    if should_interrupt() {
                        return Some(Err(EINTR));
                    }
                    if spins < 16 {
                        spins += 1;
                        std::thread::yield_now();
                    } else {
                        c.bus
                            .wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                    }
                }
                Err(e) => return Some(Err(errno::from_io_error(&e))),
            }
        }
    }

    pub fn is_connected_stream(&self) -> bool {
        match &self.kind {
            UnixSocketKind::OsStream(_) => true,
            UnixSocketKind::HostClient(c) => !c.is_dgram && c.stream.lock().unwrap().is_some(),
            UnixSocketKind::InMem(inner) => {
                matches!(inner.rx.state.lock().unwrap().queue, UnixQueue::Stream(_))
            }
            UnixSocketKind::OsDgram(_) => false,
        }
    }

    pub fn read(&self, out: &mut [u8], nonblocking: bool) -> Result<usize, i32> {
        self.read_interruptible(out, nonblocking, || false)
    }

    pub fn read_interruptible<F>(
        &self,
        out: &mut [u8],
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        self.read_with_flags(out, nonblocking, false, false, should_interrupt)
            .map(|(n, _)| n)
    }

    /// Receive bytes from this Unix socket supporting `MSG_PEEK` and `MSG_TRUNC`.
    /// Returns `(return_len, truncated)`: for `SOCK_DGRAM`, `return_len` is the full
    /// packet length when `trunc == true` (Linux `MSG_TRUNC`), and `truncated` indicates
    /// whether the packet exceeded `out.len()`.
    pub fn read_with_flags<F>(
        &self,
        out: &mut [u8],
        nonblocking: bool,
        peek: bool,
        trunc: bool,
        should_interrupt: F,
    ) -> Result<(usize, bool), i32>
    where
        F: Fn() -> bool,
    {
        match &self.kind {
            UnixSocketKind::HostClient(c) => {
                if out.is_empty() && !c.is_dgram {
                    return Ok((0, false));
                }
                let mut spins = 0u32;
                loop {
                    let gen = c.bus.snapshot();
                    let read_res = if c.is_dgram {
                        let g = c.dgram.lock().unwrap();
                        let Some(ref d) = *g else {
                            return Err(ENOTCONN);
                        };
                        d.recv(out)
                    } else {
                        let g = c.stream.lock().unwrap();
                        let Some(ref s) = *g else {
                            return Err(ENOTCONN);
                        };
                        (&*s).read(out)
                    };
                    match read_res {
                        Ok(n) => {
                            if !peek {
                                c.seq.fetch_add(1, Ordering::Release);
                                c.bus.notify();
                            }
                            return Ok((n, false));
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if e.kind() == ErrorKind::WouldBlock
                                || errno::from_io_error(&e) == hypercage_abi::errno::ENOBUFS =>
                        {
                            if nonblocking {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(EINTR);
                            }
                            if spins < 16 {
                                spins += 1;
                                std::thread::yield_now();
                            } else {
                                c.bus
                                    .wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                            }
                        }
                        Err(e) => return Err(errno::from_io_error(&e)),
                    }
                }
            }
            UnixSocketKind::OsStream(s) => {
                if s.is_seqpacket {
                    let mut spins = 0u32;
                    loop {
                        {
                            let mut q = s.peek_buf.lock().unwrap();
                            if q.len() >= 4 {
                                let msg_len = u32::from_le_bytes([q[0], q[1], q[2], q[3]]) as usize;
                                if q.len() >= 4 + msg_len {
                                    let n = out.len().min(msg_len);
                                    let was_trunc = msg_len > out.len();
                                    for (i, dst) in out[..n].iter_mut().enumerate() {
                                        *dst = q[4 + i];
                                    }
                                    if !peek {
                                        q.drain(..4 + msg_len);
                                        drop(q);
                                        s.bus.notify();
                                    }
                                    let ret_n = if trunc { msg_len } else { n };
                                    return Ok((ret_n, was_trunc));
                                }
                            }
                        }
                        if s.eof.load(Ordering::Acquire) || s.rd_closed.load(Ordering::Acquire) {
                            return Ok((0, false));
                        }
                        let gen = s.bus.snapshot();
                        let mut tmp = [0u8; 4096];
                        match (&s.stream).read(&mut tmp) {
                            Ok(0) => {
                                s.eof.store(true, Ordering::Release);
                                s.bus.notify();
                                return Ok((0, false));
                            }
                            Ok(n) => {
                                s.peek_buf.lock().unwrap().extend(&tmp[..n]);
                                s.seq.fetch_add(1, Ordering::Release);
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                if nonblocking {
                                    return Err(EAGAIN);
                                }
                                if should_interrupt() {
                                    return Err(EINTR);
                                }
                                if spins < 16 {
                                    spins += 1;
                                    std::thread::yield_now();
                                } else {
                                    s.bus.wait_until(
                                        gen,
                                        Some(Instant::now() + Duration::from_millis(1)),
                                    );
                                }
                            }
                            Err(e) => return Err(errno::from_io_error(&e)),
                        }
                    }
                }
                if out.is_empty() {
                    return Ok((0, false));
                }
                let mut spins = 0u32;
                loop {
                    {
                        let mut q = s.peek_buf.lock().unwrap();
                        if !q.is_empty() {
                            let n = out.len().min(q.len());
                            if peek {
                                for (i, dst) in out[..n].iter_mut().enumerate() {
                                    *dst = q[i];
                                }
                            } else {
                                for dst in &mut out[..n] {
                                    *dst = q.pop_front().unwrap();
                                }
                                drop(q);
                                s.bus.notify();
                            }
                            return Ok((n, false));
                        }
                    }
                    if s.eof.load(Ordering::Acquire) || s.rd_closed.load(Ordering::Acquire) {
                        return Ok((0, false));
                    }
                    let gen = s.bus.snapshot();
                    let mut tmp = vec![0u8; out.len().max(4096)];
                    let read_res = if peek {
                        (&s.stream).read(&mut tmp)
                    } else {
                        (&s.stream).read(out)
                    };
                    match read_res {
                        Ok(0) => {
                            s.eof.store(true, Ordering::Release);
                            s.bus.notify();
                            return Ok((0, false));
                        }
                        Ok(n) => {
                            if peek {
                                let copy_n = n.min(out.len());
                                out[..copy_n].copy_from_slice(&tmp[..copy_n]);
                                s.peek_buf.lock().unwrap().extend(&tmp[..n]);
                                return Ok((copy_n, false));
                            }
                            s.bus.notify();
                            return Ok((n, false));
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if e.kind() == ErrorKind::WouldBlock
                                || errno::from_io_error(&e) == hypercage_abi::errno::ENOBUFS =>
                        {
                            if nonblocking {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(EINTR);
                            }
                            if spins < 16 {
                                spins += 1;
                                std::thread::yield_now();
                            } else {
                                s.bus
                                    .wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                            }
                        }
                        Err(e) => return Err(errno::from_io_error(&e)),
                    }
                }
            }
            UnixSocketKind::OsDgram(d) => {
                let mut spins = 0u32;
                loop {
                    {
                        let mut q = d.peek_buf.lock().unwrap();
                        if !q.is_empty() {
                            let pkt_len = q.front().unwrap().len();
                            let n = out.len().min(pkt_len);
                            let was_trunc = pkt_len > out.len();
                            if peek {
                                out[..n].copy_from_slice(&q.front().unwrap()[..n]);
                            } else {
                                let pkt = q.pop_front().unwrap();
                                out[..n].copy_from_slice(&pkt[..n]);
                                drop(q);
                                d.bus.notify();
                            }
                            let ret_n = if trunc { pkt_len } else { n };
                            return Ok((ret_n, was_trunc));
                        }
                    }
                    if d.rd_closed.load(Ordering::Acquire) {
                        return Ok((0, false));
                    }
                    let gen = d.bus.snapshot();
                    let mut pkt_buf = vec![0u8; 65536];
                    match d.sock.recv(&mut pkt_buf) {
                        Ok(pkt_len) => {
                            let n = out.len().min(pkt_len);
                            let was_trunc = pkt_len > out.len();
                            out[..n].copy_from_slice(&pkt_buf[..n]);
                            if peek {
                                pkt_buf.truncate(pkt_len);
                                d.peek_buf.lock().unwrap().push_back(pkt_buf);
                            } else {
                                d.bus.notify();
                            }
                            let ret_n = if trunc { pkt_len } else { n };
                            return Ok((ret_n, was_trunc));
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if e.kind() == ErrorKind::WouldBlock
                                || errno::from_io_error(&e) == hypercage_abi::errno::ENOBUFS =>
                        {
                            if nonblocking {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(EINTR);
                            }
                            if spins < 16 {
                                spins += 1;
                                std::thread::yield_now();
                            } else {
                                d.bus
                                    .wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                            }
                        }
                        Err(e) => return Err(errno::from_io_error(&e)),
                    }
                }
            }
            UnixSocketKind::InMem(inner) => {
                let mut st = inner.rx.state.lock().unwrap();
                loop {
                    match &mut st.queue {
                        UnixQueue::Stream(q) if !q.is_empty() => {
                            let n = out.len().min(q.len());
                            if peek {
                                for (i, b) in out[..n].iter_mut().enumerate() {
                                    *b = q[i];
                                }
                            } else {
                                for b in &mut out[..n] {
                                    *b = q.pop_front().unwrap();
                                }
                                inner.rx.cvar.notify_all();
                                drop(st);
                                inner.rx.bus.notify();
                            }
                            return Ok((n, false));
                        }
                        UnixQueue::Dgram(q) if !q.is_empty() => {
                            let pkt_len = q.front().unwrap().len();
                            let n = out.len().min(pkt_len);
                            let was_trunc = pkt_len > out.len();
                            if peek {
                                out[..n].copy_from_slice(&q.front().unwrap()[..n]);
                            } else {
                                let pkt = q.pop_front().unwrap();
                                out[..n].copy_from_slice(&pkt[..n]);
                                inner.rx.cvar.notify_all();
                                drop(st);
                                inner.rx.bus.notify();
                            }
                            let ret_n = if trunc { pkt_len } else { n };
                            return Ok((ret_n, was_trunc));
                        }
                        _ => {
                            if st.writer_closed || st.reader_closed {
                                return Ok((0, false));
                            }
                            if nonblocking {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(EINTR);
                            }
                            let (g, _) = inner
                                .rx
                                .cvar
                                .wait_timeout(st, Duration::from_millis(5))
                                .unwrap();
                            st = g;
                        }
                    }
                }
            }
        }
    }

    pub fn write(&self, data: &[u8], nonblocking: bool) -> Result<usize, i32> {
        self.write_interruptible(data, nonblocking, || false)
    }

    pub fn write_interruptible<F>(
        &self,
        data: &[u8],
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        match &self.kind {
            UnixSocketKind::HostClient(c) => {
                if data.is_empty() && !c.is_dgram {
                    return Ok(0);
                }
                let mut spins = 0u32;
                loop {
                    let gen = c.bus.snapshot();
                    let write_res = if c.is_dgram {
                        let g = c.dgram.lock().unwrap();
                        let Some(ref d) = *g else {
                            return Err(ENOTCONN);
                        };
                        d.send(data)
                    } else {
                        let g = c.stream.lock().unwrap();
                        let Some(ref s) = *g else {
                            return Err(ENOTCONN);
                        };
                        (&*s).write(data)
                    };
                    match write_res {
                        Ok(n) => {
                            c.seq.fetch_add(1, Ordering::Release);
                            c.bus.notify();
                            return Ok(n);
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                            ) =>
                        {
                            return Err(EPIPE);
                        }
                        Err(e)
                            if e.kind() == ErrorKind::WouldBlock
                                || errno::from_io_error(&e) == hypercage_abi::errno::ENOBUFS =>
                        {
                            if nonblocking {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(EINTR);
                            }
                            if spins < 16 {
                                spins += 1;
                                std::thread::yield_now();
                            } else {
                                c.bus
                                    .wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                            }
                        }
                        Err(e) => return Err(errno::from_io_error(&e)),
                    }
                }
            }
            UnixSocketKind::OsStream(s) => {
                if s.wr_closed.load(Ordering::Acquire) {
                    return Err(EPIPE);
                }
                if s.is_seqpacket {
                    let Ok(len_u32) = u32::try_from(data.len()) else {
                        return Err(EINVAL);
                    };
                    let mut frame = Vec::with_capacity(4 + data.len());
                    frame.extend_from_slice(&len_u32.to_le_bytes());
                    frame.extend_from_slice(data);
                    let mut written = 0usize;
                    let mut spins = 0u32;
                    while written < frame.len() {
                        let gen = s.bus.snapshot();
                        match (&s.stream).write(&frame[written..]) {
                            Ok(0) => return Err(EPIPE),
                            Ok(n) => {
                                written += n;
                                s.bus.notify();
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                                ) =>
                            {
                                return Err(EPIPE);
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                if nonblocking && written == 0 {
                                    return Err(EAGAIN);
                                }
                                if should_interrupt() && written == 0 {
                                    return Err(EINTR);
                                }
                                if spins < 16 {
                                    spins += 1;
                                    std::thread::yield_now();
                                } else {
                                    s.bus.wait_until(
                                        gen,
                                        Some(Instant::now() + Duration::from_millis(1)),
                                    );
                                }
                            }
                            Err(e) => return Err(errno::from_io_error(&e)),
                        }
                    }
                    return Ok(data.len());
                }
                if data.is_empty() {
                    return Ok(0);
                }
                let mut spins = 0u32;
                loop {
                    let gen = s.bus.snapshot();
                    match (&s.stream).write(data) {
                        Ok(n) => {
                            s.bus.notify();
                            return Ok(n);
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                            ) =>
                        {
                            return Err(EPIPE);
                        }
                        Err(e)
                            if e.kind() == ErrorKind::WouldBlock
                                || errno::from_io_error(&e) == hypercage_abi::errno::ENOBUFS =>
                        {
                            if nonblocking {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(EINTR);
                            }
                            if spins < 16 {
                                spins += 1;
                                std::thread::yield_now();
                            } else {
                                s.bus
                                    .wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                            }
                        }
                        Err(e) => return Err(errno::from_io_error(&e)),
                    }
                }
            }
            UnixSocketKind::OsDgram(d) => {
                if d.wr_closed.load(Ordering::Acquire) {
                    return Err(EPIPE);
                }
                let mut spins = 0u32;
                loop {
                    let gen = d.bus.snapshot();
                    match d.sock.send(data) {
                        Ok(n) => {
                            d.bus.notify();
                            return Ok(n);
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::BrokenPipe
                                    | ErrorKind::ConnectionReset
                                    | ErrorKind::ConnectionRefused
                            ) =>
                        {
                            return Err(EPIPE);
                        }
                        Err(e)
                            if e.kind() == ErrorKind::WouldBlock
                                || errno::from_io_error(&e) == hypercage_abi::errno::ENOBUFS =>
                        {
                            if nonblocking {
                                return Err(EAGAIN);
                            }
                            if should_interrupt() {
                                return Err(EINTR);
                            }
                            if spins < 16 {
                                spins += 1;
                                std::thread::yield_now();
                            } else {
                                d.bus
                                    .wait_until(gen, Some(Instant::now() + Duration::from_millis(1)));
                            }
                        }
                        Err(e) => return Err(errno::from_io_error(&e)),
                    }
                }
            }
            UnixSocketKind::InMem(inner) => {
                let mut st = inner.tx.state.lock().unwrap();
                loop {
                    if st.reader_closed || st.writer_closed {
                        return Err(EPIPE);
                    }
                    match &mut st.queue {
                        UnixQueue::Stream(q) => {
                            if q.len() < UNIX_SOCK_CAPACITY {
                                let space = UNIX_SOCK_CAPACITY - q.len();
                                let n = data.len().min(space);
                                q.extend(&data[..n]);
                                st.seq = st.seq.wrapping_add(1);
                                inner.tx.cvar.notify_all();
                                drop(st);
                                inner.tx.bus.notify();
                                return Ok(n);
                            }
                        }
                        UnixQueue::Dgram(q) => {
                            if q.len() < 256 {
                                q.push_back(data.to_vec());
                                st.seq = st.seq.wrapping_add(1);
                                inner.tx.cvar.notify_all();
                                drop(st);
                                inner.tx.bus.notify();
                                return Ok(data.len());
                            }
                        }
                    }
                    if nonblocking {
                        return Err(EAGAIN);
                    }
                    if should_interrupt() {
                        return Err(EINTR);
                    }
                    let (g, _) = inner
                        .tx
                        .cvar
                        .wait_timeout(st, Duration::from_millis(5))
                        .unwrap();
                    st = g;
                }
            }
        }
    }

    pub fn shutdown(&self, how: i32) -> Result<(), i32> {
        let shut = match how {
            0 => Shutdown::Read,
            1 => Shutdown::Write,
            2 => Shutdown::Both,
            _ => return Err(EINVAL),
        };
        match &self.kind {
            UnixSocketKind::HostClient(c) => {
                if let Some(ref s) = *c.stream.lock().unwrap() {
                    s.shutdown(shut).map_err(|e| errno::from_io_error(&e))?;
                    if matches!(how, 0 | 2) {
                        c.rd_closed.store(true, Ordering::Release);
                    }
                    if matches!(how, 1 | 2) {
                        c.wr_closed.store(true, Ordering::Release);
                    }
                    c.seq.fetch_add(1, Ordering::AcqRel);
                    c.bus.notify();
                } else if let Some(ref d) = *c.dgram.lock().unwrap() {
                    d.shutdown(shut).map_err(|e| errno::from_io_error(&e))?;
                    if matches!(how, 0 | 2) {
                        c.rd_closed.store(true, Ordering::Release);
                    }
                    if matches!(how, 1 | 2) {
                        c.wr_closed.store(true, Ordering::Release);
                    }
                    c.seq.fetch_add(1, Ordering::AcqRel);
                    c.bus.notify();
                } else if c.listener.lock().unwrap().is_some() {
                    c.bus.notify();
                } else {
                    return Err(ENOTCONN);
                }
            }
            UnixSocketKind::OsStream(s) => {
                if matches!(how, 0 | 2) {
                    s.rd_closed.store(true, Ordering::Release);
                }
                if matches!(how, 1 | 2) {
                    s.wr_closed.store(true, Ordering::Release);
                }
                let _ = s.stream.shutdown(shut);
                s.bus.notify();
            }
            UnixSocketKind::OsDgram(d) => {
                if matches!(how, 0 | 2) {
                    d.rd_closed.store(true, Ordering::Release);
                }
                if matches!(how, 1 | 2) {
                    d.wr_closed.store(true, Ordering::Release);
                }
                let _ = d.sock.shutdown(shut);
                d.bus.notify();
            }
            UnixSocketKind::InMem(inner) => match how {
                0 => {
                    inner.rx.state.lock().unwrap().reader_closed = true;
                    inner.rx.cvar.notify_all();
                    inner.rx.bus.notify();
                }
                1 => {
                    inner.tx.state.lock().unwrap().writer_closed = true;
                    inner.tx.cvar.notify_all();
                    inner.tx.bus.notify();
                }
                2 => {
                    inner.rx.state.lock().unwrap().reader_closed = true;
                    inner.rx.cvar.notify_all();
                    inner.tx.state.lock().unwrap().writer_closed = true;
                    inner.tx.cvar.notify_all();
                    inner.rx.bus.notify();
                }
                _ => return Err(EINVAL),
            },
        }
        Ok(())
    }

    pub fn readable_bytes(&self) -> usize {
        match &self.kind {
            UnixSocketKind::HostClient(_) => 0,
            UnixSocketKind::OsStream(s) => s.probe_into_peek().0,
            UnixSocketKind::OsDgram(d) => d.probe_into_peek().0,
            UnixSocketKind::InMem(inner) => {
                let rx = inner.rx.state.lock().unwrap();
                match &rx.queue {
                    UnixQueue::Stream(q) => q.len(),
                    UnixQueue::Dgram(q) => q.front().map_or(0, Vec::len),
                }
            }
        }
    }

    pub fn poll_readiness(&self) -> u32 {
        self.poll_readiness_with_seq().0
    }

    pub fn poll_readiness_with_backend(
        &self,
        backend: Option<&Arc<dyn HostFileLockBackend>>,
    ) -> (u32, u64) {
        if let UnixSocketKind::HostClient(c) = &self.kind {
            let seq = c.seq.load(Ordering::Acquire);
            let rd_shut = c.rd_closed.load(Ordering::Acquire);
            if let Some(ref s) = *c.stream.lock().unwrap() {
                let mut mask = if let Some(bk) = backend {
                    bk.poll_raw_fd(s.as_raw_fd(), POLLIN | POLLOUT | POLLRDHUP)
                } else {
                    POLLOUT
                };
                if rd_shut {
                    mask |= POLLIN | POLLRDHUP;
                }
                return (mask, seq);
            }
            if let Some(ref l) = *c.listener.lock().unwrap() {
                let mask = if let Some(bk) = backend {
                    bk.poll_raw_fd(l.as_raw_fd(), POLLIN)
                } else {
                    0
                };
                return (mask, seq);
            }
            if let Some(ref d) = *c.dgram.lock().unwrap() {
                let mut mask = if let Some(bk) = backend {
                    bk.poll_raw_fd(d.as_raw_fd(), POLLIN | POLLOUT | POLLRDHUP)
                } else {
                    POLLOUT
                };
                if rd_shut {
                    mask |= POLLIN | POLLRDHUP;
                }
                return (mask, seq);
            }
            return (POLLOUT | POLLHUP, seq);
        }
        self.poll_readiness_with_seq()
    }

    pub fn poll_readiness_with_seq(&self) -> (u32, u64) {
        match &self.kind {
            UnixSocketKind::HostClient(c) => {
                let rd_shut = c.rd_closed.load(Ordering::Acquire);
                if c.stream.lock().unwrap().is_some() {
                    let mut mask = POLLOUT;
                    if rd_shut {
                        mask |= POLLIN | POLLRDHUP;
                    }
                    (mask, c.seq.load(Ordering::Acquire))
                } else {
                    (POLLOUT | POLLHUP, c.seq.load(Ordering::Acquire))
                }
            }
            UnixSocketKind::OsStream(s) => {
                let (len, eof, seq) = s.probe_into_peek();
                let mut mask = 0u32;
                if len > 0 {
                    mask |= POLLIN;
                }
                if eof {
                    mask |= POLLHUP | POLLRDHUP;
                }
                if s.rd_closed.load(Ordering::Acquire) {
                    mask |= POLLIN | POLLRDHUP;
                }
                if !s.wr_closed.load(Ordering::Acquire) && !eof {
                    mask |= POLLOUT;
                }
                (mask, seq)
            }
            UnixSocketKind::OsDgram(d) => {
                let (len, seq) = d.probe_into_peek();
                let mut mask = 0u32;
                if len > 0 {
                    mask |= POLLIN;
                }
                if !d.wr_closed.load(Ordering::Acquire) {
                    mask |= POLLOUT;
                }
                (mask, seq)
            }
            UnixSocketKind::InMem(inner) => {
                let mut mask = 0u32;
                let rx_seq;
                {
                    let rx = inner.rx.state.lock().unwrap();
                    rx_seq = rx.seq;
                    let has_data = match &rx.queue {
                        UnixQueue::Stream(q) => !q.is_empty(),
                        UnixQueue::Dgram(q) => !q.is_empty(),
                    };
                    if has_data {
                        mask |= POLLIN;
                    }
                    if rx.writer_closed {
                        mask |= POLLHUP;
                    }
                }
                {
                    let tx = inner.tx.state.lock().unwrap();
                    if tx.reader_closed {
                        mask |= POLLERR | POLLHUP;
                    } else {
                        let writable = match &tx.queue {
                            UnixQueue::Stream(q) => q.len() < UNIX_SOCK_CAPACITY,
                            UnixQueue::Dgram(q) => q.len() < 256,
                        };
                        if writable {
                            mask |= POLLOUT;
                        }
                    }
                }
                (mask, rx_seq)
            }
        }
    }
}

impl Drop for UnixSocketEnd {
    fn drop(&mut self) {
        if let UnixSocketKind::InMem(inner) = &self.kind {
            let mut refs = inner.refs.lock().unwrap();
            *refs = refs.saturating_sub(1);
            if *refs == 0 {
                inner.tx.state.lock().unwrap().writer_closed = true;
                inner.tx.cvar.notify_all();
                inner.rx.state.lock().unwrap().reader_closed = true;
                inner.rx.cvar.notify_all();
                inner.rx.bus.notify();
            }
        }
    }
}

// ============================================================================
// 6. Inotify (`inotify_init1` / `inotify_add_watch` / `inotify_rm_watch`)
// ============================================================================

#[derive(Debug, Clone)]
struct InotifyWatch {
    vpath: PathBuf,
    mask: u32,
}

#[derive(Debug, Clone)]
struct InotifyEventRecord {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: String,
}

impl InotifyEventRecord {
    fn encode(&self) -> Vec<u8> {
        let name_bytes = self.name.as_bytes();
        let padded_name_len = if name_bytes.is_empty() {
            0usize
        } else {
            // Must include NUL terminator and be padded to a multiple of 4 (or 16).
            ((name_bytes.len() + 1) + 3) & !3
        };
        let mut out = vec![0u8; 16 + padded_name_len];
        out[0..4].copy_from_slice(&self.wd.to_le_bytes());
        out[4..8].copy_from_slice(&self.mask.to_le_bytes());
        out[8..12].copy_from_slice(&self.cookie.to_le_bytes());
        out[12..16].copy_from_slice(&(padded_name_len as u32).to_le_bytes());
        if !name_bytes.is_empty() {
            out[16..16 + name_bytes.len()].copy_from_slice(name_bytes);
        }
        out
    }
}

struct InotifyState {
    next_wd: i32,
    watches: BTreeMap<i32, InotifyWatch>,
    events: VecDeque<InotifyEventRecord>,
}

pub struct InotifyInstance {
    state: Mutex<InotifyState>,
    bus: Mutex<Arc<EventBus>>,
}

impl InotifyInstance {
    pub fn new(bus: Arc<EventBus>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(InotifyState {
                next_wd: 1,
                watches: BTreeMap::new(),
                events: VecDeque::new(),
            }),
            bus: Mutex::new(bus),
        })
    }

    pub fn rebind_bus(&self, new_bus: Arc<EventBus>) {
        *self.bus.lock().unwrap() = new_bus;
    }

    fn notify_bus(&self) {
        self.bus.lock().unwrap().notify();
    }

    pub fn add_watch(&self, vpath: PathBuf, mask: u32) -> Result<i32, i32> {
        if mask == 0 {
            return Err(EINVAL);
        }
        if (mask & IN_MASK_ADD) != 0 && (mask & IN_MASK_CREATE) != 0 {
            return Err(EINVAL);
        }
        let mut st = self.state.lock().unwrap();
        // Linux updates an existing watch for the same path if already present.
        for (&wd, w) in st.watches.iter_mut() {
            if w.vpath == vpath {
                if (mask & IN_MASK_CREATE) != 0 {
                    return Err(EEXIST);
                }
                if (mask & IN_MASK_ADD) != 0 {
                    w.mask |= mask & !IN_MASK_ADD;
                } else {
                    w.mask = mask;
                }
                return Ok(wd);
            }
        }
        let wd = st.next_wd;
        st.next_wd = st.next_wd.saturating_add(1);
        st.watches.insert(
            wd,
            InotifyWatch {
                vpath,
                mask: mask & !(IN_MASK_ADD | IN_MASK_CREATE),
            },
        );
        Ok(wd)
    }

    pub fn rm_watch(&self, wd: i32) -> Result<(), i32> {
        let mut st = self.state.lock().unwrap();
        if st.watches.remove(&wd).is_some() {
            st.events.push_back(InotifyEventRecord {
                wd,
                mask: IN_IGNORED,
                cookie: 0,
                name: String::new(),
            });
            drop(st);
            self.notify_bus();
            Ok(())
        } else {
            Err(EINVAL)
        }
    }

    /// Export all active watches as `(wd, mask, virtual_path)` for `fork()` preservation.
    pub fn export_watches(&self) -> Vec<(i32, u32, String)> {
        let st = self.state.lock().unwrap();
        st.watches
            .iter()
            .map(|(&wd, w)| (wd, w.mask, w.vpath.to_string_lossy().into_owned()))
            .collect()
    }

    /// Reconstruct an `InotifyInstance` from exported `(wd, mask, virtual_path)` watches.
    pub fn from_watches(bus: Arc<EventBus>, watches: &[(i32, u32, String)]) -> Arc<Self> {
        let mut map = BTreeMap::new();
        let mut max_wd = 0i32;
        for (wd, mask, path) in watches {
            map.insert(
                *wd,
                InotifyWatch {
                    vpath: PathBuf::from(path),
                    mask: *mask,
                },
            );
            if *wd > max_wd {
                max_wd = *wd;
            }
        }
        Arc::new(Self {
            state: Mutex::new(InotifyState {
                next_wd: max_wd.saturating_add(1),
                watches: map,
                events: VecDeque::new(),
            }),
            bus: Mutex::new(bus),
        })
    }

    /// Format Linux `/proc/self/fdinfo/<fd>` inotify watch lines.
    pub fn fdinfo_lines(&self) -> String {
        let st = self.state.lock().unwrap();
        let mut out = String::new();
        for (&wd, w) in &st.watches {
            let mut ino: u64 = 1;
            for b in w.vpath.to_string_lossy().as_bytes() {
                ino = ino.wrapping_mul(131).wrapping_add(u64::from(*b));
            }
            out.push_str(&format!(
                "inotify wd:{wd} ino:{ino:x} sdev:1 mask:{:x} ignored_mask:0 fhandle-bytes:8 fhandle-type:1 f_handle:0000000000000000\n",
                w.mask
            ));
        }
        out
    }

    fn push_events_capped(st: &mut InotifyState, new_events: Vec<InotifyEventRecord>) {
        const MAX_QUEUED_EVENTS: usize = 16_384;
        for ev in new_events {
            // Linux coalesces consecutive identical inotify events at the queue tail (`inotify02`).
            if st.events.back().is_some_and(|prev| {
                prev.wd == ev.wd
                    && prev.mask == ev.mask
                    && prev.cookie == ev.cookie
                    && prev.name == ev.name
            }) {
                continue;
            }
            if st.events.len() < MAX_QUEUED_EVENTS {
                st.events.push_back(ev);
            } else {
                let already_overflow = st
                    .events
                    .back()
                    .is_some_and(|e| e.wd == -1 && (e.mask & IN_Q_OVERFLOW) != 0);
                if !already_overflow {
                    st.events.push_back(InotifyEventRecord {
                        wd: -1,
                        mask: IN_Q_OVERFLOW,
                        cookie: 0,
                        name: String::new(),
                    });
                }
                break;
            }
        }
    }

    /// Update watched virtual paths when a watched directory (or ancestor) is renamed.
    pub fn remap_watch_prefix(&self, old_vpath: &Path, new_vpath: &Path) {
        let mut st = self.state.lock().unwrap();
        for w in st.watches.values_mut() {
            if w.vpath == old_vpath {
                w.vpath = new_vpath.to_path_buf();
            } else if let Ok(rel) = w.vpath.strip_prefix(old_vpath) {
                w.vpath = new_vpath.join(rel);
            }
        }
    }

    /// Emit a filesystem mutation event to any matching watches on this instance.
    pub fn emit(&self, target_vpath: &Path, event_mask: u32, cookie: u32) {
        self.emit_with_exists(target_vpath, event_mask, cookie, true);
    }

    /// Emit a filesystem mutation event, honoring `IN_EXCL_UNLINK` when `target_exists == false`.
    pub fn emit_with_exists(
        &self,
        target_vpath: &Path,
        event_mask: u32,
        cookie: u32,
        target_exists: bool,
    ) {
        const IN_EXCL_UNLINK: u32 = 0x0400_0000;
        let mut st = self.state.lock().unwrap();
        let mut new_events = Vec::new();
        let mut oneshot_remove = Vec::new();
        let event_bits = event_mask & !hypercage_abi::syscall::IN_ISDIR;
        let dir_child_only =
            (event_bits & (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO)) != 0;
        for (&wd, w) in &st.watches {
            if (w.mask & event_bits) == 0 {
                continue;
            }
            if !target_exists && (w.mask & IN_EXCL_UNLINK) != 0 && !dir_child_only {
                continue;
            }
            if w.vpath == target_vpath && !dir_child_only {
                new_events.push(InotifyEventRecord {
                    wd,
                    mask: event_mask,
                    cookie,
                    name: String::new(),
                });
                if (w.mask & IN_ONESHOT) != 0 {
                    oneshot_remove.push(wd);
                }
            } else if target_vpath.parent() == Some(w.vpath.as_path()) {
                let name = target_vpath
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                new_events.push(InotifyEventRecord {
                    wd,
                    mask: event_mask,
                    cookie,
                    name,
                });
                if (w.mask & IN_ONESHOT) != 0 {
                    oneshot_remove.push(wd);
                }
            }
        }
        for wd in oneshot_remove {
            if st.watches.remove(&wd).is_some() {
                new_events.push(InotifyEventRecord {
                    wd,
                    mask: IN_IGNORED,
                    cookie: 0,
                    name: String::new(),
                });
            }
        }
        if !new_events.is_empty() {
            Self::push_events_capped(&mut st, new_events);
            drop(st);
            self.notify_bus();
        }
    }

    /// Emit a self-targeted event (`IN_DELETE_SELF` / `IN_MOVE_SELF`) for watches directly on
    /// `target_vpath`, optionally removing the watch and enqueueing `IN_IGNORED`.
    pub fn emit_self(&self, target_vpath: &Path, event_mask: u32, remove_watch: bool) {
        let mut st = self.state.lock().unwrap();
        let mut new_events = Vec::new();
        let mut to_remove = Vec::new();
        let event_bits = event_mask & !hypercage_abi::syscall::IN_ISDIR;
        for (&wd, w) in &st.watches {
            if w.vpath == target_vpath {
                if (w.mask & event_bits) != 0 {
                    new_events.push(InotifyEventRecord {
                        wd,
                        mask: event_mask,
                        cookie: 0,
                        name: String::new(),
                    });
                }
                if remove_watch || ((w.mask & event_bits) != 0 && (w.mask & IN_ONESHOT) != 0) {
                    to_remove.push(wd);
                }
            }
        }
        for wd in to_remove {
            if st.watches.remove(&wd).is_some() {
                new_events.push(InotifyEventRecord {
                    wd,
                    mask: IN_IGNORED,
                    cookie: 0,
                    name: String::new(),
                });
            }
        }
        if !new_events.is_empty() {
            Self::push_events_capped(&mut st, new_events);
            drop(st);
            self.notify_bus();
        }
    }

    pub fn read(&self, out: &mut [u8], nonblocking: bool) -> Result<usize, i32> {
        self.read_interruptible(out, nonblocking, || false)
    }

    pub fn read_interruptible<F>(
        &self,
        out: &mut [u8],
        nonblocking: bool,
        should_interrupt: F,
    ) -> Result<usize, i32>
    where
        F: Fn() -> bool,
    {
        loop {
            {
                let mut st = self.state.lock().unwrap();
                if let Some(front) = st.events.front() {
                    let encoded = front.encode();
                    if encoded.len() > out.len() {
                        return Err(EINVAL);
                    }
                    let mut written = 0usize;
                    while let Some(ev) = st.events.front() {
                        let enc = ev.encode();
                        if written + enc.len() > out.len() {
                            break;
                        }
                        out[written..written + enc.len()].copy_from_slice(&enc);
                        written += enc.len();
                        st.events.pop_front();
                    }
                    return Ok(written);
                }
            }
            if nonblocking {
                return Err(EAGAIN);
            }
            if should_interrupt() {
                return Err(EINTR);
            }
            let bus = Arc::clone(&self.bus.lock().unwrap());
            let gen = bus.snapshot();
            bus.wait_until(gen, Some(Instant::now() + Duration::from_millis(25)));
        }
    }

    pub fn poll_readiness(&self) -> u32 {
        let st = self.state.lock().unwrap();
        if !st.events.is_empty() {
            POLLIN
        } else {
            0
        }
    }
}

// ============================================================================
// 7. Epoll (`epoll_create1` / `epoll_ctl` / `epoll_wait` / `epoll_pwait`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct EpollInterest {
    pub events: u32,
    pub data: u64,
    pub edge_triggered: bool,
    pub oneshot: bool,
    pub exclusive: bool,
    pub armed: bool,
    pub last_ready: u32,
    pub last_seq: u64,
}

#[derive(Debug, Default)]
struct EpollInner {
    interests: BTreeMap<i32, EpollInterest>,
    rr_cursor: Option<i32>,
}

#[derive(Debug, Default)]
pub struct EpollInstance {
    inner: Mutex<EpollInner>,
}

impl EpollInstance {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn add(&self, fd: i32, events: u32, data: u64) -> Result<(), i32> {
        let exclusive = (events & EPOLLEXCLUSIVE) != 0;
        let oneshot = (events & EPOLLONESHOT) != 0;
        if exclusive && oneshot {
            return Err(EINVAL);
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.interests.contains_key(&fd) {
            return Err(EEXIST);
        }
        inner.interests.insert(
            fd,
            EpollInterest {
                events: events & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE),
                data,
                edge_triggered: (events & EPOLLET) != 0,
                oneshot,
                exclusive,
                armed: true,
                last_ready: 0,
                last_seq: u64::MAX,
            },
        );
        Ok(())
    }

    pub fn modify(&self, fd: i32, events: u32, data: u64) -> Result<(), i32> {
        if (events & EPOLLEXCLUSIVE) != 0 {
            return Err(EINVAL);
        }
        let mut inner = self.inner.lock().unwrap();
        let Some(slot) = inner.interests.get_mut(&fd) else {
            return Err(ENOENT);
        };
        if slot.exclusive {
            return Err(EINVAL);
        }
        slot.events = events & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE);
        slot.data = data;
        slot.edge_triggered = (events & EPOLLET) != 0;
        slot.oneshot = (events & EPOLLONESHOT) != 0;
        slot.armed = true;
        slot.last_ready = 0;
        slot.last_seq = u64::MAX;
        Ok(())
    }

    pub fn delete(&self, fd: i32) -> Result<(), i32> {
        let mut inner = self.inner.lock().unwrap();
        if inner.interests.remove(&fd).is_some() {
            Ok(())
        } else {
            Err(ENOENT)
        }
    }

    pub fn remove_closed_fd(&self, fd: i32) {
        self.inner.lock().unwrap().interests.remove(&fd);
    }

    /// Export all registered interests as `(fd, full_events_with_flags, data)` for `fork()`.
    pub fn export_interests(&self) -> Vec<(i32, u32, u64)> {
        let inner = self.inner.lock().unwrap();
        inner
            .interests
            .iter()
            .map(|(&fd, slot)| {
                let mut ev = slot.events;
                if slot.edge_triggered {
                    ev |= EPOLLET;
                }
                if slot.oneshot {
                    ev |= EPOLLONESHOT;
                }
                if slot.exclusive {
                    ev |= EPOLLEXCLUSIVE;
                }
                (fd, ev, slot.data)
            })
            .collect()
    }

    /// Reconstruct an `EpollInstance` from exported `(fd, events, data)` entries.
    pub fn from_interests(entries: &[(i32, u32, u64)]) -> Arc<Self> {
        let ep = Self::new();
        for &(fd, ev, data) in entries {
            let _ = ep.add(fd, ev, data);
        }
        ep
    }

    /// Snapshot currently registered target FDs (used for cycle/depth checks and nested polling).
    pub fn watched_fds(&self) -> Vec<i32> {
        self.inner.lock().unwrap().interests.keys().copied().collect()
    }

    /// Non-destructively check whether any watched FD currently has matching ready events
    /// (used when this `epoll` fd itself is polled or nested inside another `epoll`).
    pub fn has_any_ready<F>(&self, mut probe: F) -> bool
    where
        F: FnMut(i32) -> Option<u32>,
    {
        let inner = self.inner.lock().unwrap();
        for (&fd, interest) in inner.interests.iter() {
            if !interest.armed {
                continue;
            }
            if let Some(raw_ready) = probe(fd) {
                let filter = interest.events | EPOLLERR | EPOLLHUP;
                if (raw_ready & filter) != 0 {
                    return true;
                }
            }
        }
        false
    }

    /// Evaluate all watched FDs in round-robin order using caller-provided
    /// `probe(fd) -> Option<(readiness, activity_seq, Option<Instant>)>`,
    /// returning `(ready_events: Vec<(u32, u64)>, earliest_timer_deadline)`.
    pub fn scan_ready<F>(
        &self,
        max_events: usize,
        probe: F,
    ) -> (Vec<(u32, u64)>, Option<Instant>)
    where
        F: FnMut(i32) -> Option<(u32, u64, Option<Instant>)>,
    {
        self.scan_ready_with_exclusive(max_events, probe, |_, _| true)
    }

    pub fn scan_ready_with_exclusive<F, C>(
        &self,
        max_events: usize,
        mut probe: F,
        mut claim_exclusive: C,
    ) -> (Vec<(u32, u64)>, Option<Instant>)
    where
        F: FnMut(i32) -> Option<(u32, u64, Option<Instant>)>,
        C: FnMut(i32, u64) -> bool,
    {
        let mut inner = self.inner.lock().unwrap();
        let all_fds: Vec<i32> = inner.interests.keys().copied().collect();
        let start_idx = match inner.rr_cursor {
            Some(last_fd) => all_fds
                .iter()
                .position(|&f| f > last_fd)
                .unwrap_or(0),
            None => 0,
        };
        let mut out = Vec::new();
        let mut earliest: Option<Instant> = None;
        let mut stale_fds = Vec::new();
        let mut last_delivered_fd: Option<i32> = None;

        for idx in 0..all_fds.len() {
            let fd = all_fds[(start_idx + idx) % all_fds.len()];
            let Some(interest) = inner.interests.get_mut(&fd) else {
                continue;
            };
            if !interest.armed {
                continue;
            }
            let Some((raw_ready, seq, dl)) = probe(fd) else {
                stale_fds.push(fd);
                continue;
            };
            if let Some(d) = dl {
                earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
            }
            let filter = interest.events | EPOLLERR | EPOLLHUP;
            let matched = raw_ready & filter;
            let mut should_fire = if interest.edge_triggered {
                let rising = matched & !interest.last_ready;
                rising != 0 || (matched != 0 && seq != interest.last_seq)
            } else {
                matched != 0
            };
            let mut claimed_denied = false;
            if should_fire && interest.exclusive {
                should_fire = claim_exclusive(fd, seq);
                if !should_fire {
                    claimed_denied = true;
                }
            }

            if should_fire {
                if out.len() < max_events {
                    interest.last_ready = matched;
                    interest.last_seq = seq;
                    out.push((matched, interest.data));
                    last_delivered_fd = Some(fd);
                    if interest.oneshot {
                        interest.armed = false;
                    }
                }
            } else if !claimed_denied {
                interest.last_ready = matched;
                interest.last_seq = seq;
            }
        }

        if let Some(fd) = last_delivered_fd {
            inner.rr_cursor = Some(fd);
        }
        for fd in stale_fds {
            inner.interests.remove(&fd);
        }
        (out, earliest)
    }

    /// Zero-allocation fast path for `epoll_wait` / `epoll_pwait` writing ready
    /// `(events, data)` tuples directly into a caller-provided stack slice.
    pub fn scan_ready_into<F>(
        &self,
        out: &mut [(u32, u64)],
        probe: F,
    ) -> (usize, Option<Instant>)
    where
        F: FnMut(i32) -> Option<(u32, u64, Option<Instant>)>,
    {
        self.scan_ready_into_with_exclusive(out, probe, |_, _| true)
    }

    pub fn scan_ready_into_with_exclusive<F, C>(
        &self,
        out: &mut [(u32, u64)],
        mut probe: F,
        mut claim_exclusive: C,
    ) -> (usize, Option<Instant>)
    where
        F: FnMut(i32) -> Option<(u32, u64, Option<Instant>)>,
        C: FnMut(i32, u64) -> bool,
    {
        let mut inner = self.inner.lock().unwrap();
        let n_interests = inner.interests.len();
        if n_interests == 0 {
            return (0, None);
        }
        // Use stack storage for <= 64 watched FDs (eliminates heap allocation on hot loops).
        let mut stack_fds = [0i32; 64];
        let mut heap_fds: Vec<i32> = Vec::new();
        let all_fds: &[i32] = if n_interests <= stack_fds.len() {
            for (dst, &fd) in stack_fds.iter_mut().zip(inner.interests.keys()) {
                *dst = fd;
            }
            &stack_fds[..n_interests]
        } else {
            heap_fds.extend(inner.interests.keys().copied());
            &heap_fds
        };

        let start_idx = match inner.rr_cursor {
            Some(last_fd) => all_fds.iter().position(|&f| f > last_fd).unwrap_or(0),
            None => 0,
        };
        let mut out_len = 0usize;
        let mut earliest: Option<Instant> = None;
        let mut stack_stale = [0i32; 16];
        let mut stack_stale_len = 0usize;
        let mut heap_stale: Vec<i32> = Vec::new();
        let mut last_delivered_fd: Option<i32> = None;

        for idx in 0..all_fds.len() {
            let fd = all_fds[(start_idx + idx) % all_fds.len()];
            let Some(interest) = inner.interests.get_mut(&fd) else {
                continue;
            };
            if !interest.armed {
                continue;
            }
            let Some((raw_ready, seq, dl)) = probe(fd) else {
                if stack_stale_len < stack_stale.len() {
                    stack_stale[stack_stale_len] = fd;
                    stack_stale_len += 1;
                } else {
                    heap_stale.push(fd);
                }
                continue;
            };
            if let Some(d) = dl {
                earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
            }
            let filter = interest.events | EPOLLERR | EPOLLHUP;
            let matched = raw_ready & filter;
            let mut should_fire = if interest.edge_triggered {
                let rising = matched & !interest.last_ready;
                rising != 0 || (matched != 0 && seq != interest.last_seq)
            } else {
                matched != 0
            };
            let mut claimed_denied = false;
            if should_fire && interest.exclusive {
                should_fire = claim_exclusive(fd, seq);
                if !should_fire {
                    claimed_denied = true;
                }
            }

            if should_fire {
                if out_len < out.len() {
                    interest.last_ready = matched;
                    interest.last_seq = seq;
                    out[out_len] = (matched, interest.data);
                    out_len += 1;
                    last_delivered_fd = Some(fd);
                    if interest.oneshot {
                        interest.armed = false;
                    }
                }
            } else if !claimed_denied {
                interest.last_ready = matched;
                interest.last_seq = seq;
            }
        }

        if let Some(fd) = last_delivered_fd {
            inner.rr_cursor = Some(fd);
        }
        for &fd in &stack_stale[..stack_stale_len] {
            inner.interests.remove(&fd);
        }
        for fd in heap_stale {
            inner.interests.remove(&fd);
        }
        (out_len, earliest)
    }
}

/// Convert `POLL*` bitmask to `EPOLL*` (identical low bits on Linux).
pub const fn poll_to_epoll(poll_mask: u32) -> u32 {
    let mut out = 0u32;
    if (poll_mask & POLLIN) != 0 {
        out |= EPOLLIN;
    }
    if (poll_mask & 0x0002) != 0 {
        // POLLPRI -> EPOLLPRI (e.g. `/proc/mounts` mount-table change notification).
        out |= 0x0002;
    }
    if (poll_mask & POLLOUT) != 0 {
        out |= EPOLLOUT;
    }
    if (poll_mask & POLLERR) != 0 {
        out |= EPOLLERR;
    }
    if (poll_mask & POLLHUP) != 0 {
        out |= EPOLLHUP | EPOLLRDHUP;
    }
    if (poll_mask & POLLRDHUP) != 0 {
        out |= EPOLLRDHUP;
    }
    out
}

pub fn validate_epoll_fd(is_epoll: bool) -> Result<(), i32> {
    if is_epoll {
        Ok(())
    } else {
        Err(EBADF)
    }
}

/// Process file descriptor (`pidfd_open`) signaling `POLLIN` as soon as the
/// tracked child process exits.
pub struct PidFd {
    pub pid: i32,
    exited: Arc<AtomicBool>,
    unmapped_in_ns: AtomicBool,
    bus: Arc<EventBus>,
}

impl PidFd {
    pub fn new(pid: i32, exited: Arc<AtomicBool>, bus: Arc<EventBus>) -> Self {
        Self {
            pid,
            exited,
            unmapped_in_ns: AtomicBool::new(false),
            bus,
        }
    }

    pub fn new_with_ns(
        pid: i32,
        exited: Arc<AtomicBool>,
        unmapped_in_ns: bool,
        bus: Arc<EventBus>,
    ) -> Self {
        Self {
            pid,
            exited,
            unmapped_in_ns: AtomicBool::new(unmapped_in_ns),
            bus,
        }
    }

    pub fn is_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    pub fn is_unmapped_in_ns(&self) -> bool {
        self.unmapped_in_ns.load(Ordering::Acquire)
    }

    pub fn mark_unmapped_in_ns(&self) {
        self.unmapped_in_ns.store(true, Ordering::Release);
    }

    pub fn mark_exited(&self) {
        self.exited.store(true, Ordering::Release);
        self.bus.notify();
    }

    pub fn poll_readiness(&self) -> u32 {
        if self.exited.load(Ordering::Acquire) {
            POLLIN
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inotify_and_eventfd_blocking_reads_interrupt_on_exit() {
        let bus = EventBus::new();
        let ino = Arc::new(InotifyInstance::new(Arc::clone(&bus)));
        let efd = Arc::new(EventFd::new(0, false, Arc::clone(&bus)));
        let exiting = Arc::new(AtomicBool::new(false));

        let ino_c = Arc::clone(&ino);
        let ex1 = Arc::clone(&exiting);
        let t1 = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            ino_c.read_interruptible(&mut buf, false, || ex1.load(Ordering::Acquire))
        });

        let efd_c = Arc::clone(&efd);
        let ex2 = Arc::clone(&exiting);
        let t2 = std::thread::spawn(move || {
            let mut buf = [0u8; 8];
            efd_c.read_interruptible(&mut buf, false, || ex2.load(Ordering::Acquire))
        });

        std::thread::sleep(Duration::from_millis(15));
        exiting.store(true, Ordering::Release);
        bus.notify();

        assert_eq!(t1.join().unwrap(), Err(EINTR));
        assert_eq!(t2.join().unwrap(), Err(EINTR));
    }
}
