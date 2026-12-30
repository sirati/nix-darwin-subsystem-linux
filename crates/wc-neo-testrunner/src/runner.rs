//! Orchestrates user approval, live UI progress/pause control, bounded
//! process-group test execution, and crash-safe immediate result logging.

use std::collections::VecDeque;
use std::ffi::{CStr, OsStr, c_char};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::idle_cpu::{IdleCpuConfig, IdleCpuReport, IdleCpuTestSummary, measure_idle_cpu};
use crate::manifest::TestCase;
use crate::synclog::{SyncLog, TestOutcome, inspect_recovery};

/// Maximum bytes kept from each child stdout/stderr stream.
const MAX_OUTPUT_TAIL_BYTES: usize = 4096;

/// Create a private mode-0700 directory atomically via `mkdtemp(3)` under
/// `std::env::temp_dir()`, eliminating predictable `/tmp` races and symlink attacks.
fn mkdtemp_private(prefix: &str) -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    let base_bytes = base.as_os_str().as_bytes();
    if base_bytes.is_empty() || base_bytes.contains(&0) || prefix.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid temp directory or prefix",
        ));
    }
    let mut template = Vec::with_capacity(base_bytes.len() + prefix.len() + 10);
    template.extend_from_slice(base_bytes);
    if !base_bytes.ends_with(b"/") {
        template.push(b'/');
    }
    template.extend_from_slice(prefix.as_bytes());
    template.extend_from_slice(b"-XXXXXX\0");
    let p = unsafe { libc::mkdtemp(template.as_mut_ptr().cast::<c_char>()) };
    if p.is_null() {
        return Err(io::Error::last_os_error());
    }
    let bytes = unsafe { CStr::from_ptr(p) }.to_bytes();
    Ok(PathBuf::from(OsStr::from_bytes(bytes)))
}

struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    fn new(prefix: &str) -> io::Result<Self> {
        Ok(Self {
            path: Some(mkdtemp_private(prefix)?),
        })
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("temp dir guard active")
    }

    fn into_path(mut self) -> PathBuf {
        self.path.take().expect("temp dir guard active")
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.path.take() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// Drain `reader` completely to EOF (so the child process never blocks on a
/// full pipe) while retaining at most the last `max_bytes` bytes in memory.
fn read_tail_bounded<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut ring: VecDeque<u8> = VecDeque::with_capacity(max_bytes);
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if max_bytes == 0 {
                    continue;
                }
                if n >= max_bytes {
                    ring.clear();
                    ring.extend(&chunk[n - max_bytes..n]);
                } else {
                    let overflow = (ring.len() + n).saturating_sub(max_bytes);
                    for _ in 0..overflow {
                        ring.pop_front();
                    }
                    ring.extend(&chunk[..n]);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    ring.into_iter().collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlCmd {
    Start,
    Cancel,
    Pause,
    Resume,
    Stop,
}

#[derive(Default)]
struct ControlState {
    approved: Option<bool>,
    pause_requested: bool,
    stop_requested: bool,
    ui_closed: bool,
}

struct ControlBus {
    lock: Mutex<ControlState>,
    cv: Condvar,
}

impl ControlBus {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            lock: Mutex::new(ControlState::default()),
            cv: Condvar::new(),
        })
    }

    fn lock_state(&self) -> MutexGuard<'_, ControlState> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn apply(&self, cmd: ControlCmd) {
        let mut st = self.lock_state();
        match cmd {
            ControlCmd::Start => st.approved = Some(true),
            ControlCmd::Cancel => {
                st.approved = Some(false);
                st.stop_requested = true;
            }
            ControlCmd::Pause => st.pause_requested = true,
            ControlCmd::Resume => st.pause_requested = false,
            ControlCmd::Stop => st.stop_requested = true,
        }
        self.cv.notify_all();
    }

    fn mark_closed(&self) {
        let mut st = self.lock_state();
        st.ui_closed = true;
        if st.approved.is_none() {
            st.approved = Some(false);
        }
        self.cv.notify_all();
    }

    fn wait_approval(&self) -> bool {
        let mut st = self.lock_state();
        while st.approved.is_none() && !st.ui_closed {
            st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        st.approved.unwrap_or(false)
    }

    fn is_pause_or_stop(&self) -> (bool, bool) {
        let st = self.lock_state();
        (st.pause_requested, st.stop_requested)
    }

    /// Blocks while paused until the user clicks Resume or Stop (or closes UI).
    /// Returns `true` to continue, `false` to stop.
    fn wait_while_paused(&self) -> bool {
        let mut st = self.lock_state();
        while st.pause_requested && !st.stop_requested && !st.ui_closed {
            st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        !st.stop_requested
    }
}

enum UiWriter {
    Child(ChildStdin),
    File(std::fs::File),
}

impl UiWriter {
    fn write_line(&mut self, line: &str) {
        match self {
            UiWriter::Child(s) => {
                let _ = writeln!(s, "{line}");
                let _ = s.flush();
            }
            UiWriter::File(f) => {
                let _ = writeln!(f, "{line}");
                let _ = f.flush();
            }
        }
    }
}

struct UiBridge {
    child: Option<Child>,
    writer: Option<UiWriter>,
    bus: Arc<ControlBus>,
    cleanup_dir: Option<PathBuf>,
}

fn spawn_reader_thread<R: Read + Send + 'static>(reader_src: R, bus: Arc<ControlBus>) {
    thread::spawn(move || {
        let reader = BufReader::new(reader_src);
        for line in reader.lines().map_while(Result::ok) {
            match line.trim() {
                "START" => bus.apply(ControlCmd::Start),
                "CANCEL" => bus.apply(ControlCmd::Cancel),
                "PAUSE" => bus.apply(ControlCmd::Pause),
                "RESUME" => bus.apply(ControlCmd::Resume),
                "STOP" => bus.apply(ControlCmd::Stop),
                _ => {}
            }
        }
        bus.mark_closed();
    });
}

fn mkfifo_0600(path: &Path) -> io::Result<()> {
    let c = std::ffi::CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl UiBridge {
    fn spawn(ui_bin: &PathBuf) -> io::Result<Self> {
        let mut child = Command::new(ui_bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| io::Error::other("no ui stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| io::Error::other("no ui stdout"))?;
        let bus = ControlBus::new();
        spawn_reader_thread(stdout, Arc::clone(&bus));

        Ok(Self {
            child: Some(child),
            writer: Some(UiWriter::Child(stdin)),
            bus,
            cleanup_dir: None,
        })
    }

    /// Launch a macOS `.app` bundle via `/usr/bin/open` into the user's Aqua
    /// GUI session, communicating over two private `0600` FIFOs inside a
    /// private `0700` temp directory.
    fn spawn_macos_app(app_bundle: &PathBuf) -> io::Result<Self> {
        let dir_guard = TempDirGuard::new("wc-neo-ui")?;
        let in_fifo = dir_guard.path().join("to_ui.fifo");
        let out_fifo = dir_guard.path().join("from_ui.fifo");
        mkfifo_0600(&in_fifo)?;
        mkfifo_0600(&out_fifo)?;

        let status = Command::new("/usr/bin/open")
            .arg("-n")
            .arg("-a")
            .arg(app_bundle)
            .arg("--args")
            .arg("--in-fifo")
            .arg(&in_fifo)
            .arg("--out-fifo")
            .arg(&out_fifo)
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!("open -a failed with {status}")));
        }

        // Open in matching order with neo-testrunner-ui.m:
        // UI opens out_fifo for write first, then in_fifo for read.
        let from_ui = std::fs::OpenOptions::new().read(true).open(&out_fifo)?;
        let to_ui = std::fs::OpenOptions::new().write(true).open(&in_fifo)?;
        let bus = ControlBus::new();
        spawn_reader_thread(from_ui, Arc::clone(&bus));

        Ok(Self {
            child: None,
            writer: Some(UiWriter::File(to_ui)),
            bus,
            cleanup_dir: Some(dir_guard.into_path()),
        })
    }

    fn send(&mut self, line: &str) {
        if let Some(ref mut w) = self.writer {
            w.write_line(line);
        }
    }

    fn finish(self) {
        drop(self);
    }
}

impl Drop for UiBridge {
    fn drop(&mut self) {
        if let Some(mut w) = self.writer.take() {
            w.write_line("DONE");
            drop(w);
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.wait();
        }
        if let Some(dir) = self.cleanup_dir.take() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// Automatic per-test strict idle-CPU gate configuration.
#[derive(Clone, Debug)]
pub struct IdleCpuGate {
    pub enabled: bool,
    pub settle: Duration,
    pub window: Duration,
    pub max_proc_pct: f64,
    pub max_total_pct: f64,
    pub report_min_pct: f64,
}

impl Default for IdleCpuGate {
    fn default() -> Self {
        Self {
            enabled: true,
            settle: Duration::from_secs(3),
            window: Duration::from_secs(5),
            max_proc_pct: 1.0,
            max_total_pct: 1.0,
            report_min_pct: 0.05,
        }
    }
}

impl IdleCpuGate {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    pub fn to_config(&self, label: String) -> IdleCpuConfig {
        IdleCpuConfig {
            label,
            settle: self.settle,
            window: self.window,
            max_proc_pct: self.max_proc_pct,
            max_total_pct: self.max_total_pct,
            report_min_pct: self.report_min_pct,
            extra_pids: Vec::new(),
            extra_names: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RunConfig {
    pub suite_title: String,
    pub log_path: PathBuf,
    pub ui_binary: Option<PathBuf>,
    pub ui_app: Option<PathBuf>,
    pub headless_approved: bool,
    pub resume: bool,
    pub echo_stdout: bool,
    pub shell: String,
    pub idle_cpu_gate: IdleCpuGate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub approved: bool,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub stopped_early: bool,
    pub idle_cpu_failed: usize,
}

fn parse_live_idle_request(text: &str, default_label: &str) -> (String, Vec<i32>) {
    let mut label = None;
    let mut extra_pids = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(pid_str) = line.strip_prefix("pid=") {
            if let Ok(pid) = pid_str.trim().parse::<i32>()
                && pid > 0
            {
                extra_pids.push(pid);
            }
        } else if label.is_none() {
            label = Some(line.to_string());
        }
    }
    (label.unwrap_or_else(|| default_label.to_string()), extra_pids)
}

fn write_atomic(path: &Path, content: &str) -> io::Result<()> {
    let tmp = path.with_extension("res.tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(content.as_bytes())?;
    f.flush()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn kill_process_group(child: &Child) {
    if let Ok(pid) = i32::try_from(child.id())
        && pid > 0
    {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
}

fn run_single_test(
    tc: &TestCase,
    idx: usize,
    shell: &str,
    gate: &IdleCpuGate,
    log: &mut SyncLog,
) -> (String, i32, u128, String, Vec<IdleCpuReport>) {
    let start = Instant::now();
    let _ipc_dir = match TempDirGuard::new(&format!("wc-neo-idle-{idx}")) {
        Ok(d) => d,
        Err(e) => {
            return (
                "fail".to_string(),
                -1,
                start.elapsed().as_millis(),
                format!("temp dir failed: {e}"),
                Vec::new(),
            );
        }
    };
    let req_file = _ipc_dir.path().join("idle.req");
    let res_file = _ipc_dir.path().join("idle.res");

    let mut cmd = Command::new(shell);
    cmd.arg("-c")
        .arg(&tc.command)
        .env("WC_IDLE_CPU_REQUEST_FILE", &req_file)
        .env("WC_IDLE_CPU_RESULT_FILE", &res_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Ok(exe) = std::env::current_exe() {
        cmd.env("WC_NEO_TESTRUNNER_BIN", exe);
    }
    // Put test in its own process group so timeout cleanup kills all descendants.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return (
                "fail".to_string(),
                -1,
                start.elapsed().as_millis(),
                format!("spawn failed: {e}"),
                Vec::new(),
            );
        }
    };

    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_reader = thread::spawn(move || {
        out_pipe
            .map(|p| read_tail_bounded(p, MAX_OUTPUT_TAIL_BYTES))
            .unwrap_or_default()
    });
    let err_reader = thread::spawn(move || {
        err_pipe
            .map(|p| read_tail_bounded(p, MAX_OUTPUT_TAIL_BYTES))
            .unwrap_or_default()
    });

    let mut deadline = Duration::from_secs(tc.timeout_secs.max(1));
    let mut timed_out = false;
    let mut live_reports = Vec::new();
    let exit_code = loop {
        if let Ok(mut req_text) = std::fs::read_to_string(&req_file) {
            // Shell redirects (`printf ... > $WC_IDLE_CPU_REQUEST_FILE`) create the
            // file before writing its payload; retry once if observed empty.
            if req_text.is_empty() {
                thread::sleep(Duration::from_millis(10));
                if let Ok(retry) = std::fs::read_to_string(&req_file) {
                    req_text = retry;
                }
            }
            let _ = std::fs::remove_file(&req_file);
            let _ = std::fs::remove_file(&res_file);

            let default_label = format!("{}:live", tc.name);
            let (label, extra_pids) = parse_live_idle_request(&req_text, &default_label);
            let mut sample_cfg = gate.to_config(label);
            sample_cfg.extra_pids = extra_pids;

            let sample_start = Instant::now();
            match measure_idle_cpu(&sample_cfg) {
                Ok(report) => {
                    let _ = log.record_idle_cpu(Some(&tc.name), "live", &report);
                    let json = format!("{}\n", report.to_json());
                    let _ = write_atomic(&res_file, &json);
                    live_reports.push(report);
                }
                Err(e) => {
                    let _ = log.record_event(
                        "idle_cpu_error",
                        &format!("{}:live: {e}", tc.name),
                    );
                    let err_json = format!(
                        "{{\"passed\":false,\"error\":\"{}\"}}\n",
                        crate::synclog::json_escape(&e.to_string())
                    );
                    let _ = write_atomic(&res_file, &err_json);
                }
            }
            // Do not penalize the test's timeout for time spent in the live-idle window.
            deadline += sample_start.elapsed();
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                break status.code().unwrap_or(-1);
            }
            Ok(None) => {
                if start.elapsed() >= deadline {
                    timed_out = true;
                    kill_process_group(&child);
                    let _ = child.wait();
                    break 124;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                kill_process_group(&child);
                let _ = child.wait();
                break -1;
            }
        }
    };

    let stdout_s = String::from_utf8_lossy(&out_reader.join().unwrap_or_default()).into_owned();
    let stderr_s = String::from_utf8_lossy(&err_reader.join().unwrap_or_default()).into_owned();
    let combined = if stderr_s.is_empty() {
        stdout_s
    } else if stdout_s.is_empty() {
        stderr_s
    } else {
        format!("{stdout_s}\n--- stderr ---\n{stderr_s}")
    };
    let tail: String = if combined.len() > MAX_OUTPUT_TAIL_BYTES {
        let mut idx = combined.len() - MAX_OUTPUT_TAIL_BYTES;
        while idx < combined.len() && !combined.is_char_boundary(idx) {
            idx += 1;
        }
        combined[idx..].to_string()
    } else {
        combined
    };

    let status = if timed_out {
        "timeout".to_string()
    } else if exit_code == 0 {
        "pass".to_string()
    } else {
        "fail".to_string()
    };

    (status, exit_code, start.elapsed().as_millis(), tail, live_reports)
}

pub fn execute_suite(tests: &[TestCase], cfg: &RunConfig) -> io::Result<RunSummary> {
    let recovery = if cfg.resume {
        inspect_recovery(&cfg.log_path)?
    } else {
        Default::default()
    };

    let mut log = SyncLog::open(&cfg.log_path, cfg.echo_stdout)?;
    log.record_event("suite_init", &format!("{} ({} tests)", cfg.suite_title, tests.len()))?;

    let mut ui = if cfg.headless_approved {
        None
    } else if let Some(ref app) = cfg.ui_app {
        Some(UiBridge::spawn_macos_app(app)?)
    } else if let Some(ref bin) = cfg.ui_binary {
        Some(UiBridge::spawn(bin)?)
    } else {
        None
    };

    let remaining_initial = tests
        .iter()
        .filter(|t| !recovery.completed.contains(&t.name))
        .count();

    let approved = if let Some(ref mut bridge) = ui {
        log.record_event("approval_prompt", &format!("waiting for user ({remaining_initial} tests)"))?;
        bridge.send(&format!("ASK {remaining_initial} {}", cfg.suite_title));
        let ok = bridge.bus.wait_approval();
        if ok {
            log.record_event("approval_granted", "user approved test execution")?;
        } else {
            log.record_event("approval_denied", "user cancelled test execution")?;
        }
        ok
    } else if cfg.headless_approved {
        log.record_event("approval_granted", "headless-approved")?;
        true
    } else {
        log.record_event("approval_denied", "no UI and --headless-approved not set")?;
        false
    };

    if !approved {
        if let Some(bridge) = ui {
            bridge.finish();
        }
        return Ok(RunSummary {
            approved: false,
            total: tests.len(),
            passed: 0,
            failed: 0,
            skipped: tests.len(),
            stopped_early: true,
            idle_cpu_failed: 0,
        });
    }

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    let mut idle_cpu_failed = 0usize;
    let mut stopped_early = false;
    let total = tests.len();

    for (idx, tc) in tests.iter().enumerate() {
        if recovery.completed.contains(&tc.name) {
            skipped += 1;
            continue;
        }

        let remaining_now = total - idx;
        if let Some(ref mut bridge) = ui {
            bridge.send(&format!(
                "STATE {remaining_now} {total} {passed} {failed} 0 {}",
                tc.name
            ));
        }

        // Write test_start durably BEFORE spawning the test so even an instant
        // kernel panic records which test triggered it.
        log.record_test_start(idx, total, &tc.name)?;

        let (mut status, rc, dur_ms, mut tail, mut idle_reports) =
            run_single_test(tc, idx, &cfg.shell, &cfg.idle_cpu_gate, &mut log);

        if cfg.idle_cpu_gate.enabled {
            let post_cfg = cfg.idle_cpu_gate.to_config(format!("{}:post", tc.name));
            match measure_idle_cpu(&post_cfg) {
                Ok(post_report) => {
                    log.record_idle_cpu(Some(&tc.name), "post", &post_report)?;
                    idle_reports.push(post_report);
                }
                Err(e) => {
                    log.record_event("idle_cpu_error", &format!("{}:post: {e}", tc.name))?;
                }
            }
        }

        let idle_summary = if idle_reports.is_empty() {
            None
        } else {
            let summary = IdleCpuTestSummary::from_reports(&idle_reports);
            if !summary.passed {
                idle_cpu_failed += 1;
                let mut diag = String::new();
                for r in &idle_reports {
                    if !r.passed {
                        diag.push_str(&r.format_human());
                    }
                }
                if !tail.is_empty() && !tail.ends_with('\n') {
                    tail.push('\n');
                }
                tail.push_str("--- idle-cpu gate FAILED ---\n");
                tail.push_str(&diag);
                if status == "pass" {
                    status = "idle_cpu_fail".to_string();
                }
            }
            Some(summary)
        };

        if status == "pass" {
            passed += 1;
        } else {
            failed += 1;
        }

        // Immediately persist test_end with O_SYNC + F_FULLFSYNC.
        log.record_test_end(&TestOutcome {
            index: idx,
            total,
            name: &tc.name,
            status: &status,
            rc,
            duration_ms: dur_ms,
            output_tail: &tail,
            idle_cpu: idle_summary.as_ref(),
        })?;

        let remaining_after = total - idx - 1;
        if let Some(ref mut bridge) = ui {
            let (pause_req, stop_req) = bridge.bus.is_pause_or_stop();
            if stop_req {
                log.record_event("stopped", &format!("stopped after {}", tc.name))?;
                stopped_early = true;
                break;
            }
            if pause_req && remaining_after > 0 {
                log.record_event("paused", &format!("paused with {remaining_after} remaining"))?;
                bridge.send(&format!(
                    "PAUSED {remaining_after} {total} {passed} {failed} {}",
                    tc.name
                ));
                let cont = bridge.bus.wait_while_paused();
                if !cont {
                    log.record_event("stopped", "stopped while paused")?;
                    stopped_early = true;
                    break;
                }
                log.record_event("resumed", &format!("resumed with {remaining_after} remaining"))?;
            } else {
                bridge.send(&format!(
                    "STATE {remaining_after} {total} {passed} {failed} 0 done:{}",
                    tc.name
                ));
            }
        }
    }

    log.record_event(
        "suite_end",
        &format!(
            "passed={passed} failed={failed} idle_cpu_failed={idle_cpu_failed} skipped={skipped} stopped_early={stopped_early}"
        ),
    )?;

    if let Some(bridge) = ui {
        bridge.finish();
    }

    Ok(RunSummary {
        approved: true,
        total,
        passed,
        failed,
        skipped,
        stopped_early,
        idle_cpu_failed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn write_mock_ui(name: &str, script: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("wc-neo-mock-ui-{name}-{}.sh", std::process::id()));
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn cancel_in_approval_dialog_runs_zero_tests() {
        let ui = write_mock_ui(
            "cancel",
            "#!/bin/sh\nread line\necho CANCEL\n",
        );
        let log_path = std::env::temp_dir().join(format!("wc-neo-cancel-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&log_path);
        let tests = vec![TestCase {
            name: "never-run".into(),
            timeout_secs: 5,
            risk: "low".into(),
            command: "echo SHOULD_NOT_RUN; exit 1".into(),
        }];
        let summary = execute_suite(
            &tests,
            &RunConfig {
                suite_title: "CancelCheck".into(),
                log_path: log_path.clone(),
                ui_binary: Some(ui.clone()),
                ui_app: None,
                headless_approved: false,
                resume: false,
                echo_stdout: false,
                shell: "/bin/sh".into(),
                idle_cpu_gate: IdleCpuGate::disabled(),
            },
        )
        .unwrap();
        assert!(!summary.approved);
        assert_eq!(summary.passed, 0);
        assert_eq!(summary.failed, 0);
        let _ = fs::remove_file(&ui);
        let _ = fs::remove_file(&log_path);
    }

    #[test]
    fn pause_waits_for_current_test_then_resumes_remaining() {
        // Mock UI approves start, immediately sends PAUSE while test 1 runs,
        // waits for PAUSED confirmation from runner, then sends RESUME.
        let ui = write_mock_ui(
            "pause",
            "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               case \"$line\" in\n\
                 ASK*) echo START ;;\n\
                 STATE\\ 2\\ *) echo PAUSE ;;\n\
                 PAUSED\\ 1\\ *) echo RESUME ;;\n\
                 DONE*) break ;;\n\
               esac\n\
             done\n",
        );
        let log_path = std::env::temp_dir().join(format!("wc-neo-pause-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&log_path);
        let tests = vec![
            TestCase {
                name: "t1-slow".into(),
                timeout_secs: 5,
                risk: "low".into(),
                command: "sleep 0.2; echo T1_DONE".into(),
            },
            TestCase {
                name: "t2-after-resume".into(),
                timeout_secs: 5,
                risk: "low".into(),
                command: "echo T2_DONE".into(),
            },
        ];
        let summary = execute_suite(
            &tests,
            &RunConfig {
                suite_title: "PauseCheck".into(),
                log_path: log_path.clone(),
                ui_binary: Some(ui.clone()),
                ui_app: None,
                headless_approved: false,
                resume: false,
                echo_stdout: false,
                shell: "/bin/sh".into(),
                idle_cpu_gate: IdleCpuGate::disabled(),
            },
        )
        .unwrap();
        assert!(summary.approved);
        assert_eq!(summary.passed, 2);
        assert_eq!(summary.failed, 0);
        assert!(!summary.stopped_early);

        let log_text = fs::read_to_string(&log_path).unwrap();
        assert!(log_text.contains("\"event\":\"test_end\",\"index\":0"));
        assert!(log_text.contains("\"event\":\"paused\""));
        assert!(log_text.contains("\"event\":\"resumed\""));
        assert!(log_text.contains("\"event\":\"test_end\",\"index\":1"));
        let _ = fs::remove_file(&ui);
        let _ = fs::remove_file(&log_path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_idle_hook_and_post_gate_record_metrics_and_catch_spinner() {
        let log_path =
            std::env::temp_dir().join(format!("wc-neo-idle-hook-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&log_path);

        // Test 1: spawns a sleeping child, triggers live-idle hook before teardown, cleans up, exits 0.
        // Test 2: spawns a busy spinning child, triggers live-idle hook before teardown, cleans up, exits 0;
        //         runner must FAIL test 2 with status="idle_cpu_fail" because live idle CPU >= 1.0%.
        let tests = vec![
            TestCase {
                name: "idle-clean".into(),
                timeout_secs: 10,
                risk: "low".into(),
                command: "\
                    sleep 5 &\n\
                    sp=$!\n\
                    printf 'clean-live\\npid=%s\\n' \"$sp\" > \"$WC_IDLE_CPU_REQUEST_FILE\"\n\
                    while [ ! -f \"$WC_IDLE_CPU_RESULT_FILE\" ]; do sleep 0.02; done\n\
                    kill \"$sp\" 2>/dev/null || true\n\
                    wait \"$sp\" 2>/dev/null || true\n"
                .into(),
            },
            TestCase {
                name: "idle-spinner".into(),
                timeout_secs: 10,
                risk: "low".into(),
                command: "\
                    /bin/sh -c 'i=0; while true; do i=$((i + 1)); done' &\n\
                    sp=$!\n\
                    printf 'spinner-live\\npid=%s\\n' \"$sp\" > \"$WC_IDLE_CPU_REQUEST_FILE\"\n\
                    while [ ! -f \"$WC_IDLE_CPU_RESULT_FILE\" ]; do sleep 0.02; done\n\
                    kill \"$sp\" 2>/dev/null || true\n\
                    wait \"$sp\" 2>/dev/null || true\n"
                .into(),
            },
        ];

        let summary = execute_suite(
            &tests,
            &RunConfig {
                suite_title: "IdleHookCheck".into(),
                log_path: log_path.clone(),
                ui_binary: None,
                ui_app: None,
                headless_approved: true,
                resume: false,
                echo_stdout: false,
                shell: "/bin/sh".into(),
                idle_cpu_gate: IdleCpuGate {
                    enabled: true,
                    settle: Duration::from_millis(50),
                    window: Duration::from_millis(350),
                    max_proc_pct: 1.0,
                    max_total_pct: 1.0,
                    report_min_pct: 0.05,
                },
            },
        )
        .unwrap();

        let log_text = fs::read_to_string(&log_path).unwrap();
        let _ = fs::remove_file(&log_path);

        assert!(summary.approved);
        // Spinner test must fail the strict idle-CPU gate even though the script exited 0.
        assert!(summary.failed >= 1, "expected spinner test to fail: {summary:?}");
        assert!(
            summary.idle_cpu_failed >= 1,
            "expected idle_cpu_failed >= 1: {summary:?}"
        );
        assert!(log_text.contains("\"event\":\"idle_cpu\",\"test\":\"idle-clean\",\"phase\":\"live\""));
        assert!(log_text.contains("\"event\":\"idle_cpu\",\"test\":\"idle-clean\",\"phase\":\"post\""));
        assert!(log_text.contains("\"event\":\"idle_cpu\",\"test\":\"idle-spinner\",\"phase\":\"live\""));
        assert!(log_text.contains("\"name\":\"idle-spinner\",\"status\":\"idle_cpu_fail\""));
        assert!(log_text.contains("--- idle-cpu gate FAILED ---"));
    }

    #[test]
    fn read_tail_bounded_caps_memory_and_survives_non_utf8() {
        let mut data = vec![0xFFu8; 20_000];
        data.extend_from_slice(b"TAIL_MARKER");
        let tail = read_tail_bounded(std::io::Cursor::new(data), 32);
        assert_eq!(tail.len(), 32);
        assert!(tail.ends_with(b"TAIL_MARKER"));
        assert_eq!(tail[0], 0xFF);
        // Lossy conversion preserves the marker without failing on leading 0xFF bytes.
        let s = String::from_utf8_lossy(&tail);
        assert!(s.ends_with("TAIL_MARKER"));
    }

    #[test]
    fn ui_bridge_drop_cleans_up_temp_dir_automatically() {
        let guard = TempDirGuard::new("wc-neo-drop-test").unwrap();
        let dir = guard.into_path();
        assert!(dir.is_dir());
        {
            let _bridge = UiBridge {
                child: None,
                writer: None,
                bus: ControlBus::new(),
                cleanup_dir: Some(dir.clone()),
            };
        }
        assert!(!dir.exists());
    }

    #[test]
    fn control_bus_recovers_from_mutex_poison() {
        let bus = ControlBus::new();
        let bus_clone = Arc::clone(&bus);
        let _ = std::thread::spawn(move || {
            let _guard = bus_clone.lock.lock().unwrap();
            panic!("poison the lock");
        })
        .join();
        bus.apply(ControlCmd::Start);
        assert!(bus.wait_approval());
    }
}
