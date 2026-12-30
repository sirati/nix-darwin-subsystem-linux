//! Nanosecond-accurate idle-CPU sampler and strict `< 1.0%` gate for
//! Waycompose + Hyper Linux stacks.
//!
//! Measures true CPU-time delta over a wall-clock window rather than decaying
//! `ps %cpu` averages:
//! - macOS (`#[cfg(target_os = "macos")]`): `proc_listallpids` +
//!   `proc_pidinfo(PROC_PIDTASKINFO)` scaled by `mach_timebase_info` (exact
//!   nanoseconds on both Apple Silicon `125/3` and Intel `1/1`), plus
//!   `PROC_PIDTBSDINFO`, `proc_pidpath`, and `sysctl(CTL_KERN, KERN_PROCARGS2)`.
//! - Linux (`#[cfg(target_os = "linux")]`): `/proc/<pid>/stat` (`utime + stime`
//!   scaled by `_SC_CLK_TCK`), `/proc/<pid>/exe`, and `/proc/<pid>/cmdline`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io;
use std::thread;
use std::time::{Duration, Instant};

use crate::synclog::json_escape;

/// Tracked process group in the Waycompose + Hyper Linux stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProcessGroup {
    Waycompose,
    Daemons,
    GuestHl,
}

impl ProcessGroup {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waycompose => "waycompose",
            Self::Daemons => "daemons",
            Self::GuestHl => "guest_hl",
        }
    }
}

/// Configuration for a single idle-CPU measurement window and gate.
#[derive(Clone, Debug)]
pub struct IdleCpuConfig {
    pub label: String,
    pub settle: Duration,
    pub window: Duration,
    pub max_proc_pct: f64,
    pub max_total_pct: f64,
    pub report_min_pct: f64,
    /// Optional additional root PIDs (and their descendants) to track as `guest_hl`.
    pub extra_pids: Vec<i32>,
    /// Optional additional executable/comm names to track as `guest_hl`.
    pub extra_names: Vec<String>,
}

impl Default for IdleCpuConfig {
    fn default() -> Self {
        Self {
            label: String::from("idle"),
            settle: Duration::from_secs(3),
            window: Duration::from_secs(5),
            max_proc_pct: 1.0,
            max_total_pct: 1.0,
            report_min_pct: 0.05,
            extra_pids: Vec::new(),
            extra_names: Vec::new(),
        }
    }
}

/// Raw OS sample for a single process at a point in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawProcSample {
    pub pid: i32,
    pub ppid: i32,
    pub name: String,
    pub cmdline: String,
    /// Cumulative user + system CPU time in nanoseconds.
    pub cpu_ns: u128,
    /// Monotonic process identity key (start timestamp) to guard against PID reuse.
    pub start_key: u64,
    /// True if the process is known to have started at or after `t0`.
    pub started_after_t0: bool,
}

/// Measured CPU utilization for one tracked process over the sampling window.
#[derive(Clone, Debug, PartialEq)]
pub struct ProcessCpuSample {
    pub pid: i32,
    pub ppid: i32,
    pub group: ProcessGroup,
    pub name: String,
    pub cmdline: String,
    pub delta_cpu_ns: u128,
    pub cpu_pct: f64,
    pub offending: bool,
}

/// Per-group aggregate idle CPU percentages (percentage of 1 CPU core).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GroupTotals {
    pub waycompose_pct: f64,
    pub daemons_pct: f64,
    pub guest_hl_pct: f64,
    pub waycompose_ns: u128,
    pub daemons_ns: u128,
    pub guest_hl_ns: u128,
}

/// Full result of an idle-CPU measurement window and strict gate evaluation.
#[derive(Clone, Debug, PartialEq)]
pub struct IdleCpuReport {
    pub label: String,
    pub passed: bool,
    pub settle_ms: u64,
    pub window_ns: u128,
    pub max_proc_pct: f64,
    pub max_total_pct: f64,
    pub report_min_pct: f64,
    pub tracked_count: usize,
    pub total_cpu_ns: u128,
    pub total_cpu_pct: f64,
    pub max_observed_proc_pct: f64,
    pub groups: GroupTotals,
    pub processes: Vec<ProcessCpuSample>,
    pub violations: Vec<String>,
}

/// Compact summary embedded in `test_end` JSONL entries.
#[derive(Clone, Debug, PartialEq)]
pub struct IdleCpuTestSummary {
    pub passed: bool,
    pub samples: usize,
    pub worst_total_pct: f64,
    pub worst_proc_pct: f64,
    pub tracked_count: usize,
}

fn finite_or_zero(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

impl IdleCpuTestSummary {
    pub fn from_reports(reports: &[IdleCpuReport]) -> Self {
        let mut passed = true;
        let mut worst_total_pct = 0.0_f64;
        let mut worst_proc_pct = 0.0_f64;
        let mut tracked_count = 0usize;
        for r in reports {
            if !r.passed {
                passed = false;
            }
            if r.total_cpu_pct > worst_total_pct {
                worst_total_pct = r.total_cpu_pct;
            }
            if r.max_observed_proc_pct > worst_proc_pct {
                worst_proc_pct = r.max_observed_proc_pct;
            }
            if r.tracked_count > tracked_count {
                tracked_count = r.tracked_count;
            }
        }
        Self {
            passed,
            samples: reports.len(),
            worst_total_pct,
            worst_proc_pct,
            tracked_count,
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"passed\":{},\"samples\":{},\"worst_total_pct\":{:.3},\"worst_proc_pct\":{:.3},\"tracked_count\":{}}}",
            self.passed,
            self.samples,
            finite_or_zero(self.worst_total_pct),
            finite_or_zero(self.worst_proc_pct),
            self.tracked_count
        )
    }
}

/// Compute percentage of 1 CPU core consumed over `wall_ns`.
///
/// Multiplies by 100 before dividing so exact ratios like `50ms / 5000ms`
/// evaluate to `1.0` without IEEE-754 under-rounding.
pub fn compute_cpu_pct(delta_cpu_ns: u128, wall_ns: u128) -> f64 {
    if wall_ns == 0 {
        return 0.0;
    }
    (delta_cpu_ns as f64 * 100.0) / (wall_ns as f64)
}

/// Convert Mach absolute time ticks to nanoseconds using `mach_timebase_info` ratio.
pub fn mach_ticks_to_ns(ticks: u64, numer: u32, denom: u32) -> u128 {
    let denom = if denom == 0 { 1 } else { denom } as u128;
    let numer = if numer == 0 { 1 } else { numer } as u128;
    (ticks as u128).saturating_mul(numer) / denom
}

/// Extract basename from a POSIX path, stripping optional Linux `" (deleted)"` suffix.
pub(crate) fn basename(path: &str) -> &str {
    let trimmed = path.trim().strip_suffix(" (deleted)").unwrap_or(path.trim());
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

/// Strip Nix wrapper naming (`.foo-wrapped` -> `foo`).
pub(crate) fn normalize_proc_name(raw: &str) -> &str {
    let base = basename(raw);
    if let Some(rest) = base.strip_prefix('.')
        && let Some(inner) = rest.strip_suffix("-wrapped")
        && !inner.is_empty()
    {
        return inner;
    }
    base
}

fn match_known_name(name: &str) -> Option<ProcessGroup> {
    let norm = normalize_proc_name(name);
    match norm {
        // Never treat the test runner itself as a stack process.
        "wc-neo-testrunner" | "neo-testrunner-ui" => None,
        // Waycompose core compositor / tray / GPU guest bridge.
        "wc-compositor"
        | "wc-tray"
        | "wc-tray-host"
        | "sv-guest"
        | "wc-broker"
        | "hl-headless-face"
        | "hl-headless-fac" => Some(ProcessGroup::Waycompose),
        // Container & display bridge daemons.
        "wc-hl-manager"
        | "wc-hl-face"
        | "xwayland-satellite"
        | "xwayland-satell"
        | "wc-macos-window-bridge"
        | "wc-macos-window"
        | "wc-hl-shared-peer"
        | "wc-hl-shared-pe" => Some(ProcessGroup::Daemons),
        // Hyper Linux guest runtime and container wrapper scripts.
        "hl"
        | "hl-waycompose"
        | "wc-hl-container-runner"
        | "wc-hl-container"
        | "wc-hl-host-runner"
        | "wc-hl-host-runn" => Some(ProcessGroup::GuestHl),
        _ => None,
    }
}

/// Directly classify a process by its name and command line (without ancestry).
pub fn classify_process(name: &str, cmdline: &str) -> Option<ProcessGroup> {
    let norm = normalize_proc_name(name);
    if matches!(norm, "wc-neo-testrunner" | "neo-testrunner-ui") {
        return None;
    }
    if let Some(group) = match_known_name(norm) {
        return Some(group);
    }

    let mut tokens = cmdline.split_whitespace();
    if let Some(argv0) = tokens.next() {
        if matches!(
            normalize_proc_name(argv0),
            "wc-neo-testrunner" | "neo-testrunner-ui"
        ) {
            return None;
        }
        if let Some(group) = match_known_name(argv0) {
            return Some(group);
        }
        // Shell wrapper scripts like `bash /nix/store/.../bin/wc-hl-container-runner ...`.
        if matches!(norm, "sh" | "bash" | "dash" | "zsh")
            && let Some(script_arg) = tokens.next()
            && !script_arg.starts_with('-')
            && matches!(
                normalize_proc_name(script_arg),
                "wc-hl-container-runner" | "wc-hl-host-runner"
            )
        {
            return Some(ProcessGroup::GuestHl);
        }
    }

    None
}

fn classify_with_extras(
    sample: &RawProcSample,
    extra_pids: &HashSet<i32>,
    extra_names: &[String],
) -> Option<ProcessGroup> {
    if let Some(g) = classify_process(&sample.name, &sample.cmdline) {
        return Some(g);
    }
    if extra_pids.contains(&sample.pid) {
        return Some(ProcessGroup::GuestHl);
    }
    let norm = normalize_proc_name(&sample.name);
    if extra_names.iter().any(|pat| normalize_proc_name(pat) == norm) {
        return Some(ProcessGroup::GuestHl);
    }
    None
}

fn truncate_display(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

/// Evaluate two snapshots (`t0` and `t1`) separated by `wall_ns` nanoseconds
/// against the strict idle-CPU gate in `cfg`.
pub fn evaluate_samples(
    t0: &[RawProcSample],
    t1: &[RawProcSample],
    wall_ns: u128,
    cfg: &IdleCpuConfig,
) -> IdleCpuReport {
    let t0_map: HashMap<i32, &RawProcSample> = t0.iter().map(|p| (p.pid, p)).collect();
    let ppid_map: HashMap<i32, i32> = t1.iter().map(|p| (p.pid, p.ppid)).collect();
    let extra_pids: HashSet<i32> = cfg.extra_pids.iter().copied().collect();

    // Pass 1: direct classification of every live process at t1.
    let mut direct_group: HashMap<i32, ProcessGroup> = HashMap::new();
    for p in t1 {
        if let Some(g) = classify_with_extras(p, &extra_pids, &cfg.extra_names) {
            direct_group.insert(p.pid, g);
        }
    }

    // Pass 2: propagate `GuestHl` to any descendant of an `hl` / guest root process.
    let mut final_group: HashMap<i32, ProcessGroup> = direct_group.clone();
    for p in t1 {
        if final_group.contains_key(&p.pid) {
            continue;
        }
        let norm = normalize_proc_name(&p.name);
        if matches!(norm, "wc-neo-testrunner" | "neo-testrunner-ui") {
            continue;
        }
        let mut cur = p.ppid;
        for _ in 0..64 {
            if cur <= 1 {
                break;
            }
            if let Some(&g) = direct_group.get(&cur) {
                if g == ProcessGroup::GuestHl {
                    final_group.insert(p.pid, ProcessGroup::GuestHl);
                }
                break;
            }
            match ppid_map.get(&cur) {
                Some(&next) if next != cur => cur = next,
                _ => break,
            }
        }
    }

    let mut groups = GroupTotals::default();
    let mut processes = Vec::new();
    let mut total_cpu_ns: u128 = 0;
    let mut max_observed_proc_pct = 0.0_f64;

    for p1 in t1 {
        let Some(&group) = final_group.get(&p1.pid) else {
            continue;
        };

        let delta_cpu_ns = match t0_map.get(&p1.pid) {
            Some(p0) if p0.start_key == p1.start_key => p1.cpu_ns.saturating_sub(p0.cpu_ns),
            Some(_) => p1.cpu_ns, // PID reused during window
            None if p1.started_after_t0 => p1.cpu_ns,
            None => 0,
        };

        let cpu_pct = compute_cpu_pct(delta_cpu_ns, wall_ns);
        let offending = cpu_pct >= cfg.max_proc_pct;
        if cpu_pct > max_observed_proc_pct {
            max_observed_proc_pct = cpu_pct;
        }

        total_cpu_ns = total_cpu_ns.saturating_add(delta_cpu_ns);
        match group {
            ProcessGroup::Waycompose => {
                groups.waycompose_ns = groups.waycompose_ns.saturating_add(delta_cpu_ns);
            }
            ProcessGroup::Daemons => {
                groups.daemons_ns = groups.daemons_ns.saturating_add(delta_cpu_ns);
            }
            ProcessGroup::GuestHl => {
                groups.guest_hl_ns = groups.guest_hl_ns.saturating_add(delta_cpu_ns);
            }
        }

        processes.push(ProcessCpuSample {
            pid: p1.pid,
            ppid: p1.ppid,
            group,
            name: p1.name.clone(),
            cmdline: if p1.cmdline.is_empty() {
                p1.name.clone()
            } else {
                p1.cmdline.clone()
            },
            delta_cpu_ns,
            cpu_pct,
            offending,
        });
    }

    // Sort descending by CPU usage, tie-breaking by PID ascending for deterministic output.
    processes.sort_by(|a, b| {
        b.delta_cpu_ns
            .cmp(&a.delta_cpu_ns)
            .then_with(|| a.pid.cmp(&b.pid))
    });

    groups.waycompose_pct = compute_cpu_pct(groups.waycompose_ns, wall_ns);
    groups.daemons_pct = compute_cpu_pct(groups.daemons_ns, wall_ns);
    groups.guest_hl_pct = compute_cpu_pct(groups.guest_hl_ns, wall_ns);
    let total_cpu_pct = compute_cpu_pct(total_cpu_ns, wall_ns);

    let mut violations = Vec::new();
    let valid_proc_limit = cfg.max_proc_pct.is_finite() && cfg.max_proc_pct > 0.0;
    let valid_total_limit = cfg.max_total_pct.is_finite() && cfg.max_total_pct > 0.0;
    if !valid_proc_limit {
        violations.push(format!(
            "invalid max_proc_pct threshold: {} (must be finite and > 0)",
            cfg.max_proc_pct
        ));
    }
    if !valid_total_limit {
        violations.push(format!(
            "invalid max_total_pct threshold: {} (must be finite and > 0)",
            cfg.max_total_pct
        ));
    }
    for p in &processes {
        if p.offending {
            violations.push(format!(
                "process pid={} ({}, group={}) used {:.2}% >= {:.2}% | cmdline: {}",
                p.pid,
                p.name,
                p.group.as_str(),
                p.cpu_pct,
                cfg.max_proc_pct,
                truncate_display(&p.cmdline, 256)
            ));
        }
    }
    if valid_total_limit && total_cpu_pct >= cfg.max_total_pct {
        violations.push(format!(
            "stack aggregate total {:.2}% >= {:.2}% (waycompose={:.2}%, daemons={:.2}%, guest_hl={:.2}%)",
            total_cpu_pct,
            cfg.max_total_pct,
            groups.waycompose_pct,
            groups.daemons_pct,
            groups.guest_hl_pct
        ));
    }

    IdleCpuReport {
        label: cfg.label.clone(),
        passed: violations.is_empty(),
        settle_ms: u64::try_from(cfg.settle.as_millis()).unwrap_or(u64::MAX),
        window_ns: wall_ns,
        max_proc_pct: cfg.max_proc_pct,
        max_total_pct: cfg.max_total_pct,
        report_min_pct: cfg.report_min_pct,
        tracked_count: processes.len(),
        total_cpu_ns,
        total_cpu_pct,
        max_observed_proc_pct,
        groups,
        processes,
        violations,
    }
}

/// Run a live idle-CPU measurement: sleep `cfg.settle`, snapshot `t0`, sleep
/// `cfg.window`, snapshot `t1`, and evaluate against the strict gate.
pub fn measure_idle_cpu(cfg: &IdleCpuConfig) -> io::Result<IdleCpuReport> {
    if !cfg.settle.is_zero() {
        thread::sleep(cfg.settle);
    }

    let self_pid = std::process::id() as i32;
    let include_self = cfg.extra_pids.contains(&self_pid);

    let (t0_mark, mut t0) = platform::snapshot_processes(None)?;
    let t0_instant = Instant::now();

    if !cfg.window.is_zero() {
        thread::sleep(cfg.window);
    }

    let (_, mut t1) = platform::snapshot_processes(t0_mark)?;
    let wall_ns = t0_instant.elapsed().as_nanos().max(1);

    if !include_self {
        t0.retain(|p| p.pid != self_pid);
        t1.retain(|p| p.pid != self_pid);
    }

    Ok(evaluate_samples(&t0, &t1, wall_ns, cfg))
}

impl IdleCpuReport {
    /// Format a clear human-readable diagnostic report listing violations and
    /// every tracked process `>= report_min_pct` (default `0.05%`).
    pub fn format_human(&self) -> String {
        let mut out = String::new();
        let verdict = if self.passed { "PASS" } else { "FAIL" };
        let settle_s = self.settle_ms as f64 / 1000.0;
        let window_s = self.window_ns as f64 / 1_000_000_000.0;
        let _ = writeln!(
            out,
            "[idle-cpu] {verdict} label=\"{}\" settle={settle_s:.1}s window={window_s:.3}s tracked={} total={:.2}% (limit <{:.2}%, per-proc <{:.2}%)",
            self.label,
            self.tracked_count,
            self.total_cpu_pct,
            self.max_total_pct,
            self.max_proc_pct
        );
        if !self.violations.is_empty() {
            let _ = writeln!(out, "  violations:");
            for v in &self.violations {
                let _ = writeln!(out, "    - {v}");
            }
        }
        let _ = writeln!(
            out,
            "  groups: waycompose={:.2}% daemons={:.2}% guest_hl={:.2}%",
            self.groups.waycompose_pct, self.groups.daemons_pct, self.groups.guest_hl_pct
        );

        let visible: Vec<&ProcessCpuSample> = self
            .processes
            .iter()
            .filter(|p| p.offending || p.cpu_pct >= self.report_min_pct)
            .collect();
        if visible.is_empty() {
            if self.tracked_count == 0 {
                let _ = writeln!(out, "  processes: none tracked");
            } else {
                let _ = writeln!(
                    out,
                    "  processes (>= {:.2}%): none (all {} tracked processes < {:.2}%)",
                    self.report_min_pct, self.tracked_count, self.report_min_pct
                );
            }
        } else {
            let _ = writeln!(out, "  processes (>= {:.2}%):", self.report_min_pct);
            for p in visible {
                let cpu_ms = p.delta_cpu_ns as f64 / 1_000_000.0;
                let flag = if p.offending { " [OFFENDING]" } else { "" };
                let _ = writeln!(
                    out,
                    "    [{:<10}] pid={:<7} {:6.2}% ({:7.1}ms)  {}{}  --  {}",
                    p.group.as_str(),
                    p.pid,
                    p.cpu_pct,
                    cpu_ms,
                    p.name,
                    flag,
                    truncate_display(&p.cmdline, 512)
                );
            }
        }
        out
    }

    /// Serialize the full report as compact single-line JSON (zero external crates).
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        let window_ms = u64::try_from(self.window_ns / 1_000_000).unwrap_or(u64::MAX);
        let _ = write!(
            out,
            "{{\"label\":\"{}\",\"passed\":{},\"settle_ms\":{},\"window_ms\":{},\"window_ns\":{},\"max_proc_pct\":{:.3},\"max_total_pct\":{:.3},\"tracked_count\":{},\"total_cpu_pct\":{:.3},\"max_observed_proc_pct\":{:.3},\"total_cpu_ns\":{},\"groups\":{{\"waycompose_pct\":{:.3},\"daemons_pct\":{:.3},\"guest_hl_pct\":{:.3}}},\"violations\":[",
            json_escape(&self.label),
            self.passed,
            self.settle_ms,
            window_ms,
            self.window_ns,
            finite_or_zero(self.max_proc_pct),
            finite_or_zero(self.max_total_pct),
            self.tracked_count,
            finite_or_zero(self.total_cpu_pct),
            finite_or_zero(self.max_observed_proc_pct),
            self.total_cpu_ns,
            finite_or_zero(self.groups.waycompose_pct),
            finite_or_zero(self.groups.daemons_pct),
            finite_or_zero(self.groups.guest_hl_pct),
        );
        for (i, v) in self.violations.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{}\"", json_escape(v));
        }
        out.push_str("],\"processes\":[");
        let mut first = true;
        for p in &self.processes {
            if !p.offending && p.cpu_pct < self.report_min_pct {
                continue;
            }
            if !first {
                out.push(',');
            }
            first = false;
            let _ = write!(
                out,
                "{{\"pid\":{},\"ppid\":{},\"group\":\"{}\",\"name\":\"{}\",\"cmdline\":\"{}\",\"cpu_pct\":{:.3},\"cpu_ns\":{},\"offending\":{}}}",
                p.pid,
                p.ppid,
                p.group.as_str(),
                json_escape(&p.name),
                json_escape(&truncate_display(&p.cmdline, 512)),
                finite_or_zero(p.cpu_pct),
                p.delta_cpu_ns,
                p.offending
            );
        }
        out.push_str("]}");
        out
    }
}

/// Parse macOS `sysctl([CTL_KERN, KERN_PROCARGS2, pid])` raw buffer into a
/// space-joined command line string.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_kern_procargs2(buf: &[u8]) -> Option<String> {
    const MAX_PARSED_ARGS: usize = 512;
    const MAX_PARSED_BYTES: usize = 64 * 1024;
    if buf.len() < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc <= 0 {
        return None;
    }
    let mut pos = 4usize;
    // Skip exec_path up to its terminating NUL.
    while pos < buf.len() && buf[pos] != 0 {
        pos += 1;
    }
    // Skip NUL padding bytes separating exec_path from argv[0].
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    let limit = (argc as usize).min(MAX_PARSED_ARGS);
    let mut args = Vec::with_capacity(limit.min(64));
    let mut total_bytes = 0usize;
    for _ in 0..limit {
        if pos >= buf.len() || total_bytes >= MAX_PARSED_BYTES {
            break;
        }
        let start = pos;
        while pos < buf.len() && buf[pos] != 0 {
            pos += 1;
        }
        let slice = &buf[start..pos];
        if !slice.is_empty() {
            let take = slice.len().min(MAX_PARSED_BYTES - total_bytes);
            total_bytes += take;
            args.push(String::from_utf8_lossy(&slice[..take]).into_owned());
        }
        if pos < buf.len() {
            pos += 1;
        }
    }
    if args.is_empty() {
        None
    } else {
        Some(args.join(" "))
    }
}

/// Parse Linux `/proc/<pid>/stat` line into `(comm, ppid, utime_ticks, stime_ticks, starttime_ticks)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_proc_stat(content: &str) -> Option<(String, i32, u64, u64, u64)> {
    let open = content.find('(')?;
    let close = content.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = content[open + 1..close].to_string();
    let rest = content.get(close + 1..)?.trim_start();
    let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
    // Fields after `(comm)`:
    // 0: state (field 3)
    // 1: ppid (field 4)
    // 11: utime (field 14)
    // 12: stime (field 15)
    // 19: starttime (field 22)
    if fields.len() < 20 {
        return None;
    }
    let ppid: i32 = fields[1].parse().ok()?;
    let utime: u64 = fields[11].parse().ok()?;
    let stime: u64 = fields[12].parse().ok()?;
    let starttime: u64 = fields[19].parse().ok()?;
    Some((comm, ppid, utime, stime, starttime))
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{RawProcSample, basename, mach_ticks_to_ns, parse_kern_procargs2};
    use std::io;
    use std::mem::{MaybeUninit, align_of, offset_of, size_of};
    use std::sync::OnceLock;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }

    unsafe extern "C" {
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
    }

    // Compile-time layout audit against Apple XNU <sys/proc_info.h> and <mach/mach_time.h> on macOS arm64/x86_64.
    const _: () = {
        assert!(size_of::<MachTimebaseInfo>() == 8);
        assert!(align_of::<MachTimebaseInfo>() == 4);
        assert!(size_of::<libc::proc_taskinfo>() == 96);
        assert!(align_of::<libc::proc_taskinfo>() == 8);
        assert!(offset_of!(libc::proc_taskinfo, pti_virtual_size) == 0);
        assert!(offset_of!(libc::proc_taskinfo, pti_resident_size) == 8);
        assert!(offset_of!(libc::proc_taskinfo, pti_total_user) == 16);
        assert!(offset_of!(libc::proc_taskinfo, pti_total_system) == 24);
        assert!(offset_of!(libc::proc_taskinfo, pti_threads_user) == 32);
        assert!(offset_of!(libc::proc_taskinfo, pti_threads_system) == 40);
        assert!(offset_of!(libc::proc_taskinfo, pti_policy) == 48);
        assert!(offset_of!(libc::proc_taskinfo, pti_priority) == 92);
        assert!(libc::PROC_PIDTASKINFO == 4);

        assert!(size_of::<libc::proc_bsdinfo>() == 136);
        assert!(align_of::<libc::proc_bsdinfo>() == 8);
        assert!(offset_of!(libc::proc_bsdinfo, pbi_pid) == 12);
        assert!(offset_of!(libc::proc_bsdinfo, pbi_ppid) == 16);
        assert!(offset_of!(libc::proc_bsdinfo, pbi_comm) == 48);
        assert!(offset_of!(libc::proc_bsdinfo, pbi_name) == 64);
        assert!(offset_of!(libc::proc_bsdinfo, pbi_start_tvsec) == 120);
        assert!(offset_of!(libc::proc_bsdinfo, pbi_start_tvusec) == 128);
        assert!(libc::PROC_PIDTBSDINFO == 3);
    };

    fn timebase() -> (u32, u32) {
        static TB: OnceLock<(u32, u32)> = OnceLock::new();
        *TB.get_or_init(|| {
            let mut info = MaybeUninit::<MachTimebaseInfo>::zeroed();
            let rc = unsafe { mach_timebase_info(info.as_mut_ptr()) };
            if rc == 0 {
                let info = unsafe { info.assume_init() };
                if info.numer > 0 && info.denom > 0 {
                    return (info.numer, info.denom);
                }
            }
            (1, 1)
        })
    }

    fn argmax() -> usize {
        static ARGMAX: OnceLock<usize> = OnceLock::new();
        *ARGMAX.get_or_init(|| {
            let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
            let mut val: libc::c_int = 0;
            let mut size = size_of::<libc::c_int>();
            let rc = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    2,
                    (&mut val as *mut libc::c_int).cast(),
                    &mut size,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc == 0 && val > 0 {
                (val as usize).clamp(4096, 1024 * 1024)
            } else {
                262_144
            }
        })
    }

    fn c_buf_to_string(buf: &[libc::c_char]) -> String {
        let bytes: Vec<u8> = buf
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn list_all_pids() -> io::Result<Vec<libc::pid_t>> {
        const MAX_PID_CAP: usize = 1_048_576;
        let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count == 0 {
            return Ok(Vec::new());
        }
        let mut cap = (count as usize).saturating_add(128).clamp(256, MAX_PID_CAP);
        for _ in 0..4 {
            let mut pids = vec![0 as libc::pid_t; cap];
            let byte_len = pids
                .len()
                .saturating_mul(size_of::<libc::pid_t>())
                .min(libc::c_int::MAX as usize) as libc::c_int;
            let got = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), byte_len) };
            if got < 0 {
                return Err(io::Error::last_os_error());
            }
            let got_usize = got as usize;
            if got_usize < pids.len() {
                pids.truncate(got_usize);
                pids.retain(|&p| p > 0);
                return Ok(pids);
            }
            cap = cap.saturating_mul(2).min(MAX_PID_CAP);
        }
        let mut pids = vec![0 as libc::pid_t; cap];
        let byte_len = pids
            .len()
            .saturating_mul(size_of::<libc::pid_t>())
            .min(libc::c_int::MAX as usize) as libc::c_int;
        let got = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), byte_len) };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        pids.truncate((got as usize).min(pids.len()));
        pids.retain(|&p| p > 0);
        Ok(pids)
    }

    fn read_pidpath(pid: libc::pid_t) -> Option<String> {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let len = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if len <= 0 {
            return None;
        }
        let slice = &buf[..(len as usize).min(buf.len())];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let s = String::from_utf8_lossy(&slice[..end]).into_owned();
        if s.is_empty() { None } else { Some(s) }
    }

    fn read_cmdline_sysctl(pid: libc::pid_t) -> Option<String> {
        let mut buf = vec![0u8; argmax()];
        let mut size = buf.len();
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || size < 4 {
            return None;
        }
        parse_kern_procargs2(&buf[..size.min(buf.len())])
    }

    pub(super) fn snapshot_processes(
        t0_epoch_us: Option<u64>,
    ) -> io::Result<(Option<u64>, Vec<RawProcSample>)> {
        let now_epoch_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_micros()).ok());
        let (numer, denom) = timebase();
        let pids = list_all_pids()?;
        let mut out = Vec::with_capacity(pids.len());

        let task_size = size_of::<libc::proc_taskinfo>() as libc::c_int;
        let bsd_size = size_of::<libc::proc_bsdinfo>() as libc::c_int;

        for pid in pids {
            let mut ti = MaybeUninit::<libc::proc_taskinfo>::zeroed();
            let got = unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDTASKINFO,
                    0,
                    ti.as_mut_ptr().cast(),
                    task_size,
                )
            };
            if got != task_size {
                continue;
            }
            let ti = unsafe { ti.assume_init() };
            let total_ticks = ti.pti_total_user.saturating_add(ti.pti_total_system);
            let cpu_ns = mach_ticks_to_ns(total_ticks, numer, denom);

            let mut bsd = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
            let bsd_got = unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDTBSDINFO,
                    0,
                    bsd.as_mut_ptr().cast(),
                    bsd_size,
                )
            };
            if bsd_got != bsd_size {
                continue;
            }
            let bsd = unsafe { bsd.assume_init() };
            let ppid = bsd.pbi_ppid as i32;
            let start_key = bsd
                .pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(bsd.pbi_start_tvusec);

            let bsd_name = {
                let n = c_buf_to_string(&bsd.pbi_name);
                if n.is_empty() {
                    c_buf_to_string(&bsd.pbi_comm)
                } else {
                    n
                }
            };
            let pidpath = read_pidpath(pid);
            let name = pidpath
                .as_deref()
                .map(basename)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| bsd_name.clone());
            let cmdline = read_cmdline_sysctl(pid)
                .or(pidpath)
                .unwrap_or(bsd_name);

            out.push(RawProcSample {
                pid,
                ppid,
                name,
                cmdline,
                cpu_ns,
                start_key,
                started_after_t0: t0_epoch_us.is_some_and(|t0| start_key >= t0),
            });
        }

        Ok((now_epoch_us, out))
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{RawProcSample, basename, parse_linux_proc_stat};
    use std::fs;
    use std::io::{self, Read};
    use std::sync::OnceLock;

    fn clk_tck() -> u64 {
        static TCK: OnceLock<u64> = OnceLock::new();
        *TCK.get_or_init(|| {
            let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
            if v > 0 { v as u64 } else { 100 }
        })
    }

    fn boot_ticks_now() -> Option<u64> {
        let tck = clk_tck() as f64;
        fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
            .filter(|secs| secs.is_finite() && *secs >= 0.0)
            .map(|secs| (secs * tck) as u64)
    }

    fn read_cmdline(pid: i32) -> Option<String> {
        const MAX_CMDLINE_BYTES: u64 = 64 * 1024;
        let file = fs::File::open(format!("/proc/{pid}/cmdline")).ok()?;
        let mut raw = Vec::new();
        file.take(MAX_CMDLINE_BYTES).read_to_end(&mut raw).ok()?;
        let trimmed = raw
            .iter()
            .rposition(|&b| b != 0)
            .map_or(&[][..], |last| &raw[..=last]);
        if trimmed.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        for chunk in trimmed.split(|&b| b == 0) {
            if !chunk.is_empty() {
                parts.push(String::from_utf8_lossy(chunk).into_owned());
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" "))
        }
    }

    pub(super) fn snapshot_processes(
        t0_boot_ticks: Option<u64>,
    ) -> io::Result<(Option<u64>, Vec<RawProcSample>)> {
        let now_ticks = boot_ticks_now();
        let tck = clk_tck() as u128;
        let mut out = Vec::new();

        for entry in fs::read_dir("/proc")? {
            let Ok(entry) = entry else { continue };
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<i32>() else {
                continue;
            };
            if pid <= 0 {
                continue;
            }
            let Ok(stat_text) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            let Some((comm, ppid, utime, stime, starttime)) = parse_linux_proc_stat(&stat_text)
            else {
                continue;
            };

            let total_ticks = utime.saturating_add(stime) as u128;
            let cpu_ns = total_ticks.saturating_mul(1_000_000_000) / tck;

            let exe_name = fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .map(|p| basename(&p.to_string_lossy()).to_string())
                .filter(|s| !s.is_empty());
            let cmdline = read_cmdline(pid).unwrap_or_else(|| comm.clone());
            let name = exe_name.unwrap_or(comm);

            out.push(RawProcSample {
                pid,
                ppid,
                name,
                cmdline,
                cpu_ns,
                start_key: starttime,
                started_after_t0: t0_boot_ticks.is_some_and(|t0| starttime >= t0),
            });
        }

        Ok((now_ticks, out))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod platform {
    use super::RawProcSample;
    use std::io;

    pub(super) fn snapshot_processes(
        _t0_mark: Option<u64>,
    ) -> io::Result<(Option<u64>, Vec<RawProcSample>)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "idle-cpu sampling is only implemented on macOS and Linux",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_sample(
        pid: i32,
        ppid: i32,
        name: &str,
        cmdline: &str,
        cpu_ns: u128,
        start_key: u64,
    ) -> RawProcSample {
        RawProcSample {
            pid,
            ppid,
            name: name.to_string(),
            cmdline: cmdline.to_string(),
            cpu_ns,
            start_key,
            started_after_t0: false,
        }
    }

    #[test]
    fn cpu_pct_and_mach_timebase_conversion() {
        // Exact 1.00% over 5 seconds = 50_000_000 ns
        assert_eq!(compute_cpu_pct(50_000_000, 5_000_000_000), 1.0);
        // 0.99% over 5 seconds = 49_500_000 ns
        assert!((compute_cpu_pct(49_500_000, 5_000_000_000) - 0.99).abs() < 1e-12);
        // Zero wall time safely returns 0.0
        assert_eq!(compute_cpu_pct(1_000, 0), 0.0);

        // Apple Silicon timebase: 24 MHz => 125/3 ns per tick
        assert_eq!(mach_ticks_to_ns(24_000_000, 125, 3), 1_000_000_000);
        // Intel macOS timebase: 1/1 ns per tick
        assert_eq!(mach_ticks_to_ns(1_000_000_000, 1, 1), 1_000_000_000);
    }

    #[test]
    fn process_classification_covers_all_groups_and_ignores_unrelated() {
        assert_eq!(
            classify_process("wc-compositor", "/nix/store/x/bin/wc-compositor"),
            Some(ProcessGroup::Waycompose)
        );
        assert_eq!(
            classify_process(".wc-compositor-wrapped", "/nix/store/x/bin/.wc-compositor-wrapped"),
            Some(ProcessGroup::Waycompose)
        );
        assert_eq!(
            classify_process("wc-tray", "wc-tray"),
            Some(ProcessGroup::Waycompose)
        );
        assert_eq!(
            classify_process("sv-guest", "sv-guest wayland --socket wayland-0"),
            Some(ProcessGroup::Waycompose)
        );
        assert_eq!(
            classify_process("wc-hl-manager", "wc-hl-manager --socket /tmp/mgr.sock"),
            Some(ProcessGroup::Daemons)
        );
        assert_eq!(
            classify_process("wc-hl-face", "/Applications/Firefox.app/Contents/MacOS/wc-hl-face"),
            Some(ProcessGroup::Daemons)
        );
        assert_eq!(
            classify_process("xwayland-satellite", "xwayland-satellite :0"),
            Some(ProcessGroup::Daemons)
        );
        assert_eq!(
            classify_process("hl", "/nix/store/x/bin/hl --sysroot /foo /bin/kwin_wayland"),
            Some(ProcessGroup::GuestHl)
        );
        assert_eq!(
            classify_process("bash", "bash /nix/store/x/bin/wc-hl-container-runner /tmp/run /bin/sh"),
            Some(ProcessGroup::GuestHl)
        );
        // Unrelated and runner processes must NOT be classified.
        assert_eq!(classify_process("wc-neo-testrunner", "wc-neo-testrunner idle-cpu"), None);
        assert_eq!(classify_process("bash", "bash -c echo hl"), None);
        assert_eq!(classify_process("firefox", "/usr/bin/firefox"), None);
    }

    #[test]
    fn descendant_of_hl_is_classified_as_guest_hl() {
        let wall_ns = 5_000_000_000u128;
        let t0 = vec![
            mk_sample(100, 1, "hl", "hl --sysroot /s /bin/systemd", 10_000_000, 1000),
            mk_sample(101, 100, "kwin_wayland", "kwin_wayland --socket kwin-0", 20_000_000, 1001),
            mk_sample(102, 101, "plasmashell", "plasmashell --no-respawn", 30_000_000, 1002),
            mk_sample(200, 1, "unrelated-app", "unrelated-app", 1_000_000, 1003),
        ];
        let t1 = vec![
            mk_sample(100, 1, "hl", "hl --sysroot /s /bin/systemd", 15_000_000, 1000),
            mk_sample(101, 100, "kwin_wayland", "kwin_wayland --socket kwin-0", 30_000_000, 1001),
            mk_sample(102, 101, "plasmashell", "plasmashell --no-respawn", 45_000_000, 1002),
            // Unrelated process burning 100% CPU must be ignored.
            mk_sample(200, 1, "unrelated-app", "unrelated-app", 5_001_000_000, 1003),
        ];
        let report = evaluate_samples(&t0, &t1, wall_ns, &IdleCpuConfig::default());
        assert!(report.passed);
        assert_eq!(report.tracked_count, 3);
        assert!((report.groups.guest_hl_pct - 0.60).abs() < 1e-9);
        assert!((report.total_cpu_pct - 0.60).abs() < 1e-9);
        // Sorted descending by CPU usage: plasmashell (0.30%), kwin (0.20%), hl (0.10%).
        assert_eq!(report.processes[0].pid, 102);
        assert_eq!(report.processes[1].pid, 101);
        assert_eq!(report.processes[2].pid, 100);
    }

    #[test]
    fn threshold_per_process_099_passes_and_100_fails() {
        let wall_ns = 5_000_000_000u128; // 5s
        let cfg = IdleCpuConfig::default();

        // 0.99% = 49_500_000 ns over 5s => PASS
        let t0 = vec![mk_sample(10, 1, "sv-guest", "sv-guest wayland", 100_000, 1)];
        let t1_pass = vec![mk_sample(10, 1, "sv-guest", "sv-guest wayland", 49_600_000, 1)];
        let r_pass = evaluate_samples(&t0, &t1_pass, wall_ns, &cfg);
        assert!(r_pass.passed, "0.99% should pass: {:?}", r_pass.violations);
        assert!((r_pass.total_cpu_pct - 0.99).abs() < 1e-9);
        assert!(!r_pass.processes[0].offending);

        // 1.00% = 50_000_000 ns over 5s => FAIL (strict `< 1.0%`)
        let t1_fail = vec![mk_sample(10, 1, "sv-guest", "sv-guest wayland", 50_100_000, 1)];
        let r_fail = evaluate_samples(&t0, &t1_fail, wall_ns, &cfg);
        assert!(!r_fail.passed, "1.00% must fail strict < 1.0% gate");
        assert!(r_fail.processes[0].offending);
        assert_eq!(r_fail.violations.len(), 2); // per-proc + aggregate
        let text = r_fail.format_human();
        assert!(text.contains("FAIL"));
        assert!(text.contains("pid=10"));
        assert!(text.contains("sv-guest wayland"));
    }

    #[test]
    fn threshold_aggregate_099_passes_and_100_fails_even_when_each_proc_under_limit() {
        let wall_ns = 5_000_000_000u128; // 5s
        let cfg = IdleCpuConfig::default();

        // Three processes: 0.40% + 0.30% + 0.29% = 0.99% => PASS
        let t0 = vec![
            mk_sample(10, 1, "wc-compositor", "wc-compositor", 0, 1),
            mk_sample(20, 1, "wc-hl-manager", "wc-hl-manager", 0, 2),
            mk_sample(30, 1, "hl", "hl /bin/kwin_wayland", 0, 3),
        ];
        let t1_pass = vec![
            mk_sample(10, 1, "wc-compositor", "wc-compositor", 20_000_000, 1), // 0.40%
            mk_sample(20, 1, "wc-hl-manager", "wc-hl-manager", 15_000_000, 2), // 0.30%
            mk_sample(30, 1, "hl", "hl /bin/kwin_wayland", 14_500_000, 3),     // 0.29%
        ];
        let r_pass = evaluate_samples(&t0, &t1_pass, wall_ns, &cfg);
        assert!(r_pass.passed, "0.99% aggregate should pass: {:?}", r_pass.violations);
        assert!((r_pass.total_cpu_pct - 0.99).abs() < 1e-9);

        // Three processes: 0.40% + 0.30% + 0.30% = 1.00% => FAIL aggregate
        let t1_fail = vec![
            mk_sample(10, 1, "wc-compositor", "wc-compositor", 20_000_000, 1), // 0.40%
            mk_sample(20, 1, "wc-hl-manager", "wc-hl-manager", 15_000_000, 2), // 0.30%
            mk_sample(30, 1, "hl", "hl /bin/kwin_wayland", 15_000_000, 3),     // 0.30%
        ];
        let r_fail = evaluate_samples(&t0, &t1_fail, wall_ns, &cfg);
        assert!(!r_fail.passed, "1.00% aggregate must fail");
        assert!(r_fail.processes.iter().all(|p| !p.offending));
        assert_eq!(r_fail.violations.len(), 1);
        assert!(r_fail.violations[0].contains("stack aggregate total"));
        let json = r_fail.to_json();
        assert!(json.contains("\"passed\":false"));
        assert!(json.contains("\"waycompose_pct\":0.400"));
        assert!(json.contains("\"daemons_pct\":0.300"));
        assert!(json.contains("\"guest_hl_pct\":0.300"));
    }

    #[test]
    fn parse_darwin_kern_procargs2_and_linux_proc_stat() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&3i32.to_ne_bytes());
        buf.extend_from_slice(b"/nix/store/abc/bin/hl\0\0\0");
        buf.extend_from_slice(b"hl\0--sysroot\0/tmp/root\0HOME=/tmp\0");
        assert_eq!(
            parse_kern_procargs2(&buf).as_deref(),
            Some("hl --sysroot /tmp/root")
        );

        let stat = "4242 (my (weird) proc) S 1001 4242 1001 0 -1 4194304 10 0 0 0 123 45 0 0 20 0 1 0 987654 1000 100";
        let (comm, ppid, utime, stime, starttime) = parse_linux_proc_stat(stat).unwrap();
        assert_eq!(comm, "my (weird) proc");
        assert_eq!(ppid, 1001);
        assert_eq!(utime, 123);
        assert_eq!(stime, 45);
        assert_eq!(starttime, 987654);

        // Adversarial huge argc with NUL-filled buffer stays bounded.
        let mut crafted = Vec::with_capacity(4 + 4 + 10_000);
        crafted.extend_from_slice(&i32::MAX.to_ne_bytes());
        crafted.extend_from_slice(b"a\0b\0");
        crafted.resize(10_008, 0);
        assert_eq!(parse_kern_procargs2(&crafted).as_deref(), Some("b"));
    }

    #[test]
    fn non_finite_thresholds_fail_gate_and_emit_valid_json() {
        let cfg = IdleCpuConfig {
            max_proc_pct: f64::NAN,
            max_total_pct: f64::INFINITY,
            ..IdleCpuConfig::default()
        };
        let report = evaluate_samples(&[], &[], 5_000_000_000, &cfg);
        assert!(!report.passed, "NaN/inf thresholds must never silently pass");
        assert_eq!(report.violations.len(), 2);
        let json = report.to_json();
        assert!(json.contains("\"max_proc_pct\":0.000"));
        assert!(json.contains("\"max_total_pct\":0.000"));
        assert!(!json.contains(":NaN"));
        assert!(!json.contains(":inf"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_linux_proc_sampling_distinguishes_sleeping_vs_busy_child() {
        use std::process::{Command, Stdio};

        // 1. Sleeping child: should consume ~0% CPU and PASS the strict < 1.0% gate.
        let mut sleeper = Command::new("/bin/sh")
            .arg("-c")
            .arg("sleep 5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleeping child");
        let sleeper_pid = sleeper.id() as i32;

        let sleep_report = measure_idle_cpu(&IdleCpuConfig {
            label: "linux-sleeper".into(),
            settle: Duration::from_millis(100),
            window: Duration::from_millis(400),
            max_proc_pct: 1.0,
            max_total_pct: 1.0,
            report_min_pct: 0.05,
            extra_pids: vec![sleeper_pid],
            extra_names: Vec::new(),
        })
        .expect("measure sleeping child");

        let _ = sleeper.kill();
        let _ = sleeper.wait();

        assert!(
            sleep_report.tracked_count >= 1,
            "expected sleeper pid {sleeper_pid} to be tracked"
        );
        let sleeper_entry = sleep_report
            .processes
            .iter()
            .find(|p| p.pid == sleeper_pid)
            .expect("sleeper pid in report");
        assert!(
            sleeper_entry.cpu_pct < 1.0,
            "sleeping child unexpectedly used {:.2}% CPU",
            sleeper_entry.cpu_pct
        );

        // 2. Busy spinning child: must consume >> 1.0% CPU and FAIL the strict gate.
        let mut spinner = Command::new("/bin/sh")
            .arg("-c")
            .arg("i=0; while true; do i=$((i + 1)); done")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn busy child");
        let spinner_pid = spinner.id() as i32;

        let busy_report = measure_idle_cpu(&IdleCpuConfig {
            label: "linux-spinner".into(),
            settle: Duration::from_millis(100),
            window: Duration::from_millis(500),
            max_proc_pct: 1.0,
            max_total_pct: 1.0,
            report_min_pct: 0.05,
            extra_pids: vec![spinner_pid],
            extra_names: Vec::new(),
        })
        .expect("measure busy child");

        let _ = spinner.kill();
        let _ = spinner.wait();

        assert!(
            !busy_report.passed,
            "busy spinning child must FAIL < 1.0% gate: {}",
            busy_report.format_human()
        );
        let spinner_entry = busy_report
            .processes
            .iter()
            .find(|p| p.pid == spinner_pid)
            .expect("spinner pid in report");
        assert!(
            spinner_entry.offending && spinner_entry.cpu_pct >= 10.0,
            "expected busy child >= 10% CPU, got {:.2}%",
            spinner_entry.cpu_pct
        );
    }
}
