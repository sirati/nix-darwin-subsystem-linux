//! Immediate crash-safe JSONL persistence using `O_SYNC` + `F_FULLFSYNC` (macOS)
//! or `fdatasync` (Linux) on every single line written.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct SyncLog {
    file: File,
    echo_stdout: bool,
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

fn force_durable(fd: i32) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        // F_FULLFSYNC flushes both kernel buffers and drive write cache on macOS.
        if unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) } != 0 {
            if unsafe { libc::fsync(fd) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        if unsafe { libc::fdatasync(fd) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

use crate::idle_cpu::{IdleCpuReport, IdleCpuTestSummary};

pub struct TestOutcome<'a> {
    pub index: usize,
    pub total: usize,
    pub name: &'a str,
    pub status: &'a str,
    pub rc: i32,
    pub duration_ms: u128,
    pub output_tail: &'a str,
    pub idle_cpu: Option<&'a IdleCpuTestSummary>,
}

impl SyncLog {
    pub fn open(path: &Path, echo_stdout: bool) -> io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_SYNC)
            .open(path)?;
        // Also flush parent directory entry so the new file name survives panic.
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = File::open(parent)
        {
            let _ = unsafe { libc::fsync(dir.as_raw_fd()) };
        }
        Ok(Self { file, echo_stdout })
    }

    pub fn write_line(&mut self, json_line: &str) -> io::Result<()> {
        let mut buf = Vec::with_capacity(json_line.len() + 1);
        buf.extend_from_slice(json_line.as_bytes());
        buf.push(b'\n');
        self.file.write_all(&buf)?;
        self.file.flush()?;
        force_durable(self.file.as_raw_fd())?;
        if self.echo_stdout {
            let mut out = io::stdout().lock();
            let _ = out.write_all(&buf);
            let _ = out.flush();
        }
        Ok(())
    }

    pub fn record_event(&mut self, event: &str, detail: &str) -> io::Result<()> {
        let ts = now_millis();
        let line = format!(
            "{{\"ts_ms\":{ts},\"event\":\"{}\",\"detail\":\"{}\"}}",
            json_escape(event),
            json_escape(detail)
        );
        self.write_line(&line)
    }

    pub fn record_test_start(&mut self, index: usize, total: usize, name: &str) -> io::Result<()> {
        let ts = now_millis();
        let line = format!(
            "{{\"ts_ms\":{ts},\"event\":\"test_start\",\"index\":{index},\"total\":{total},\"name\":\"{}\"}}",
            json_escape(name)
        );
        self.write_line(&line)
    }

    pub fn record_idle_cpu(
        &mut self,
        test_name: Option<&str>,
        phase: &str,
        report: &IdleCpuReport,
    ) -> io::Result<()> {
        let ts = now_millis();
        let test_field = match test_name {
            Some(t) => format!(",\"test\":\"{}\"", json_escape(t)),
            None => String::new(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts},\"event\":\"idle_cpu\"{test_field},\"phase\":\"{}\",\"report\":{}}}",
            json_escape(phase),
            report.to_json()
        );
        self.write_line(&line)
    }

    pub fn record_test_end(&mut self, o: &TestOutcome<'_>) -> io::Result<()> {
        let ts = now_millis();
        let idle_field = match o.idle_cpu {
            Some(s) => format!(",\"idle_cpu\":{}", s.to_json()),
            None => String::new(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts},\"event\":\"test_end\",\"index\":{},\"total\":{},\"name\":\"{}\",\"status\":\"{}\",\"rc\":{},\"duration_ms\":{},\"output_tail\":\"{}\"{idle_field}}}",
            o.index,
            o.total,
            json_escape(o.name),
            json_escape(o.status),
            o.rc,
            o.duration_ms,
            json_escape(o.output_tail)
        );
        self.write_line(&line)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryState {
    pub completed: BTreeSet<String>,
    pub interrupted_in_flight: Option<String>,
}

fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            return Some(out);
        }
        if c == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?);
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                other => out.push(other),
            }
        } else {
            out.push(c);
        }
    }
    None
}

/// Inspect a crash-safe log to determine which tests completed and whether one
/// was mid-flight when the host crashed or lost power.
pub fn inspect_recovery(path: &Path) -> io::Result<RecoveryState> {
    let mut state = RecoveryState::default();
    if !path.exists() {
        return Ok(state);
    }
    let file = File::open(path)?;
    for line in BufReader::new(file).lines() {
        let line = line?;
        let Some(ev) = extract_json_str(&line, "event") else {
            continue;
        };
        match ev.as_str() {
            "test_start" => {
                state.interrupted_in_flight = extract_json_str(&line, "name");
            }
            "test_end" => {
                if let Some(name) = extract_json_str(&line, "name") {
                    if state.interrupted_in_flight.as_deref() == Some(name.as_str()) {
                        state.interrupted_in_flight = None;
                    }
                    state.completed.insert(name);
                }
            }
            _ => {}
        }
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immediate_sync_log_and_crash_recovery_detection() {
        let path = std::env::temp_dir().join(format!("wc-neo-log-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let mut log = SyncLog::open(&path, false).unwrap();
            log.record_test_start(0, 2, "vm-limit-probe").unwrap();
            log.record_test_end(&TestOutcome {
                index: 0,
                total: 2,
                name: "vm-limit-probe",
                status: "pass",
                rc: 0,
                duration_ms: 12,
                output_tail: "max=64",
                idle_cpu: None,
            })
            .unwrap();
            log.record_test_start(1, 2, "safe-fork").unwrap();
            // Simulate sudden kernel panic before test_end is written.
        }
        let rec = inspect_recovery(&path).unwrap();
        assert!(rec.completed.contains("vm-limit-probe"));
        assert_eq!(rec.interrupted_in_flight.as_deref(), Some("safe-fork"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn extract_json_str_decodes_unicode_control_escapes() {
        let escaped = json_escape("probe\x07\x1bname");
        let line = format!("{{\"event\":\"test_start\",\"name\":\"{escaped}\"}}");
        assert_eq!(
            extract_json_str(&line, "name").as_deref(),
            Some("probe\x07\x1bname")
        );
    }
}
