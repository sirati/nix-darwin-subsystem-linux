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

fn fsync_fd(fd: i32) -> io::Result<()> {
    loop {
        if unsafe { libc::fsync(fd) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

fn force_durable(fd: i32) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        // F_FULLFSYNC flushes both kernel buffers and drive write cache on macOS.
        loop {
            if unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) } == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return fsync_fd(fd);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        loop {
            if unsafe { libc::fdatasync(fd) } == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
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
            let _ = fsync_fd(dir.as_raw_fd());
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

/// Parse a JSON string literal starting at `bytes[*pos]` (which must be `b'"'`).
/// Advances `*pos` to the byte immediately after the closing `b'"'`.
fn parse_json_string_at(s: &str, pos: &mut usize) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.get(*pos) != Some(&b'"') {
        return None;
    }
    *pos += 1;
    let mut out = String::new();
    let mut chars = s[*pos..].char_indices();
    while let Some((rel, c)) = chars.next() {
        if c == '"' {
            *pos += rel + 1;
            return Some(out);
        }
        if c == '\\' {
            let (_, esc) = chars.next()?;
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000c}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?.1);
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

fn skip_json_ws(bytes: &[u8], pos: &mut usize) {
    while let Some(&b) = bytes.get(*pos) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        } else {
            break;
        }
    }
}

/// Skip one JSON value at `pos` (string, nested object/array, number, bool, null).
fn skip_json_value(s: &str, pos: &mut usize) -> Option<()> {
    let bytes = s.as_bytes();
    skip_json_ws(bytes, pos);
    match *bytes.get(*pos)? {
        b'"' => {
            parse_json_string_at(s, pos)?;
            Some(())
        }
        b'{' | b'[' => {
            let mut depth = 0usize;
            while *pos < bytes.len() {
                match bytes[*pos] {
                    b'"' => {
                        parse_json_string_at(s, pos)?;
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        *pos += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        *pos += 1;
                        if depth == 0 {
                            return Some(());
                        }
                    }
                    _ => {
                        *pos += 1;
                    }
                }
            }
            None
        }
        _ => {
            while let Some(&b) = bytes.get(*pos) {
                if matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                    break;
                }
                *pos += 1;
            }
            Some(())
        }
    }
}

/// Extract a top-level string field from a single-line JSON object without
/// being fooled by matching substrings inside nested objects or string values.
fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut pos = 0usize;
    skip_json_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return None;
    }
    pos += 1;
    loop {
        skip_json_ws(bytes, &mut pos);
        match bytes.get(pos)? {
            b'}' => return None,
            b',' => {
                pos += 1;
                continue;
            }
            b'"' => {
                let field = parse_json_string_at(line, &mut pos)?;
                skip_json_ws(bytes, &mut pos);
                if bytes.get(pos) != Some(&b':') {
                    return None;
                }
                pos += 1;
                skip_json_ws(bytes, &mut pos);
                if field == key {
                    return parse_json_string_at(line, &mut pos);
                }
                skip_json_value(line, &mut pos)?;
            }
            _ => return None,
        }
    }
}

/// Inspect a crash-safe log to determine which tests completed and whether one
/// was mid-flight when the host crashed or lost power.
pub fn inspect_recovery(path: &Path) -> io::Result<RecoveryState> {
    let mut state = RecoveryState::default();
    if !path.exists() {
        return Ok(state);
    }
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        let n = loop {
            match reader.read_until(b'\n', &mut raw) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        if n == 0 {
            break;
        }
        // Tolerate a crash-torn trailing line containing NUL or invalid UTF-8 bytes
        // by decoding lossily and requiring a structurally closed JSON object.
        let line = String::from_utf8_lossy(&raw);
        let trimmed = line.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            continue;
        }
        let Some(ev) = extract_json_str(trimmed, "event") else {
            continue;
        };
        match ev.as_str() {
            "test_start" => {
                state.interrupted_in_flight = extract_json_str(trimmed, "name");
            }
            "test_end" => {
                if let Some(name) = extract_json_str(trimmed, "name") {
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

    #[test]
    fn extract_json_str_ignores_nested_objects_and_string_substrings() {
        let line = "{\"detail\":\"fake \\\"name\\\":\\\"wrong\\\"\",\"nested\":{\"name\":\"inner\"},\"event\":\"test_end\",\"name\":\"real-test\"}";
        assert_eq!(extract_json_str(line, "event").as_deref(), Some("test_end"));
        assert_eq!(extract_json_str(line, "name").as_deref(), Some("real-test"));
        // Nested-only key must not be returned as top-level.
        let nested_only = "{\"nested\":{\"name\":\"inner\"},\"event\":\"idle_cpu\"}";
        assert_eq!(extract_json_str(nested_only, "name"), None);
    }

    #[test]
    fn inspect_recovery_survives_torn_non_utf8_trailing_line() {
        let path = std::env::temp_dir().join(format!(
            "wc-neo-log-torn-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        {
            let mut f = File::create(&path).unwrap();
            f.write_all(b"{\"ts_ms\":1,\"event\":\"test_start\",\"index\":0,\"total\":2,\"name\":\"done-test\"}\n")
                .unwrap();
            f.write_all(b"{\"ts_ms\":2,\"event\":\"test_end\",\"index\":0,\"total\":2,\"name\":\"done-test\",\"status\":\"pass\",\"rc\":0,\"duration_ms\":5,\"output_tail\":\"\"}\n")
                .unwrap();
            f.write_all(b"{\"ts_ms\":3,\"event\":\"test_start\",\"index\":1,\"total\":2,\"name\":\"crashed-test\"}\n")
                .unwrap();
            // Simulate power-loss torn write with invalid UTF-8 and NUL bytes.
            f.write_all(b"{\"ts_ms\":4,\"event\":\"test_end\",\"name\":\"crashed\xff\xfe\x00")
                .unwrap();
        }
        let rec = inspect_recovery(&path).unwrap();
        assert!(rec.completed.contains("done-test"));
        assert!(!rec.completed.contains("crashed-test"));
        assert_eq!(rec.interrupted_in_flight.as_deref(), Some("crashed-test"));
        let _ = std::fs::remove_file(&path);
    }
}
