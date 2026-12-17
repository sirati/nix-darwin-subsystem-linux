//! Simple line-oriented test manifest format (zero external parser crates).
//!
//! Each non-comment line has tab-separated fields:
//! `<name>\t<timeout_secs>\t<risk>\t<command_and_args_shell_line>`

use std::fs;
use std::io;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestCase {
    pub name: String,
    pub timeout_secs: u64,
    pub risk: String,
    pub command: String,
}

pub fn load_manifest(path: &Path) -> io::Result<Vec<TestCase>> {
    let text = fs::read_to_string(path)?;
    parse_manifest(&text)
}

pub fn parse_manifest(text: &str) -> io::Result<Vec<TestCase>> {
    let mut out = Vec::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.splitn(4, '\t').collect();
        if parts.len() != 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("manifest line {} must have 4 tab-separated columns", lineno + 1),
            ));
        }
        let timeout_secs: u64 = parts[1].trim().parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("manifest line {} has invalid timeout", lineno + 1),
            )
        })?;
        out.push(TestCase {
            name: parts[0].trim().to_string(),
            timeout_secs,
            risk: parts[2].trim().to_string(),
            command: parts[3].trim().to_string(),
        });
    }
    Ok(out)
}
