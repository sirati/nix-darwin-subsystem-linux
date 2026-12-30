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
        let name = parts[0].trim();
        let command = parts[3].trim();
        if name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("manifest line {} has empty test name", lineno + 1),
            ));
        }
        if command.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("manifest line {} has empty command", lineno + 1),
            ));
        }
        out.push(TestCase {
            name: name.to_string(),
            timeout_secs,
            risk: parts[2].trim().to_string(),
            command: command.to_string(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_manifest_parses_valid_and_rejects_empty_name_or_command() {
        let ok = parse_manifest("# comment\n\nboot-check\t30\tlow\techo ok\n").unwrap();
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].name, "boot-check");
        assert_eq!(ok[0].timeout_secs, 30);
        assert_eq!(ok[0].risk, "low");
        assert_eq!(ok[0].command, "echo ok");

        assert!(parse_manifest("\t30\tlow\techo ok\n").is_err());
        assert!(parse_manifest("boot-check\t30\tlow\t   \n").is_err());
        assert!(parse_manifest("boot-check\tnotanumber\tlow\techo ok\n").is_err());
        assert!(parse_manifest("too\tfew\tcols\n").is_err());
    }
}
