#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
//! Crash-safe hardware test runner for MacBook Neo.
//!
//! Guarantees:
//! - Never starts tests without explicit user approval from the native macOS UI
//!   (unless `--headless-approved` is passed for local Linux CI testing).
//! - Persists every event immediately to disk via `O_SYNC` + `F_FULLFSYNC`
//!   (macOS) / `fdatasync` (Linux) before and after every single test.
//! - Supports graceful pause after the current test finishes, plus resume and
//!   crash-recovery inspection.
#![cfg(unix)]

pub mod idle_cpu;
pub mod manifest;
pub mod runner;
pub mod synclog;
