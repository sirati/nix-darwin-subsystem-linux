#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! macOS Keychain + Touch ID unlock bridge CLI for unmodified upstream `gnome-keyring-daemon`.
//!
//! Built as a native Mach-O arm64 binary executable both on macOS and transparently
//! from inside HyperLinux via the `hl` binfmt Mach-O trampoline.
//!
//! Usage:
//! - `wc-touchid-keyring status [--account <user>]`
//! - `wc-touchid-keyring store [--account <user>]`   (passphrase piped on stdin)
//! - `wc-touchid-keyring unlock [--account <user>]`  (Touch ID -> `<passphrase>\n` on stdout)
//! - `wc-touchid-keyring delete [--account <user>]`

use std::process::ExitCode;

use wc_hl_container::hw_keyring::{CliCommand, cli_usage, parse_cli_args};

#[cfg(target_os = "macos")]
fn run_platform(cli: &wc_hl_container::hw_keyring::CliArgs) -> Result<(), String> {
    use std::io;
    use wc_hl_container::hw_fingerprint::macos::MacOsFingerprintBackend;
    use wc_hl_container::hw_keyring::macos::MacOsKeychainBackend;
    use wc_hl_container::hw_keyring::{TouchIdKeyringService, run_cli_with_service};

    let service = TouchIdKeyringService::new(
        MacOsKeychainBackend::new(),
        MacOsFingerprintBackend::new(),
    );
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_cli_with_service(&service, cli, stdin.lock(), stdout.lock())
}

#[cfg(not(target_os = "macos"))]
fn run_platform(_cli: &wc_hl_container::hw_keyring::CliArgs) -> Result<(), String> {
    Err("wc-touchid-keyring requires macOS Keychain and Touch ID (darwin host)".to_string())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_cli_args(args) {
        Ok(cli) => cli,
        Err(err) => {
            eprintln!("wc-touchid-keyring: {err}");
            return ExitCode::from(2);
        }
    };

    if cli.command == CliCommand::Help {
        println!("{}", cli_usage());
        return ExitCode::SUCCESS;
    }

    match run_platform(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("wc-touchid-keyring: {err}");
            ExitCode::FAILURE
        }
    }
}
