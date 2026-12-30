#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
//! CLI entry point for `wc-neo-testrunner`.
//!
//! Suite mode:
//!   wc-neo-testrunner --manifest <file> --log <jsonl> [--title <name>]
//!                     [--ui <path>] [--ui-app <bundle>] [--headless-approved]
//!                     [--resume] [--shell <path>]
//!                     [--idle-settle-secs 3] [--idle-window-secs 5]
//!                     [--idle-max-proc-pct 1.0] [--idle-max-total-pct 1.0]
//!                     [--no-idle-cpu-gate]
//!
//! Standalone strict idle-CPU gate:
//!   wc-neo-testrunner idle-cpu [--settle-secs 3] [--window-secs 5]
//!                              [--max-proc-pct 1.0] [--max-total-pct 1.0]
//!                              [--report-min-pct 0.05] [--json] [--label NAME]
//!                              [--pid PID]... [--match-name NAME]...

#[cfg(unix)]
mod cli {
    use std::path::PathBuf;
    use std::time::Duration;

    use wc_neo_testrunner::idle_cpu::{IdleCpuConfig, measure_idle_cpu};
    use wc_neo_testrunner::manifest::load_manifest;
    use wc_neo_testrunner::runner::{IdleCpuGate, RunConfig, execute_suite};

fn parse_nonneg_f64(flag: &str, raw: Option<String>) -> f64 {
    let Some(s) = raw else {
        eprintln!("missing value for {flag}");
        std::process::exit(2);
    };
    match s.parse::<f64>() {
        Ok(v) if v.is_finite() && v >= 0.0 => v,
        _ => {
            eprintln!("invalid value for {flag}: {s} (expected non-negative number)");
            std::process::exit(2);
        }
    }
}

fn parse_pos_f64(flag: &str, raw: Option<String>) -> f64 {
    let v = parse_nonneg_f64(flag, raw);
    if v <= 0.0 {
        eprintln!("invalid value for {flag}: {v} (must be > 0)");
        std::process::exit(2);
    }
    v
}

fn parse_duration_nonneg(flag: &str, raw: Option<String>) -> Duration {
    let secs = parse_nonneg_f64(flag, raw);
    Duration::try_from_secs_f64(secs).unwrap_or_else(|_| {
        eprintln!("invalid duration for {flag}: {secs} (out of range)");
        std::process::exit(2);
    })
}

fn parse_duration_pos(flag: &str, raw: Option<String>) -> Duration {
    let secs = parse_pos_f64(flag, raw);
    Duration::try_from_secs_f64(secs).unwrap_or_else(|_| {
        eprintln!("invalid duration for {flag}: {secs} (out of range)");
        std::process::exit(2);
    })
}
fn parse_string(flag: &str, raw: Option<String>) -> String {
    match raw {
        Some(s) => s,
        None => {
            eprintln!("missing value for {flag}");
            std::process::exit(2);
        }
    }
}

fn print_idle_cpu_usage() {
    eprintln!(
        "usage: wc-neo-testrunner idle-cpu [--settle-secs 3] [--window-secs 5] \
         [--max-proc-pct 1.0] [--max-total-pct 1.0] [--report-min-pct 0.05] \
         [--json] [--label NAME] [--pid PID] [--match-name NAME]"
    );
}

fn print_suite_usage() {
    eprintln!(
        "usage:\n  \
         wc-neo-testrunner --manifest <file> --log <jsonl> [--ui <bin>] [--ui-app <app>] \
         [--title <str>] [--shell <path>] [--resume] [--headless-approved] \
         [--idle-settle-secs 3] [--idle-window-secs 5] \
         [--idle-max-proc-pct 1.0] [--idle-max-total-pct 1.0] [--no-idle-cpu-gate]\n  \
         wc-neo-testrunner idle-cpu [--settle-secs 3] [--window-secs 5] \
         [--max-proc-pct 1.0] [--max-total-pct 1.0] [--json] [--label NAME]"
    );
}

fn run_idle_cpu_subcommand<I: Iterator<Item = String>>(mut args: I) {
    let mut cfg = IdleCpuConfig::default();
    let mut json_mode = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--settle-secs" => {
                cfg.settle = parse_duration_nonneg("--settle-secs", args.next());
            }
            "--window-secs" => {
                cfg.window = parse_duration_pos("--window-secs", args.next());
            }
            "--max-proc-pct" => {
                cfg.max_proc_pct = parse_pos_f64("--max-proc-pct", args.next());
            }
            "--max-total-pct" => {
                cfg.max_total_pct = parse_pos_f64("--max-total-pct", args.next());
            }
            "--report-min-pct" => {
                cfg.report_min_pct = parse_nonneg_f64("--report-min-pct", args.next());
            }
            "--label" => {
                cfg.label = parse_string("--label", args.next());
            }
            "--json" => json_mode = true,
            "--pid" => {
                let raw = parse_string("--pid", args.next());
                match raw.parse::<i32>() {
                    Ok(p) if p > 0 => cfg.extra_pids.push(p),
                    _ => {
                        eprintln!("invalid value for --pid: {raw}");
                        std::process::exit(2);
                    }
                }
            }
            "--match-name" => {
                cfg.extra_names.push(parse_string("--match-name", args.next()));
            }
            "-h" | "--help" => {
                print_idle_cpu_usage();
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown idle-cpu argument: {other}");
                print_idle_cpu_usage();
                std::process::exit(2);
            }
        }
    }

    let report = match measure_idle_cpu(&cfg) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("idle-cpu measurement error: {e}");
            std::process::exit(3);
        }
    };

    if json_mode {
        println!("{}", report.to_json());
        if !report.passed {
            eprint!("{}", report.format_human());
        }
    } else {
        print!("{}", report.format_human());
    }

    if !report.passed {
        std::process::exit(1);
    }
}

pub fn run() {
    let mut args = std::env::args().skip(1).peekable();

    if matches!(args.peek().map(String::as_str), Some("idle-cpu")) {
        let _ = args.next();
        run_idle_cpu_subcommand(args);
        return;
    }

    let mut manifest: Option<PathBuf> = None;
    let mut log_path: Option<PathBuf> = None;
    let mut ui_binary: Option<PathBuf> = None;
    let mut ui_app: Option<PathBuf> = None;
    let mut suite_title = String::from("Waycompose Hyper Linux Neo Suite");
    let mut headless_approved = false;
    let mut resume = false;
    let mut shell = String::from("/bin/sh");
    let mut idle_cpu_gate = IdleCpuGate::default();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--manifest" => manifest = Some(PathBuf::from(parse_string("--manifest", args.next()))),
            "--log" => log_path = Some(PathBuf::from(parse_string("--log", args.next()))),
            "--ui" => ui_binary = Some(PathBuf::from(parse_string("--ui", args.next()))),
            "--ui-app" => ui_app = Some(PathBuf::from(parse_string("--ui-app", args.next()))),
            "--title" => {
                suite_title = parse_string("--title", args.next());
            }
            "--shell" => {
                shell = parse_string("--shell", args.next());
            }
            "--headless-approved" => headless_approved = true,
            "--resume" => resume = true,
            "--idle-settle-secs" => {
                idle_cpu_gate.settle = parse_duration_nonneg("--idle-settle-secs", args.next());
            }
            "--idle-window-secs" => {
                idle_cpu_gate.window = parse_duration_pos("--idle-window-secs", args.next());
            }
            "--idle-max-proc-pct" => {
                idle_cpu_gate.max_proc_pct = parse_pos_f64("--idle-max-proc-pct", args.next());
            }
            "--idle-max-total-pct" => {
                idle_cpu_gate.max_total_pct = parse_pos_f64("--idle-max-total-pct", args.next());
            }
            "--no-idle-cpu-gate" => idle_cpu_gate.enabled = false,
            "-h" | "--help" => {
                print_suite_usage();
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown argument: {other}");
                print_suite_usage();
                std::process::exit(2);
            }
        }
    }

    let (Some(manifest), Some(log_path)) = (manifest, log_path) else {
        print_suite_usage();
        std::process::exit(2);
    };

    let tests = match load_manifest(&manifest) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("failed to load manifest {}: {e}", manifest.display());
            std::process::exit(2);
        }
    };

    let summary = match execute_suite(
        &tests,
        &RunConfig {
            suite_title,
            log_path,
            ui_binary,
            ui_app,
            headless_approved,
            resume,
            echo_stdout: true,
            shell,
            idle_cpu_gate,
        },
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("runner error: {e}");
            std::process::exit(1);
        }
    };

    if !summary.approved {
        std::process::exit(10);
    }
    if summary.failed > 0 {
        std::process::exit(1);
    }
}
}

#[cfg(unix)]
fn main() {
    cli::run();
}

#[cfg(not(unix))]
fn main() {
    eprintln!("wc-neo-testrunner runs on Unix (macOS / Linux) only.");
    std::process::exit(2);
}
