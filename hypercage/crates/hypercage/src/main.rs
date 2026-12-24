#![forbid(unsafe_code)]

//! HyperCage CLI:
//! `hypercage run [--root <dir>] [--ro-root] [--ro-bind <host:guest>] [--no-net] [--allow-vulkan-unsafe] [--seccomp-vmm] [--ram-mb <N>] [--stats] -- <elf-binary> [args...]`

use std::path::PathBuf;
use std::process::ExitCode;

use hypercage::{run_elf_live, SandboxConfig};
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::MountSpec;

fn usage() -> &'static str {
    "Usage:
  hypercage run [OPTIONS] -- <elf-binary> [args...]

Options:
  --root <dir>            Jail sandbox / to host directory (default: transparent host / with safe-Rust syscall interpretation)
  --ro-root               Mount sandbox / read-only
  --ro-bind <host:guest>  Add a read-only bind mount (repeatable)
  --no-net                Deny networking syscalls (enabled by default)
  --allow-vulkan-unsafe   Opt-in non-security-boundary Vulkan forwarding (default: disabled; NOT a security boundary)
  --seccomp-vmm           Lock outer host VMM process to its minimal seccomp-bpf allowlist
  --landlock-root         Apply initial host Landlock confinement to --root before guest entry
  --ram-mb <N>            Guest RAM size in MiB (default: 64)
  --fast-exit             Skip explicit KVM VM drop on process exit (reclaimed by OS)
  --stats                 Print boot latency, syscall audit summary, and co-permission drops to stderr
  -h, --help              Show this help message"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        eprintln!("{}", usage());
        return ExitCode::SUCCESS;
    }
    if args[0] != "run" {
        eprintln!("hypercage: unknown subcommand '{}'\n\n{}", args[0], usage());
        return ExitCode::from(2);
    }

    let mut root_dir: Option<PathBuf> = None;
    let mut root_writable = true;
    let mut ro_binds: Vec<MountSpec> = Vec::new();
    let mut no_net = true;
    let mut allow_vulkan_unsafe = false;
    let mut seccomp_vmm = false;
    let mut landlock_root = false;
    let mut ram_mb: u64 = 64;
    let mut fast_exit = false;
    let mut show_stats = false;

    let mut i = 1;
    let mut guest_cmd: Vec<String> = Vec::new();

    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                guest_cmd.extend_from_slice(&args[i + 1..]);
                break;
            }
            "--root" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hypercage: --root requires a path");
                    return ExitCode::from(2);
                }
                root_dir = Some(PathBuf::from(&args[i]));
            }
            "--ro-root" => root_writable = false,
            "--ro-bind" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hypercage: --ro-bind requires <host:guest>");
                    return ExitCode::from(2);
                }
                let Some((host, guest)) = args[i].split_once(':') else {
                    eprintln!("hypercage: --ro-bind must be formatted as <host:guest>");
                    return ExitCode::from(2);
                };
                ro_binds.push(MountSpec {
                    host_path: PathBuf::from(host),
                    guest_path: PathBuf::from(guest),
                });
            }
            "--no-net" => no_net = true,
            "--allow-vulkan-unsafe" => allow_vulkan_unsafe = true,
            "--seccomp-vmm" => seccomp_vmm = true,
            "--landlock-root" => landlock_root = true,
            "--ram-mb" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hypercage: --ram-mb requires an integer");
                    return ExitCode::from(2);
                }
                match args[i].parse::<u64>() {
                    Ok(n) if (8..=256).contains(&n) => ram_mb = n,
                    _ => {
                        eprintln!("hypercage: --ram-mb must be between 8 and 256");
                        return ExitCode::from(2);
                    }
                }
            }
            "--fast-exit" => fast_exit = true,
            "--stats" => show_stats = true,
            "-h" | "--help" => {
                eprintln!("{}", usage());
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                eprintln!("hypercage: unknown flag '{other}'");
                return ExitCode::from(2);
            }
            _ => {
                guest_cmd.extend_from_slice(&args[i..]);
                break;
            }
        }
        i += 1;
    }

    if guest_cmd.is_empty() {
        eprintln!("hypercage: missing <elf-binary>\n\n{}", usage());
        return ExitCode::from(2);
    }

    let elf_path = PathBuf::from(&guest_cmd[0]);
    let elf_bytes = match std::fs::read(&elf_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("hypercage: failed to read '{}': {e}", elf_path.display());
            return ExitCode::from(1);
        }
    };

    let mut cfg = match root_dir {
        Some(root) => SandboxConfig::new(root),
        None => SandboxConfig::transparent(),
    };
    cfg.root_writable = root_writable;
    cfg.ro_binds = ro_binds;
    cfg.no_net = no_net;
    cfg.allow_vulkan_unsafe = allow_vulkan_unsafe;
    cfg.seccomp_vmm = seccomp_vmm;
    cfg.apply_initial_host_landlock = landlock_root;
    cfg.ram_size = ram_mb * 1024 * 1024;
    cfg.leak_vm_for_fast_exit = fast_exit;
    cfg.exe_path = Some(
        std::fs::canonicalize(&elf_path)
            .unwrap_or(elf_path)
            .to_string_lossy()
            .into_owned(),
    );

    let envp: Vec<String> = if cfg.transparent_root {
        std::env::vars()
            .map(|(k, v)| format!("{k}={v}"))
            .collect()
    } else {
        vec!["PATH=/bin:/usr/bin".to_string(), "HOME=/".to_string()]
    };

    match run_elf_live(&elf_bytes, &guest_cmd, &envp, &cfg) {
        Ok(report) => {
            if show_stats {
                let mode = if report.transparent_root {
                    "transparent"
                } else {
                    "jailed"
                };
                eprintln!(
                    "[hypercage] exit_code={} mode={mode} allow_vulkan_unsafe={}",
                    report.exit_code, report.allow_vulkan_unsafe
                );
                eprintln!(
                    "[hypercage] vm_setup={:.3} ms  exec={:.3} ms  syscalls={}  denied={}",
                    report.setup_duration.as_secs_f64() * 1000.0,
                    report.exec_duration.as_secs_f64() * 1000.0,
                    report.stats.total_syscalls,
                    report.stats.total_denied(),
                );
                eprintln!(
                    "[hypercage] host_ratchet: no_new_privs={} landlock_domains={} seccomp_filters={} cap_drops={}",
                    report.ratchet.no_new_privs,
                    report.ratchet.landlock_domains_applied,
                    report.ratchet.seccomp_filters_applied,
                    report.ratchet.cap_drops_applied,
                );
                if !report.stats.denied_syscalls.is_empty() {
                    let list: Vec<String> = report
                        .stats
                        .denied_syscalls
                        .iter()
                        .map(|(&nr, &cnt)| format!("{}({nr})={cnt}", syscall_name(nr)))
                        .collect();
                    eprintln!("[hypercage] denied_syscalls: {}", list.join(", "));
                }
            }
            ExitCode::from((report.exit_code & 0xFF) as u8)
        }
        Err(e) => {
            eprintln!("hypercage: {e}");
            ExitCode::from(1)
        }
    }
}
