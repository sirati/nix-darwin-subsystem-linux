#![forbid(unsafe_code)]

//! Live `/dev/kvm` Phase 8 deep workload bug-hunting & regression suite:
//! 1. Unmodified `openssl` (ECDSA P-256 + RSA-2048 keygen, self-signed X.509 cert,
//!    sign/verify, and real TLS 1.3 client/server loopback handshake over `VirtNetNs`
//!    with `DenyHostGateway`).
//! 2. Parallel `make -j4` compiling a multi-file C project with `gcc` + `ar` + `ld`,
//!    incremental `statx` mtime rebuild checks, and native `/dev/kvm` execution of the
//!    compiled output binary.
//! 3. Unmodified `perl` + `jq` + `bzip2` + `xz` multi-stage data processing and
//!    6-process streaming pipe pipeline inside `/dev/kvm`.
//! 4. Live co-permission dropping (`--sandbox` + `--drop-caps` + `--seccomp-vmm`) under
//!    multi-threaded `python3` AND `node` with V8 JIT + `worker_threads` (`--allow-jit`),
//!    proving unauthorized host access is blocked at BOTH the Rust kernel layer AND the
//!    outer Linux Landlock/seccomp kernel layer.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hypercage::hypercage_net::{
    DenyHostGateway, FirewallPolicy, IpCidr, NetNsId, VirtSocketRouter, VirtSwitch,
    INITIAL_NET_NS_ID,
};
use hypercage::{
    run_elf_live, run_elf_with_ratchet, KernelHostGateway, RunReport, SandboxConfig, VirtNetContext,
};
use hypercage_abi::errno::{EACCES, EPERM};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::{MountSpec, StdioMode};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p8_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(uniq);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_nix_store_bin(substr: &str, bin_name: &str) -> Option<PathBuf> {
    if let Some(p) = find_in_path(bin_name) {
        return Some(p);
    }
    let Ok(entries) = std::fs::read_dir("/nix/store") else {
        return None;
    };
    let mut matches: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|e| {
            let fname = e.file_name();
            let s = fname.to_string_lossy();
            if s.contains(substr)
                && !s.ends_with(".drv")
                && !s.contains("-env")
                && !s.contains("-source")
                && !s.contains("-musl-")
                && !s.contains("-static-")
            {
                let cand = e.path().join("bin").join(bin_name);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            None
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn find_openssl() -> PathBuf {
    find_in_path("openssl")
        .or_else(|| find_nix_store_bin("-openssl-", "openssl"))
        .expect("openssl binary not found in PATH or /nix/store")
}

fn find_make() -> PathBuf {
    find_in_path("make")
        .or_else(|| find_nix_store_bin("-gnumake-", "make"))
        .expect("make binary not found in PATH or /nix/store")
}

fn find_gcc() -> PathBuf {
    find_in_path("gcc")
        .or_else(|| find_in_path("cc"))
        .or_else(|| find_nix_store_bin("-gcc-wrapper-", "gcc"))
        .expect("gcc binary not found in PATH or /nix/store")
}

fn find_ar() -> PathBuf {
    find_in_path("ar")
        .or_else(|| find_nix_store_bin("-binutils-wrapper-", "ar"))
        .or_else(|| find_nix_store_bin("-gcc-wrapper-", "ar"))
        .expect("ar binary not found in PATH or /nix/store")
}

fn find_sh() -> PathBuf {
    find_in_path("bash")
        .or_else(|| find_in_path("sh"))
        .or_else(|| find_nix_store_bin("-bash-", "bash"))
        .expect("sh/bash binary not found")
}

fn find_perl() -> PathBuf {
    find_in_path("perl")
        .or_else(|| find_nix_store_bin("-perl-", "perl"))
        .expect("perl binary not found in PATH or /nix/store")
}

fn find_jq() -> PathBuf {
    find_in_path("jq")
        .or_else(|| find_nix_store_bin("-jq-", "jq"))
        .expect("jq binary not found in PATH or /nix/store")
}

fn find_bzip2() -> PathBuf {
    find_in_path("bzip2")
        .or_else(|| find_nix_store_bin("-bzip2-", "bzip2"))
        .expect("bzip2 binary not found in PATH or /nix/store")
}

fn find_xz() -> PathBuf {
    find_in_path("xz")
        .or_else(|| find_nix_store_bin("-xz-", "xz"))
        .expect("xz binary not found in PATH or /nix/store")
}

fn find_python3() -> PathBuf {
    let preferred = PathBuf::from(
        "/nix/store/0r6k8xa2kgqyp3r4v2w7yrb80ma2iawm-python3-3.13.12/bin/python3",
    );
    if preferred.is_file() {
        return preferred;
    }
    find_in_path("python3")
        .or_else(|| find_nix_store_bin("-python3-3.13", "python3"))
        .or_else(|| find_nix_store_bin("-python3-", "python3"))
        .expect("python3 binary not found in PATH or /nix/store")
}

fn find_node() -> PathBuf {
    find_in_path("node")
        .or_else(|| find_nix_store_bin("-nodejs-", "node"))
        .expect("node binary not found in PATH or /nix/store")
}

fn format_denied(rep: &RunReport) -> String {
    let mut items: Vec<String> = rep
        .stats
        .denied_syscalls
        .iter()
        .map(|(&nr, &cnt)| format!("{}({nr})={cnt}", syscall_name(nr)))
        .collect();
    items.sort();
    items.join(", ")
}

fn run_bin_in_kvm_with_cfg(
    bin_path: &Path,
    args: &[&str],
    cwd: &Path,
    extra_env: &[(&str, &str)],
    mut cfg: SandboxConfig,
) -> RunReport {
    let canonical = std::fs::canonicalize(bin_path).unwrap_or_else(|_| bin_path.to_path_buf());
    let elf_bytes = std::fs::read(&canonical).expect("read ELF binary");

    cfg.initial_cwd = cwd.to_path_buf();
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(canonical.to_string_lossy().into_owned());

    let mut envp: Vec<String> = vec![
        format!(
            "PATH={}",
            std::env::var("PATH")
                .unwrap_or_else(|_| "/run/current-system/sw/bin:/bin:/usr/bin".to_string())
        ),
        format!("HOME={}", cwd.display()),
        format!("TMPDIR={}", cwd.display()),
        "LC_ALL=C".to_string(),
        "LANG=C".to_string(),
    ];
    for (k, v) in extra_env {
        envp.push(format!("{k}={v}"));
    }

    let mut argv = vec![canonical.to_string_lossy().into_owned()];
    for a in args {
        argv.push((*a).to_string());
    }

    run_elf_with_ratchet(&elf_bytes, &argv, &envp, &cfg, NoopPrivilegeRatchet::default())
        .unwrap_or_else(|e| panic!("KVM execution of {} failed: {e}", canonical.display()))
}

fn parse_proc_status_full(status: &str) -> (Option<u32>, Option<u64>, Option<u32>, Option<u32>) {
    let mut nnp = None;
    let mut cap_eff = None;
    let mut seccomp = None;
    let mut filters = None;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("NoNewPrivs:") {
            nnp = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("CapEff:") {
            cap_eff = u64::from_str_radix(v.trim(), 16).ok();
        } else if let Some(v) = line.strip_prefix("Seccomp:") {
            seccomp = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("Seccomp_filters:") {
            filters = v.trim().parse().ok();
        }
    }
    (nnp, cap_eff, seccomp, filters)
}

// ============================================================================
// 1. Unmodified `openssl`: ECDSA + RSA keygen, self-signed X.509 cert,
//    sign/verify, and real TLS 1.3 client/server loopback handshake over VirtNetNs
// ============================================================================

#[test]
fn test_live_kvm_openssl_keygen_cert_and_tls13_loopback_virtnet() {
    let tmp = TempDir::new("openssl_tls13");
    let openssl = std::fs::canonicalize(find_openssl()).unwrap();
    let sh = std::fs::canonicalize(find_sh()).unwrap();
    let t0 = Instant::now();

    // Create minimal openssl.cnf so req -x509 works hermetically without external defaults
    let cnf_path = tmp.path().join("openssl.cnf");
    std::fs::write(
        &cnf_path,
        "[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = v3_ext\n\
         [dn]\nCN = 127.0.0.1\n\
         [v3_ext]\nsubjectAltName = IP:127.0.0.1,DNS:localhost\n\
         basicConstraints = CA:TRUE\n\
         keyUsage = digitalSignature,keyEncipherment,keyCertSign\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("payload.bin"), b"HyperCage Phase 8 OpenSSL TLS 1.3 payload\n")
        .unwrap();

    // 1A: ECDSA P-256 keygen + self-signed cert + pubkey extract + sign + verify + cert verify
    let ec_key = tmp.path().join("ec.key");
    let ec_crt = tmp.path().join("ec.crt");
    let ec_pub = tmp.path().join("ec.pub");
    let ec_sig = tmp.path().join("payload.sig");

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 256 * 1024 * 1024;
    let rep = run_bin_in_kvm_with_cfg(
        &openssl,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-config",
            cnf_path.to_str().unwrap(),
            "-keyout",
            ec_key.to_str().unwrap(),
            "-out",
            ec_crt.to_str().unwrap(),
            "-days",
            "1",
        ],
        tmp.path(),
        &[],
        cfg.clone(),
    );
    assert_eq!(
        rep.exit_code,
        0,
        "openssl ECDSA req -x509 failed (exit {}):\nstdout={}\nstderr={}\ndenied={}",
        rep.exit_code,
        String::from_utf8_lossy(&rep.captured_stdout),
        String::from_utf8_lossy(&rep.captured_stderr),
        format_denied(&rep)
    );
    assert!(ec_key.is_file() && ec_crt.is_file());

    // 1B: RSA-2048 keygen + self-signed cert
    let rsa_key = tmp.path().join("rsa.key");
    let rsa_crt = tmp.path().join("rsa.crt");
    let rep_rsa = run_bin_in_kvm_with_cfg(
        &openssl,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-config",
            cnf_path.to_str().unwrap(),
            "-keyout",
            rsa_key.to_str().unwrap(),
            "-out",
            rsa_crt.to_str().unwrap(),
            "-days",
            "1",
        ],
        tmp.path(),
        &[],
        cfg.clone(),
    );
    assert_eq!(
        rep_rsa.exit_code,
        0,
        "openssl RSA-2048 req -x509 failed:\nstdout={}\nstderr={}\ndenied={}",
        String::from_utf8_lossy(&rep_rsa.captured_stdout),
        String::from_utf8_lossy(&rep_rsa.captured_stderr),
        format_denied(&rep_rsa)
    );
    assert!(rsa_key.is_file() && rsa_crt.is_file());

    // 1C: Verify both certs + ECDSA SHA-256 sign/verify
    let verify_script = format!(
        "set -e\n\
         \"{o}\" verify -CAfile \"{ec_crt}\" \"{ec_crt}\"\n\
         \"{o}\" verify -CAfile \"{rsa_crt}\" \"{rsa_crt}\"\n\
         \"{o}\" pkey -in \"{ec_key}\" -pubout -out \"{ec_pub}\"\n\
         \"{o}\" dgst -sha256 -sign \"{ec_key}\" -out \"{ec_sig}\" payload.bin\n\
         \"{o}\" dgst -sha256 -verify \"{ec_pub}\" -signature \"{ec_sig}\" payload.bin\n",
        o = openssl.display(),
        ec_crt = ec_crt.display(),
        rsa_crt = rsa_crt.display(),
        ec_key = ec_key.display(),
        ec_pub = ec_pub.display(),
        ec_sig = ec_sig.display(),
    );
    let rep_verify = run_bin_in_kvm_with_cfg(
        &sh,
        &["-c", &verify_script],
        tmp.path(),
        &[],
        cfg.clone(),
    );
    let verify_stdout = String::from_utf8_lossy(&rep_verify.captured_stdout);
    assert_eq!(
        rep_verify.exit_code,
        0,
        "openssl verify/dgst failed:\nstdout={verify_stdout}\nstderr={}\ndenied={}",
        String::from_utf8_lossy(&rep_verify.captured_stderr),
        format_denied(&rep_verify)
    );
    assert!(
        verify_stdout.contains("Verified OK"),
        "expected Verified OK in stdout: {verify_stdout}"
    );

    // 1D: Real TLS 1.3 client/server loopback handshake over VirtNetNs (DenyHostGateway!)
    let net_ctx = VirtNetContext::default_isolated();
    let req_http = tmp.path().join("req.http");
    std::fs::write(&req_http, b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").unwrap();

    let server_net = net_ctx.clone();
    let server_openssl = openssl.clone();
    let server_cwd = tmp.path().to_path_buf();
    let server_crt = ec_crt.clone();
    let server_key = ec_key.clone();

    let server_handle = thread::spawn(move || {
        let mut scfg = SandboxConfig::transparent();
        scfg.ram_size = 256 * 1024 * 1024;
        scfg.no_net = false;
        scfg.virt_net = Some(server_net);
        run_bin_in_kvm_with_cfg(
            &server_openssl,
            &[
                "s_server",
                "-accept",
                "127.0.0.1:18443",
                "-cert",
                server_crt.to_str().unwrap(),
                "-key",
                server_key.to_str().unwrap(),
                "-tls1_3",
                "-naccept",
                "1",
                "-www",
            ],
            &server_cwd,
            &[],
            scfg,
        )
    });

    // Wait until s_server has bound & listened on 127.0.0.1:18443 (0x480B) inside VirtNetNs
    let wait_start = Instant::now();
    let mut listening = false;
    while wait_start.elapsed() < Duration::from_secs(10) {
        if let Ok(tcp_tbl) = net_ctx.read_proc_or_sys("/proc/net/tcp") {
            if tcp_tbl.contains(":480B ") {
                listening = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        listening,
        "openssl s_server did not start listening on 127.0.0.1:18443 in VirtNetNs; /proc/net/tcp=\n{}",
        net_ctx.read_proc_or_sys("/proc/net/tcp").unwrap_or_default()
    );

    // Run unmodified openssl s_client via `sh -c "exec ..."` (same host process -> shared VirtNetContext!)
    let mut ccfg = SandboxConfig::transparent();
    ccfg.ram_size = 256 * 1024 * 1024;
    ccfg.no_net = false;
    ccfg.virt_net = Some(net_ctx.clone());

    let client_cmd = format!(
        "exec \"{o}\" s_client -connect 127.0.0.1:18443 -CAfile \"{crt}\" \
         -verify_return_error -tls1_3 -servername 127.0.0.1 -ign_eof < \"{req}\"",
        o = openssl.display(),
        crt = ec_crt.display(),
        req = req_http.display(),
    );
    let client_rep = run_bin_in_kvm_with_cfg(
        &sh,
        &["-c", &client_cmd],
        tmp.path(),
        &[],
        ccfg,
    );
    let server_rep = server_handle.join().expect("s_server thread panicked");

    let client_stdout = String::from_utf8_lossy(&client_rep.captured_stdout);
    let client_stderr = String::from_utf8_lossy(&client_rep.captured_stderr);
    let server_stdout = String::from_utf8_lossy(&server_rep.captured_stdout);
    let server_stderr = String::from_utf8_lossy(&server_rep.captured_stderr);

    assert_eq!(
        client_rep.exit_code,
        0,
        "openssl s_client TLS 1.3 handshake failed (exit {}):\nstdout={client_stdout}\nstderr={client_stderr}\ndenied={}\nserver_exit={}\nserver_stdout={server_stdout}\nserver_stderr={server_stderr}",
        client_rep.exit_code,
        format_denied(&client_rep),
        server_rep.exit_code,
    );
    assert_eq!(
        server_rep.exit_code,
        0,
        "openssl s_server exited {}:\nstdout={server_stdout}\nstderr={server_stderr}\ndenied={}",
        server_rep.exit_code,
        format_denied(&server_rep),
    );
    assert!(
        client_stdout.contains("TLSv1.3"),
        "expected TLSv1.3 negotiated in s_client output:\n{client_stdout}"
    );
    assert!(
        client_stdout.contains("Verify return code: 0 (ok)"),
        "expected certificate verification ok in s_client output:\n{client_stdout}"
    );
    assert!(
        client_stdout.contains("HTTP/1.0 200 ok"),
        "expected HTTP/1.0 200 ok response from s_server -www:\n{client_stdout}"
    );

    eprintln!(
        "[phase8-openssl] PASS in {:.1}ms (client_syscalls={}, server_syscalls={})",
        t0.elapsed().as_secs_f64() * 1000.0,
        client_rep.stats.total_syscalls,
        server_rep.stats.total_syscalls
    );
}

// ============================================================================
// 2. Parallel `make -j4` compiling a multi-file C project with `gcc` + `ar` + `ld`
//    and executing the compiled binary natively inside HyperCage `/dev/kvm`
// ============================================================================

#[test]
fn test_live_kvm_parallel_make_j4_gcc_multifile_project() {
    let tmp = TempDir::new("make_j4_gcc");
    let make = std::fs::canonicalize(find_make()).unwrap();
    let gcc = std::fs::canonicalize(find_gcc()).unwrap();
    let ar = std::fs::canonicalize(find_ar()).unwrap();
    let sh = std::fs::canonicalize(find_sh()).unwrap();
    let t0 = Instant::now();

    let inc_dir = tmp.path().join("include");
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&inc_dir).unwrap();
    std::fs::create_dir_all(&src_dir).unwrap();

    std::fs::write(
        inc_dir.join("mathops.h"),
        r#"#ifndef MATHOPS_H
#define MATHOPS_H
#include <stddef.h>
#include <stdint.h>
int64_t vec_dot(const int64_t *a, const int64_t *b, size_t n);
int64_t mat_trace_mul(const int64_t a[4][4], const int64_t b[4][4]);
int64_t stats_sum_sq(const int64_t *v, size_t n);
uint64_t fnv1a_u64(const uint8_t *data, size_t len);
void format_summary(char *out, size_t cap, int64_t dot, int64_t tr, int64_t sq, uint64_t h);
#endif
"#,
    )
    .unwrap();

    std::fs::write(
        src_dir.join("vec.c"),
        r#"#include "mathops.h"
int64_t vec_dot(const int64_t *a, const int64_t *b, size_t n) {
    int64_t acc = 0;
    for (size_t i = 0; i < n; i++) acc += a[i] * b[i];
    return acc;
}
"#,
    )
    .unwrap();

    std::fs::write(
        src_dir.join("mat.c"),
        r#"#include "mathops.h"
int64_t mat_trace_mul(const int64_t a[4][4], const int64_t b[4][4]) {
    int64_t tr = 0;
    for (int i = 0; i < 4; i++) {
        for (int k = 0; k < 4; k++) {
            tr += a[i][k] * b[k][i];
        }
    }
    return tr;
}
"#,
    )
    .unwrap();

    std::fs::write(
        src_dir.join("stats.c"),
        r#"#include "mathops.h"
int64_t stats_sum_sq(const int64_t *v, size_t n) {
    int64_t s = 0;
    for (size_t i = 0; i < n; i++) s += v[i] * v[i];
    return s;
}
"#,
    )
    .unwrap();

    std::fs::write(
        src_dir.join("hash.c"),
        r#"#include "mathops.h"
uint64_t fnv1a_u64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}
"#,
    )
    .unwrap();

    std::fs::write(
        src_dir.join("fmt.c"),
        r#"#include "mathops.h"
#include <stdio.h>
void format_summary(char *out, size_t cap, int64_t dot, int64_t tr, int64_t sq, uint64_t h) {
    snprintf(out, cap, "MAKE-J4-OK dot=%lld trace=%lld sq=%lld hash=%016llx\n",
             (long long)dot, (long long)tr, (long long)sq, (unsigned long long)h);
}
"#,
    )
    .unwrap();

    std::fs::write(
        src_dir.join("main.c"),
        r#"#include "mathops.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    const int64_t a[6] = {1, 2, 3, 4, 5, 6};
    const int64_t b[6] = {10, 20, 30, 40, 50, 60};
    const int64_t ma[4][4] = {
        {1, 2, 3, 4},
        {5, 6, 7, 8},
        {9, 10, 11, 12},
        {13, 14, 15, 16},
    };
    const int64_t mb[4][4] = {
        {1, 0, 0, 1},
        {0, 2, 0, 0},
        {0, 0, 3, 0},
        {1, 0, 0, 4},
    };
    int64_t dot = vec_dot(a, b, 6);
    int64_t tr = mat_trace_mul(ma, mb);
    int64_t sq = stats_sum_sq(a, 6);
    const char *tag = "hypercage-make-j4";
    uint64_t h = fnv1a_u64((const uint8_t *)tag, strlen(tag));
    char buf[256];
    format_summary(buf, sizeof(buf), dot, tr, sq, h);
    fputs(buf, stdout);
    return 0;
}
"#,
    )
    .unwrap();

    let makefile = format!(
        "SHELL := {sh}\n\
         CC := {gcc}\n\
         AR := {ar}\n\
         CFLAGS := -O2 -Wall -Wextra -Iinclude\n\
         LIB_OBJS := obj/vec.o obj/mat.o obj/stats.o obj/hash.o\n\
         APP_OBJS := obj/main.o obj/fmt.o\n\
         \n\
         .PHONY: all clean\n\
         all: calc_app\n\
         \n\
         obj:\n\
         \tmkdir -p obj\n\
         \n\
         obj/%.o: src/%.c include/mathops.h | obj\n\
         \t$(CC) $(CFLAGS) -c $< -o $@\n\
         \n\
         libmathops.a: $(LIB_OBJS)\n\
         \t$(AR) rcs $@ $^\n\
         \n\
         calc_app: $(APP_OBJS) libmathops.a\n\
         \t$(CC) $(CFLAGS) $(APP_OBJS) libmathops.a -o $@\n",
        sh = sh.display(),
        gcc = gcc.display(),
        ar = ar.display(),
    );
    std::fs::write(tmp.path().join("Makefile"), makefile).unwrap();

    // 2A: Full parallel build with `make -j4`
    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 512 * 1024 * 1024;
    let rep1 = run_bin_in_kvm_with_cfg(&make, &["-j4"], tmp.path(), &[], cfg.clone());
    let out1 = String::from_utf8_lossy(&rep1.captured_stdout);
    let err1 = String::from_utf8_lossy(&rep1.captured_stderr);
    assert_eq!(
        rep1.exit_code,
        0,
        "make -j4 failed (exit {}):\nstdout={out1}\nstderr={err1}\ndenied={}",
        rep1.exit_code,
        format_denied(&rep1)
    );
    let app_bin = tmp.path().join("calc_app");
    assert!(app_bin.is_file(), "calc_app was not produced by make -j4");

    // 2B: Second `make -j4` must recognize everything is up-to-date via stat/statx mtime
    let rep2 = run_bin_in_kvm_with_cfg(&make, &["-j4"], tmp.path(), &[], cfg.clone());
    let out2 = String::from_utf8_lossy(&rep2.captured_stdout);
    let err2 = String::from_utf8_lossy(&rep2.captured_stderr);
    assert_eq!(
        rep2.exit_code, 0,
        "incremental no-op make -j4 failed:\nstdout={out2}\nstderr={err2}"
    );
    assert!(
        out2.contains("Nothing to be done") || out2.contains("up to date"),
        "expected make -j4 no-op rebuild, got:\nstdout={out2}\nstderr={err2}"
    );

    // 2C: Execute the freshly built binary natively inside HyperCage `/dev/kvm`
    let mut run_cfg = SandboxConfig::transparent();
    run_cfg.ram_size = 128 * 1024 * 1024;
    let rep_app = run_bin_in_kvm_with_cfg(&app_bin, &[], tmp.path(), &[], run_cfg.clone());
    let app_out = String::from_utf8_lossy(&rep_app.captured_stdout);
    assert_eq!(rep_app.exit_code, 0, "calc_app exited {}", rep_app.exit_code);
    // dot = 10+40+90+160+250+360 = 910
    // trace = (1*1+4*1) + (6*2) + (11*3) + (13*1+16*4) = 5 + 12 + 33 + 77 = 127
    // sq = 1+4+9+16+25+36 = 91
    assert!(
        app_out.contains("MAKE-J4-OK dot=910 trace=127 sq=91 hash="),
        "unexpected calc_app output: {app_out}"
    );

    // 2D: Update src/vec.c (wait 20ms so mtime advances) and run incremental `make -j4`
    thread::sleep(Duration::from_millis(25));
    std::fs::write(
        src_dir.join("vec.c"),
        r#"#include "mathops.h"
int64_t vec_dot(const int64_t *a, const int64_t *b, size_t n) {
    int64_t acc = 1000;
    for (size_t i = 0; i < n; i++) acc += a[i] * b[i];
    return acc;
}
"#,
    )
    .unwrap();
    let rep3 = run_bin_in_kvm_with_cfg(&make, &["-j4"], tmp.path(), &[], cfg);
    let out3 = String::from_utf8_lossy(&rep3.captured_stdout);
    assert_eq!(rep3.exit_code, 0, "incremental rebuild make -j4 failed:\n{out3}");
    assert!(
        out3.contains("vec.c") && !out3.contains("mat.c") && !out3.contains("hash.c"),
        "incremental make -j4 should rebuild ONLY vec.c + lib + app:\n{out3}"
    );
    let rep_app2 = run_bin_in_kvm_with_cfg(&app_bin, &[], tmp.path(), &[], run_cfg);
    let app_out2 = String::from_utf8_lossy(&rep_app2.captured_stdout);
    assert_eq!(rep_app2.exit_code, 0);
    assert!(
        app_out2.contains("MAKE-J4-OK dot=1910 trace=127 sq=91 hash="),
        "unexpected rebuilt calc_app output: {app_out2}"
    );

    eprintln!(
        "[phase8-make-j4] PASS in {:.1}ms (full_build_syscalls={}, noop_syscalls={})",
        t0.elapsed().as_secs_f64() * 1000.0,
        rep1.stats.total_syscalls,
        rep2.stats.total_syscalls
    );
}

// ============================================================================
// 3. Unmodified `perl` + `jq` + `bzip2` + `xz` data processing pipeline
// ============================================================================

#[test]
fn test_live_kvm_perl_jq_bzip2_xz_data_pipeline() {
    let tmp = TempDir::new("perl_jq_bz2_xz");
    let sh = std::fs::canonicalize(find_sh()).unwrap();
    let perl = std::fs::canonicalize(find_perl()).unwrap();
    let jq = std::fs::canonicalize(find_jq()).unwrap();
    let bzip2 = std::fs::canonicalize(find_bzip2()).unwrap();
    let xz = std::fs::canonicalize(find_xz()).unwrap();
    let t0 = Instant::now();

    let gen_pl = tmp.path().join("gen.pl");
    std::fs::write(
        &gen_pl,
        r#"use strict;
use warnings;
my @groups = qw(alpha beta gamma delta);
for my $i (1..200) {
    my $g = $groups[$i % 4];
    my $score = ($i * 17) % 100;
    my $active = ($i % 3 == 0) ? "false" : "true";
    my $tag = sprintf("rec-%03d-%s", $i, uc($g));
    $tag =~ s/ALPHA/A1/;
    printf qq({"id":%d,"group":"%s","score":%d,"active":%s,"tag":"%s"}\n),
        $i, $g, $score, $active, $tag;
}
"#,
    )
    .unwrap();

    let verify_pl = tmp.path().join("verify.pl");
    std::fs::write(
        &verify_pl,
        r#"use strict;
use warnings;
my ($f1, $f2) = @ARGV;
local $/;
open my $h1, '<', $f1 or die "open $f1: $!";
open my $h2, '<', $f2 or die "open $f2: $!";
my $a = <$h1>;
my $b = <$h2>;
die "roundtrip mismatch" unless $a eq $b;
print "BYTE-EXACT-MATCH len=" . length($a) . "\n";
"#,
    )
    .unwrap();

    let script = format!(
        r#"set -euo pipefail
PERL="{perl}"
JQ="{jq}"
BZIP2="{bzip2}"
XZ="{xz}"

# Stage 1 + 2: perl -> jq JSON aggregation
"$PERL" gen.pl \
  | "$JQ" -s '[.[] | select(.active)] | group_by(.group) | map({{group: .[0].group, count: length, sum: (map(.score) | add), max: (map(.score) | max)}})' \
  > summary.json

# Stage 3: bzip2 + xz compression/decompression roundtrip
"$BZIP2" -9 -c summary.json > summary.json.bz2
"$BZIP2" -d -c summary.json.bz2 | "$XZ" -6 -c > summary.json.xz
"$XZ" -d -c summary.json.xz > roundtrip.json
"$PERL" verify.pl summary.json roundtrip.json

# Stage 4: 6-process live streaming pipe (perl | bzip2 | bzip2 -d | xz | xz -d | jq)
STREAM_OUT=$("$PERL" gen.pl \
  | "$BZIP2" -c \
  | "$BZIP2" -d -c \
  | "$XZ" -1 -c \
  | "$XZ" -d -c \
  | "$JQ" -s '[.[] | select(.active)] | length')

TOTAL_SUM=$("$JQ" '[.[].sum] | add' roundtrip.json)
GROUP_NAMES=$("$JQ" -r '[.[].group] | join(",")' roundtrip.json)
echo "PIPELINE-OK active=$STREAM_OUT sum=$TOTAL_SUM groups=$GROUP_NAMES"
"#,
        perl = perl.display(),
        jq = jq.display(),
        bzip2 = bzip2.display(),
        xz = xz.display(),
    );

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 512 * 1024 * 1024;
    let rep = run_bin_in_kvm_with_cfg(&sh, &["-c", &script], tmp.path(), &[], cfg);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);

    assert_eq!(
        rep.exit_code,
        0,
        "perl+jq+bzip2+xz pipeline failed (exit {}):\nstdout={stdout}\nstderr={stderr}\ndenied={}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(
        stdout.contains("BYTE-EXACT-MATCH"),
        "expected BYTE-EXACT-MATCH:\n{stdout}"
    );
    // Count active (i in 1..=200 where i % 3 != 0) = 200 - 66 = 134
    let expected_sum: usize = (1..=200)
        .filter(|i| i % 3 != 0)
        .map(|i| (i * 17) % 100)
        .sum();
    let expected_line = format!("PIPELINE-OK active=134 sum={expected_sum} groups=alpha,beta,delta,gamma");
    assert!(
        stdout.contains(&expected_line),
        "expected '{expected_line}' in stdout:\n{stdout}"
    );

    eprintln!(
        "[phase8-perl-jq-bz2-xz] PASS in {:.1}ms (syscalls={})",
        t0.elapsed().as_secs_f64() * 1000.0,
        rep.stats.total_syscalls
    );
}

// ============================================================================
// 4. Live Co-Permission Dropping (`--sandbox` + `--drop-caps` + `--seccomp-vmm`)
//    Under Multi-Threaded `python3` AND `node` JIT (`--allow-jit`)
// ============================================================================

#[test]
fn test_live_kvm_co_drop_sandbox_seccomp_vmm_multithreaded_python3() {
    const CHILD_ENV: &str = "HYPERCAGE_P8_PY_SANDBOX_ROOT";
    if let Ok(root_str) = std::env::var(CHILD_ENV) {
        run_sandbox_python3_child(Path::new(&root_str));
        return;
    }

    let tmp = TempDir::new("codrop_py_mt");
    let exe = std::env::current_exe().expect("current test binary path");
    let output = Command::new(exe)
        .env(CHILD_ENV, tmp.path())
        .args([
            "--exact",
            "test_live_kvm_co_drop_sandbox_seccomp_vmm_multithreaded_python3",
            "--nocapture",
        ])
        .output()
        .expect("spawn isolated python3 sandbox subprocess");

    assert!(
        output.status.success(),
        "isolated multi-threaded python3 --sandbox --drop-caps --seccomp-vmm failed!\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_sandbox_python3_child(root: &Path) {
    let t0 = Instant::now();
    let outside_secret = root.join("outside_host_secret.txt");
    let jail = root.join("sandbox_root");
    std::fs::create_dir_all(jail.join("work")).unwrap();
    std::fs::write(&outside_secret, b"TOP-SECRET-OUTSIDE-SANDBOX").unwrap();

    let python = std::fs::canonicalize(find_python3()).unwrap();
    let elf_bytes = std::fs::read(&python).expect("read python3 ELF");

    // Pre-open /proc/self/status before host Landlock locks down the outer VMM process
    let mut proc_status_file = File::open("/proc/self/status").expect("open /proc/self/status");

    let py_script = format!(
        r#"
import hashlib, os, socket, subprocess, sys, threading

results = [None] * 4
errors = []

def worker(idx):
    try:
        d = f"/work/dir_{{idx}}"
        os.makedirs(d, exist_ok=True)
        tmp_p = f"{{d}}/tmp_{{idx}}.txt"
        final_p = f"/work/thread_{{idx}}.txt"
        payload = f"worker-{{idx}}-data-" * 64
        with open(tmp_p, "w") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_p, 0o640)
        os.rename(tmp_p, final_p)
        os.rmdir(d)
        with open(final_p, "r") as f:
            back = f.read()
        assert back == payload, "mismatch"
        results[idx] = hashlib.sha256(back.encode()).hexdigest()[:12]
    except Exception as e:
        errors.append((idx, repr(e)))

threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
for t in threads:
    t.start()
for t in threads:
    t.join()
assert not errors, f"worker errors: {{errors}}"

# Exercise fork+execve inside --sandbox --drop-caps --seccomp-vmm without reopening /dev/kvm!
sub = subprocess.run(
    [sys.executable, "-c", "print('SUBPROC-IN-SANDBOX-OK')"],
    capture_output=True,
    text=True,
    check=True,
)
assert sub.stdout.strip() == "SUBPROC-IN-SANDBOX-OK", f"bad subproc: {{sub.stdout!r}}"

# Verify guest /proc/self/status reports NoNewPrivs: 1 and zero caps
with open("/proc/self/status") as f:
    st = f.read()
assert "NoNewPrivs:\t1" in st, f"expected NoNewPrivs=1 in guest status:\n{{st}}"
assert "CapEff:\t0000000000000000" in st, f"expected CapEff=0 in guest status:\n{{st}}"

# Unauthorized host secret access must be blocked at Rust JailedFs layer
blocked_fs = False
try:
    open({secret:?}, "r").read()
except OSError:
    blocked_fs = True
assert blocked_fs, "guest must NOT read outside_host_secret.txt"

# Unauthorized network socket must be blocked at Rust kernel layer
blocked_net = False
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.close()
except OSError:
    blocked_net = True
assert blocked_net, "guest must NOT create host socket"

print("PY3-MT-SANDBOX-OK", ",".join(results))
"#,
        secret = outside_secret.to_string_lossy()
    );

    let mut cfg = SandboxConfig::sandbox(jail.clone());
    cfg.seccomp_vmm = true;
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.ro_binds.push(MountSpec {
        host_path: PathBuf::from("/nix/store"),
        guest_path: PathBuf::from("/nix/store"),
    });
    cfg.exe_path = Some(python.to_string_lossy().into_owned());

    let argv = vec![
        python.to_string_lossy().into_owned(),
        "-c".to_string(),
        py_script,
    ];
    let envp = vec![
        "HOME=/work".to_string(),
        "TMPDIR=/work".to_string(),
        "PYTHONDONTWRITEBYTECODE=1".to_string(),
        "LC_ALL=C".to_string(),
    ];

    let rep = run_elf_live(&elf_bytes, &argv, &envp, &cfg)
        .expect("run_elf_live for multi-threaded python3 under --sandbox --drop-caps --seccomp-vmm");
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "multi-threaded python3 sandbox failed (exit {}):\nstdout={stdout}\nstderr={stderr}\ndenied={}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(
        stdout.contains("PY3-MT-SANDBOX-OK"),
        "expected PY3-MT-SANDBOX-OK:\n{stdout}"
    );
    assert!(rep.ratchet.no_new_privs);
    assert!(rep.ratchet.cap_drops_applied >= 1);
    assert!(rep.ratchet.landlock_domains_applied >= 1);
    assert!(rep.ratchet.seccomp_filters_applied >= 1);

    // === Verify outer Linux kernel Landlock + seccomp + cap-drop enforcement ===
    proc_status_file.seek(SeekFrom::Start(0)).unwrap();
    let mut after_status = String::new();
    proc_status_file.read_to_string(&mut after_status).unwrap();
    let (nnp, cap_eff, seccomp, filters) = parse_proc_status_full(&after_status);
    assert_eq!(nnp, Some(1), "outer host VMM must have NoNewPrivs: 1");
    assert_eq!(cap_eff, Some(0), "outer host VMM must have CapEff: 0");
    assert_eq!(seccomp, Some(2), "outer host VMM must have Seccomp: 2");
    assert!(
        filters.unwrap_or(0) >= 1,
        "outer host VMM must have Seccomp_filters >= 1"
    );

    // Outer host Linux Landlock MUST block reading outside_host_secret.txt with EACCES
    assert_eq!(
        std::fs::read_to_string(&outside_secret)
            .expect_err("outer Linux Landlock must block outside_host_secret.txt")
            .raw_os_error(),
        Some(EACCES)
    );
    // Outer host Linux seccomp-bpf MUST block socket() and execve() with EPERM
    assert_eq!(
        std::net::TcpListener::bind("127.0.0.1:0")
            .expect_err("outer Linux seccomp-bpf must block socket() with EPERM")
            .raw_os_error(),
        Some(EPERM)
    );
    // Reading files written inside the sandbox root still works
    assert!(jail.join("work/thread_0.txt").is_file());

    eprintln!(
        "[phase8-codrop-py3-mt] PASS in {:.1}ms (syscalls={}, landlock={}, seccomp={})",
        t0.elapsed().as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        rep.ratchet.landlock_domains_applied,
        rep.ratchet.seccomp_filters_applied
    );
}

#[test]
fn test_live_kvm_co_drop_sandbox_seccomp_vmm_node_jit_workers() {
    const CHILD_ENV: &str = "HYPERCAGE_P8_NODE_SANDBOX_ROOT";
    if let Ok(root_str) = std::env::var(CHILD_ENV) {
        run_sandbox_node_jit_child(Path::new(&root_str));
        return;
    }

    let tmp = TempDir::new("codrop_node_jit");
    let exe = std::env::current_exe().expect("current test binary path");
    let output = Command::new(exe)
        .env(CHILD_ENV, tmp.path())
        .args([
            "--exact",
            "test_live_kvm_co_drop_sandbox_seccomp_vmm_node_jit_workers",
            "--nocapture",
        ])
        .output()
        .expect("spawn isolated node JIT sandbox subprocess");

    assert!(
        output.status.success(),
        "isolated node --allow-jit --sandbox --drop-caps --seccomp-vmm failed!\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_sandbox_node_jit_child(root: &Path) {
    let t0 = Instant::now();
    let outside_secret = root.join("outside_node_secret.txt");
    let jail = root.join("sandbox_root");
    std::fs::create_dir_all(jail.join("work")).unwrap();
    std::fs::write(&outside_secret, b"TOP-SECRET-NODE-OUTSIDE").unwrap();

    let node = std::fs::canonicalize(find_node()).unwrap();
    let elf_bytes = std::fs::read(&node).expect("read node ELF");

    let mut proc_status_file = File::open("/proc/self/status").expect("open /proc/self/status");

    let js = format!(
        r#"
const fs = require('fs');
const crypto = require('crypto');
const net = require('net');
const {{ Worker }} = require('worker_threads');

// Hot JIT loop exercising Hardware W^X page flipping
function hotSum(n) {{
  let s = 0;
  for (let i = 1; i <= n; i++) s += (i * 3) ^ (i >>> 1);
  return s;
}}
let acc = 0;
for (let k = 0; k < 200; k++) acc = hotSum(500);

// Sandbox file I/O inside /work
fs.writeFileSync('/work/node_out.txt', 'jit=' + acc);
const back = fs.readFileSync('/work/node_out.txt', 'utf8');
if (back !== 'jit=' + acc) throw new Error('fs roundtrip mismatch');

// Verify unauthorized host file access is blocked
let blockedFs = false;
try {{
  fs.readFileSync({secret:?}, 'utf8');
}} catch (e) {{
  blockedFs = true;
}}
if (!blockedFs) throw new Error('outside secret should be blocked');

// Verify worker_threads::Worker runs on peer KVM vCPU under --sandbox + --seccomp-vmm + --allow-jit
const w = new Worker(`
  const {{ parentPort }} = require('worker_threads');
  let sum = 0;
  for (let i = 1; i <= 1000; i++) sum += i;
  parentPort.postMessage(sum);
`, {{ eval: true }});

w.on('message', (msg) => {{
  if (msg !== 500500) throw new Error('bad worker msg: ' + msg);
  const digest = crypto.createHash('sha256').update(back + ':' + msg).digest('hex').slice(0, 12);
  console.log('NODE-JIT-SANDBOX-OK', acc, msg, digest);
}});
w.on('error', (err) => {{ throw err; }});
"#,
        secret = outside_secret.to_string_lossy()
    );

    let mut cfg = SandboxConfig::sandbox(jail.clone());
    cfg.allow_jit_wx = true;
    cfg.seccomp_vmm = true;
    cfg.ram_size = 4 * 1024 * 1024 * 1024; // 4 GiB sparse VA for V8 main + Worker CodeRanges
    cfg.stdio = StdioMode::Capture;
    cfg.ro_binds.push(MountSpec {
        host_path: PathBuf::from("/nix/store"),
        guest_path: PathBuf::from("/nix/store"),
    });
    cfg.exe_path = Some(node.to_string_lossy().into_owned());

    let argv = vec![
        node.to_string_lossy().into_owned(),
        "-e".to_string(),
        js,
    ];
    let envp = vec![
        "HOME=/work".to_string(),
        "TMPDIR=/work".to_string(),
        "LC_ALL=C".to_string(),
    ];

    let rep = run_elf_live(&elf_bytes, &argv, &envp, &cfg)
        .expect("run_elf_live for node JIT + Worker under --sandbox --drop-caps --seccomp-vmm");
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "node JIT sandbox failed (exit {}):\nstdout={stdout}\nstderr={stderr}\ndenied={}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(
        stdout.contains("NODE-JIT-SANDBOX-OK"),
        "expected NODE-JIT-SANDBOX-OK:\n{stdout}"
    );
    assert!(rep.ratchet.no_new_privs);
    assert!(rep.ratchet.cap_drops_applied >= 1);
    assert!(rep.ratchet.landlock_domains_applied >= 1);
    assert!(rep.ratchet.seccomp_filters_applied >= 1);

    // Verify outer Linux kernel enforcement
    proc_status_file.seek(SeekFrom::Start(0)).unwrap();
    let mut after_status = String::new();
    proc_status_file.read_to_string(&mut after_status).unwrap();
    let (nnp, cap_eff, seccomp, filters) = parse_proc_status_full(&after_status);
    assert_eq!(nnp, Some(1));
    assert_eq!(cap_eff, Some(0));
    assert_eq!(seccomp, Some(2));
    assert!(filters.unwrap_or(0) >= 1);

    assert_eq!(
        std::fs::read_to_string(&outside_secret)
            .expect_err("outer Linux Landlock must block outside_node_secret.txt")
            .raw_os_error(),
        Some(EACCES)
    );
    assert_eq!(
        std::net::TcpListener::bind("127.0.0.1:0")
            .expect_err("outer Linux seccomp-bpf must block socket() with EPERM")
            .raw_os_error(),
        Some(EPERM)
    );
    assert!(jail.join("work/node_out.txt").is_file());

    eprintln!(
        "[phase8-codrop-node-jit] PASS in {:.1}ms (syscalls={}, landlock={}, seccomp={})",
        t0.elapsed().as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        rep.ratchet.landlock_domains_applied,
        rep.ratchet.seccomp_filters_applied
    );
}

// ============================================================================
// 5. OpenSSL TLS 1.3 across TWO isolated containers bridged via VirtSwitch veth
//    (10.88.0.10 <-> 10.88.0.11, DenyHostGateway) + IPv6 loopback + AES-256-CBC
// ============================================================================

#[test]
fn test_live_kvm_openssl_tls13_veth_containers_ipv6_and_aes() {
    let tmp = TempDir::new("openssl_veth_ipv6");
    let openssl = std::fs::canonicalize(find_openssl()).unwrap();
    let sh = std::fs::canonicalize(find_sh()).unwrap();
    let t0 = Instant::now();

    let cnf_path = tmp.path().join("openssl.cnf");
    std::fs::write(
        &cnf_path,
        "[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = v3_ext\n\
         [dn]\nCN = 10.88.0.10\n\
         [v3_ext]\nsubjectAltName = IP:10.88.0.10,IP:::1,IP:127.0.0.1,DNS:localhost\n\
         basicConstraints = CA:TRUE\n\
         keyUsage = digitalSignature,keyEncipherment,keyCertSign\n",
    )
    .unwrap();
    let key = tmp.path().join("srv.key");
    let crt = tmp.path().join("srv.crt");
    let req_http = tmp.path().join("req.http");
    std::fs::write(&req_http, b"GET / HTTP/1.0\r\nHost: 10.88.0.10\r\n\r\n").unwrap();

    // Generate ECDSA cert + test AES-256-CBC PBKDF2 roundtrip on 64 KiB binary data
    let plain_path = tmp.path().join("plain64k.bin");
    let enc_path = tmp.path().join("plain64k.enc");
    let dec_path = tmp.path().join("plain64k.dec");
    let plain_data: Vec<u8> = (0..65536u32).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();
    std::fs::write(&plain_path, &plain_data).unwrap();

    let setup_script = format!(
        "set -euo pipefail\n\
         \"{o}\" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
           -config \"{cnf}\" -keyout \"{key}\" -out \"{crt}\" -days 1\n\
         \"{o}\" enc -aes-256-cbc -pbkdf2 -salt -pass pass:hypercage-p8 -in \"{plain}\" -out \"{enc}\"\n\
         \"{o}\" enc -d -aes-256-cbc -pbkdf2 -pass pass:hypercage-p8 -in \"{enc}\" -out \"{dec}\"\n",
        o = openssl.display(),
        cnf = cnf_path.display(),
        key = key.display(),
        crt = crt.display(),
        plain = plain_path.display(),
        enc = enc_path.display(),
        dec = dec_path.display(),
    );
    let mut base_cfg = SandboxConfig::transparent();
    base_cfg.ram_size = 256 * 1024 * 1024;
    let rep_setup = run_bin_in_kvm_with_cfg(&sh, &["-c", &setup_script], tmp.path(), &[], base_cfg);
    assert_eq!(
        rep_setup.exit_code,
        0,
        "openssl setup/AES failed:\nstderr={}",
        String::from_utf8_lossy(&rep_setup.captured_stderr)
    );
    assert_eq!(std::fs::read(&dec_path).unwrap(), plain_data, "AES-256-CBC roundtrip mismatch");

    // Wire TWO separate VirtNetNs containers connected via a VirtSwitch bridge + veth pairs
    let mut switch = VirtSwitch::new();
    let ns_srv: NetNsId = 10;
    let ns_cli: NetNsId = 20;
    switch
        .create_namespace(ns_srv, "tls-server", FirewallPolicy::isolated_container())
        .unwrap();
    switch
        .create_namespace(ns_cli, "tls-client", FirewallPolicy::isolated_container())
        .unwrap();
    let gw = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1));
    switch
        .create_bridge(
            INITIAL_NET_NS_ID,
            "br0",
            Some(IpCidr::new(gw, 24).unwrap()),
            true,
        )
        .unwrap();
    switch
        .attach_veth_to_bridge(
            "br0",
            ns_srv,
            "eth0",
            IpCidr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 10)), 24).unwrap(),
            Some(gw),
        )
        .unwrap();
    switch
        .attach_veth_to_bridge(
            "br0",
            ns_cli,
            "eth0",
            IpCidr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 11)), 24).unwrap(),
            Some(gw),
        )
        .unwrap();

    let router = Arc::new(Mutex::new(VirtSocketRouter::new(
        switch,
        KernelHostGateway::Deny(DenyHostGateway::new()),
    )));
    let notify = Arc::new(Condvar::new());
    let srv_net = VirtNetContext::from_shared(ns_srv, Arc::clone(&router), Arc::clone(&notify));
    let cli_net = VirtNetContext::from_shared(ns_cli, Arc::clone(&router), Arc::clone(&notify));

    // Container 1 (10.88.0.10): openssl s_server -tls1_3 -naccept 1 -www
    let srv_openssl = openssl.clone();
    let srv_cwd = tmp.path().to_path_buf();
    let srv_crt = crt.clone();
    let srv_key = key.clone();
    let srv_net_t = srv_net.clone();
    let srv_handle = thread::spawn(move || {
        let mut scfg = SandboxConfig::transparent();
        scfg.ram_size = 256 * 1024 * 1024;
        scfg.no_net = false;
        scfg.virt_net = Some(srv_net_t);
        run_bin_in_kvm_with_cfg(
            &srv_openssl,
            &[
                "s_server",
                "-accept",
                "10.88.0.10:19443",
                "-cert",
                srv_crt.to_str().unwrap(),
                "-key",
                srv_key.to_str().unwrap(),
                "-tls1_3",
                "-naccept",
                "1",
                "-www",
            ],
            &srv_cwd,
            &[],
            scfg,
        )
    });

    // Wait for 10.88.0.10:19443 (0x4BF3) to appear in server container's /proc/net/tcp
    let wait_t0 = Instant::now();
    let mut ready = false;
    while wait_t0.elapsed() < Duration::from_secs(10) {
        if let Ok(tbl) = srv_net.read_proc_or_sys("/proc/net/tcp") {
            if tbl.contains(":4BF3 ") {
                ready = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(ready, "s_server did not listen on 10.88.0.10:19443");

    // Container 2 (10.88.0.11): openssl s_client connecting across VirtSwitch veth bridge!
    let mut ccfg = SandboxConfig::transparent();
    ccfg.ram_size = 256 * 1024 * 1024;
    ccfg.no_net = false;
    ccfg.virt_net = Some(cli_net);
    let cli_cmd = format!(
        "exec \"{o}\" s_client -connect 10.88.0.10:19443 -CAfile \"{crt}\" \
         -verify_return_error -tls1_3 -ign_eof < \"{req}\"",
        o = openssl.display(),
        crt = crt.display(),
        req = req_http.display(),
    );
    let cli_rep = run_bin_in_kvm_with_cfg(&sh, &["-c", &cli_cmd], tmp.path(), &[], ccfg);
    let srv_rep = srv_handle.join().expect("veth s_server panicked");
    let cli_out = String::from_utf8_lossy(&cli_rep.captured_stdout);
    assert_eq!(
        cli_rep.exit_code,
        0,
        "veth TLS 1.3 client failed:\nstdout={cli_out}\nstderr={}\nsrv_stderr={}",
        String::from_utf8_lossy(&cli_rep.captured_stderr),
        String::from_utf8_lossy(&srv_rep.captured_stderr)
    );
    assert_eq!(srv_rep.exit_code, 0);
    assert!(cli_out.contains("TLSv1.3"));
    assert!(cli_out.contains("Verify return code: 0 (ok)"));
    assert!(cli_out.contains("HTTP/1.0 200 ok"));

    // Also test IPv6 loopback TLS 1.3 (`[::1]:19444`) over isolated VirtNetNs
    let v6_net = VirtNetContext::default_isolated();
    let v6_srv_net = v6_net.clone();
    let v6_openssl = openssl.clone();
    let v6_cwd = tmp.path().to_path_buf();
    let v6_crt = crt.clone();
    let v6_key = key.clone();
    let v6_srv_handle = thread::spawn(move || {
        let mut scfg = SandboxConfig::transparent();
        scfg.ram_size = 256 * 1024 * 1024;
        scfg.no_net = false;
        scfg.virt_net = Some(v6_srv_net);
        run_bin_in_kvm_with_cfg(
            &v6_openssl,
            &[
                "s_server",
                "-6",
                "-accept",
                "[::1]:19444",
                "-cert",
                v6_crt.to_str().unwrap(),
                "-key",
                v6_key.to_str().unwrap(),
                "-tls1_3",
                "-naccept",
                "1",
                "-www",
            ],
            &v6_cwd,
            &[],
            scfg,
        )
    });

    let wait_v6 = Instant::now();
    let mut ready_v6 = false;
    while wait_v6.elapsed() < Duration::from_secs(10) {
        if let Ok(tbl) = v6_net.read_proc_or_sys("/proc/net/tcp6") {
            if tbl.contains(":4BF4 ") {
                ready_v6 = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        ready_v6,
        "IPv6 s_server did not listen on [::1]:19444; /proc/net/tcp6=\n{}",
        v6_net.read_proc_or_sys("/proc/net/tcp6").unwrap_or_default()
    );

    let mut v6_ccfg = SandboxConfig::transparent();
    v6_ccfg.ram_size = 256 * 1024 * 1024;
    v6_ccfg.no_net = false;
    v6_ccfg.virt_net = Some(v6_net);
    let v6_cli_cmd = format!(
        "exec \"{o}\" s_client -6 -connect '[::1]:19444' -CAfile \"{crt}\" \
         -verify_return_error -tls1_3 -ign_eof < \"{req}\"",
        o = openssl.display(),
        crt = crt.display(),
        req = req_http.display(),
    );
    let v6_cli_rep = run_bin_in_kvm_with_cfg(&sh, &["-c", &v6_cli_cmd], tmp.path(), &[], v6_ccfg);
    let v6_srv_rep = v6_srv_handle.join().expect("IPv6 s_server panicked");
    let v6_out = String::from_utf8_lossy(&v6_cli_rep.captured_stdout);
    assert_eq!(
        v6_cli_rep.exit_code,
        0,
        "IPv6 TLS 1.3 client failed:\nstdout={v6_out}\nstderr={}\nsrv_stderr={}",
        String::from_utf8_lossy(&v6_cli_rep.captured_stderr),
        String::from_utf8_lossy(&v6_srv_rep.captured_stderr)
    );
    assert_eq!(v6_srv_rep.exit_code, 0);
    assert!(v6_out.contains("TLSv1.3"));
    assert!(v6_out.contains("Verify return code: 0 (ok)"));
    assert!(v6_out.contains("HTTP/1.0 200 ok"));

    eprintln!(
        "[phase8-openssl-veth-ipv6] PASS in {:.1}ms",
        t0.elapsed().as_secs_f64() * 1000.0
    );
}

// ============================================================================
// 6. Recursive `make -j4 --jobserver-style=pipe` + `pselect6`/`ppoll` atomic
//    blocked-SIGCHLD unblocking & handler delivery verification
// ============================================================================

#[test]
fn test_live_kvm_recursive_make_j4_pipe_jobserver_and_pselect6_sigchld() {
    let tmp = TempDir::new("rec_make_pselect6");
    let make = std::fs::canonicalize(find_make()).unwrap();
    let gcc = std::fs::canonicalize(find_gcc()).unwrap();
    let ar = std::fs::canonicalize(find_ar()).unwrap();
    let sh = std::fs::canonicalize(find_sh()).unwrap();
    let t0 = Instant::now();

    let sub = tmp.path().join("sublib");
    std::fs::create_dir_all(&sub).unwrap();

    for i in 1..=4 {
        std::fs::write(
            sub.join(format!("m{i}.c")),
            format!("int part_{i}(int x) {{ return x * {i} + {i}; }}\n"),
        )
        .unwrap();
    }
    std::fs::write(
        sub.join("Makefile"),
        format!(
            "SHELL := {sh}\n\
             CC := {gcc}\n\
             AR := {ar}\n\
             OBJS := m1.o m2.o m3.o m4.o\n\
             all: libsub.a\n\
             %.o: %.c\n\
             \t$(CC) -O2 -c $< -o $@\n\
             libsub.a: $(OBJS)\n\
             \t$(AR) rcs $@ $^\n",
            sh = sh.display(),
            gcc = gcc.display(),
            ar = ar.display(),
        ),
    )
    .unwrap();

    // Main C program also exercises pselect6 atomic SIGCHLD unblocking & handler delivery!
    std::fs::write(
        tmp.path().join("main.c"),
        r#"#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern int part_1(int);
extern int part_2(int);
extern int part_3(int);
extern int part_4(int);

static volatile sig_atomic_t g_sigchld_hits = 0;

static void on_sigchld(int sig) {
    (void)sig;
    g_sigchld_hits++;
}

int main(void) {
    int total = part_1(10) + part_2(10) + part_3(10) + part_4(10);

    // Block SIGCHLD, install handler, fork a child, and wait in pselect6 with
    // SIGCHLD atomically unblocked via pselect6's sigmask argument (GNU Make pattern!).
    struct sigaction sa;
    sa.sa_handler = on_sigchld;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (sigaction(SIGCHLD, &sa, NULL) != 0) return 10;

    sigset_t block_chld, orig_mask, unblock_chld;
    sigemptyset(&block_chld);
    sigaddset(&block_chld, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &block_chld, &orig_mask) != 0) return 11;
    unblock_chld = orig_mask;
    sigdelset(&unblock_chld, SIGCHLD);

    int pipefd[2];
    if (pipe(pipefd) != 0) return 12;

    pid_t pid = fork();
    if (pid < 0) return 13;
    if (pid == 0) {
        _exit(0);
    }

    // Sleep briefly so SIGCHLD is definitely queued while still blocked in sigprocmask.
    struct timespec nap = { 0, 20000000 };
    nanosleep(&nap, NULL);
    if (g_sigchld_hits != 0) return 14; // MUST NOT have fired while blocked!

    // Now pselect6 atomically unblocks SIGCHLD -> MUST return -1/EINTR AND run on_sigchld!
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(pipefd[0], &rfds);
    struct timespec tmo = { 2, 0 };
    int rc = pselect(pipefd[0] + 1, &rfds, NULL, NULL, &tmo, &unblock_chld);
    if (rc != -1 || errno != EINTR) return 15;
    if (g_sigchld_hits != 1) return 16;

    // Verify original sigmask (with SIGCHLD blocked) was restored by rt_sigreturn!
    sigset_t after_mask;
    if (sigprocmask(SIG_SETMASK, NULL, &after_mask) != 0) return 17;
    if (!sigismember(&after_mask, SIGCHLD)) return 18;

    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return 19;

    printf("REC-MAKE-PSELECT6-OK total=%d sigchld=%d\n", total, (int)g_sigchld_hits);
    return 0;
}
"#,
    )
    .unwrap();

    std::fs::write(
        tmp.path().join("Makefile"),
        format!(
            "SHELL := {sh}\n\
             CC := {gcc}\n\
             .PHONY: all sublib\n\
             all: app\n\
             sublib:\n\
             \t+$(MAKE) -C sublib\n\
             app: main.c sublib\n\
             \t$(CC) -O2 main.c sublib/libsub.a -o app\n",
            sh = sh.display(),
            gcc = gcc.display(),
        ),
    )
    .unwrap();

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 512 * 1024 * 1024;
    let rep = run_bin_in_kvm_with_cfg(
        &make,
        &["-j4", "--jobserver-style=pipe"],
        tmp.path(),
        &[],
        cfg,
    );
    let out = String::from_utf8_lossy(&rep.captured_stdout);
    let err = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "recursive make -j4 --jobserver-style=pipe failed:\nstdout={out}\nstderr={err}\ndenied={}",
        format_denied(&rep)
    );
    assert!(
        !err.contains("jobserver unavailable"),
        "GNU Make jobserver pipe failed to inherit across sub-make:\nstderr={err}"
    );

    let mut run_cfg = SandboxConfig::transparent();
    run_cfg.ram_size = 128 * 1024 * 1024;
    let app_rep = run_bin_in_kvm_with_cfg(&tmp.path().join("app"), &[], tmp.path(), &[], run_cfg);
    let app_out = String::from_utf8_lossy(&app_rep.captured_stdout);
    assert_eq!(
        app_rep.exit_code,
        0,
        "pselect6+sublib app exited {}:\nstdout={app_out}\nstderr={}",
        app_rep.exit_code,
        String::from_utf8_lossy(&app_rep.captured_stderr)
    );
    // part_1(10)+part_2(10)+part_3(10)+part_4(10) = 11 + 22 + 33 + 44 = 110
    assert!(
        app_out.contains("REC-MAKE-PSELECT6-OK total=110 sigchld=1"),
        "unexpected app output: {app_out}"
    );

    eprintln!(
        "[phase8-rec-make-pselect6] PASS in {:.1}ms",
        t0.elapsed().as_secs_f64() * 1000.0
    );
}

// ============================================================================
// 7. Real `hypercage` CLI binary end-to-end: `--sandbox --drop-caps --seccomp-vmm`
//    with multi-threaded `python3` + `subprocess.run`
// ============================================================================

#[test]
fn test_live_kvm_cli_binary_sandbox_drop_caps_seccomp_vmm_python3() {
    let tmp = TempDir::new("cli_sandbox_py3");
    let jail = tmp.path().join("jail");
    let secret = tmp.path().join("host_secret.txt");
    std::fs::create_dir_all(jail.join("work")).unwrap();
    std::fs::write(&secret, b"CLI-OUTSIDE-SECRET").unwrap();

    let python = std::fs::canonicalize(find_python3()).unwrap();
    let hypercage_bin = env!("CARGO_BIN_EXE_hypercage");

    let script = format!(
        "import os, socket, subprocess, sys, threading; \
         out = []; \
         ts = [threading.Thread(target=lambda i=i: out.append(i*i)) for i in range(4)]; \
         [t.start() for t in ts]; [t.join() for t in ts]; \
         sub = subprocess.run([sys.executable, '-c', 'print(42)'], capture_output=True, text=True, check=True); \
         blocked = False\n\
         try:\n  open({secret:?}).read()\n\
         except OSError:\n  blocked = True\n\
         assert blocked and sorted(out) == [0, 1, 4, 9] and sub.stdout.strip() == '42'\n\
         print('CLI-SANDBOX-PY3-OK')\n",
        secret = secret.to_string_lossy()
    );

    let output = Command::new(hypercage_bin)
        .args([
            "run",
            "--sandbox",
            jail.to_str().unwrap(),
            "--ro-bind",
            "/nix/store:/nix/store",
            "--drop-caps",
            "--seccomp-vmm",
            "--ram-mb",
            "256",
            "--stats",
            "--",
            python.to_str().unwrap(),
            "-c",
            &script,
        ])
        .output()
        .expect("execute hypercage CLI binary");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "hypercage CLI --sandbox --drop-caps --seccomp-vmm failed (status {:?}):\nstdout={stdout}\nstderr={stderr}",
        output.status
    );
    assert!(
        stdout.contains("CLI-SANDBOX-PY3-OK"),
        "missing CLI-SANDBOX-PY3-OK:\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stderr.contains("no_new_privs=true")
            && stderr.contains("landlock_domains=1")
            && stderr.contains("seccomp_filters=1")
            && stderr.contains("cap_drops=1"),
        "expected full host_ratchet telemetry in --stats stderr:\n{stderr}"
    );
}
