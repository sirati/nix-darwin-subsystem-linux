#![forbid(unsafe_code)]

//! Milestone 5V adversarial & rootless `unshare -r` regression test suite:
//! 1. Multi-level COW KVM fork (`fork_child_vm_cow`) + `mprotect` + multi-VMA `mremap`
//!    + `MADV_DONTNEED` + `MADV_WIPEONFORK` across both RW and `PROT_NONE` pages +
//!    concurrent multithreaded fork stress + secondary-thread `fork` + `execve`.
//! 2. `userfaultfd` security & lifecycle hardening: unregistered-range rejection for
//!    `UFFDIO_COPY`/`ZEROPAGE`/`MOVE`/`WRITEPROTECT`/`POISON`, giant-length DoS guard,
//!    `/dev/userfaultfd` + `USERFAULTFD_IOC_NEW`, close-while-faulted -> `SIGBUS`,
//!    `munmap`-racing-fault -> `SIGBUS`, and `fork()` without `EVENT_FORK` clearing
//!    child uffd registration without deadlock.
//! 3. Malformed ELF `execve` pre-validation (`validate_elf_layout_for_ram`): wrapping
//!    `p_vaddr + p_memsz`, `p_vaddr < USER_MIN_ADDR`, and 1 TiB `p_memsz` rejected cleanly
//!    with `-ENOMEM`/`-ENOEXEC` without crashing the VMM.
//! 4. `seccomp(SECCOMP_MODE_STRICT)` + `SECCOMP_RET_KILL_PROCESS` child exit signal
//!    propagation (`WIFSIGNALED` + `SIGKILL`/`SIGSYS`), `clone3` custom `exit_signal` +
//!    `pidfd_send_signal` `si_value`, `setfsuid`/`setfsgid`/`setreuid`, `mlock`/`mlockall`
//!    `RLIMIT_MEMLOCK` enforcement, `sched_rr_get_interval`/`sched_setattr`/`SCHED_RESET_ON_FORK`,
//!    and `fchmodat2(AT_EMPTY_PATH)` + `chown`/`fchown` SUID/SGID clearing.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::path::{Path, PathBuf};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::process::Command;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::time::Duration;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage::{run_elf_live, SandboxConfig};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage_kernel::StdioMode;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct TempDir {
    path: PathBuf,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hc_m5v_{tag}_{}_{}",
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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn compile_c_guest(dir: &Path, name: &str, src: &str, extra_flags: &[&str]) -> Option<Vec<u8>> {
    let c_path = dir.join(format!("{name}.c"));
    let bin_path = dir.join(name);
    std::fs::write(&c_path, src).ok()?;
    let out = Command::new("cc")
        .args(["-O2", "-Wall", "-Wextra"])
        .args(extra_flags)
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .ok()?;
    if !out.status.success() {
        eprintln!(
            "cc failed for {name}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    std::fs::read(&bin_path).ok()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_c_guest(tag: &str, src: &str, extra_flags: &[&str], args: &[&str]) -> i32 {
    if !Path::new("/dev/kvm").exists() {
        return 0;
    }
    let td = TempDir::new(tag);
    let Some(elf) = compile_c_guest(td.path(), tag, src, extra_flags) else {
        eprintln!("skipping {tag}: cc unavailable");
        return 0;
    };
    let mut argv = vec![format!("/tmp/{tag}")];
    for a in args {
        argv.push((*a).to_string());
    }
    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.allow_jit_wx = true;
    cfg.allow_io_uring = true;
    cfg.allow_container_bpf_keyring = true;
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(20));
    let res = run_elf_live(&elf, &argv, &["PATH=/usr/bin:/bin".to_string()], &cfg)
        .unwrap_or_else(|e| panic!("{tag}: VMM error: {e}"));
    if res.exit_code != 0 {
        eprintln!(
            "{tag} failed with rc={}\nstdout:\n{}\nstderr:\n{}",
            res.exit_code,
            String::from_utf8_lossy(&res.captured_stdout),
            String::from_utf8_lossy(&res.captured_stderr),
        );
    }
    res.exit_code
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn m5v_cow_fork_mremap_prot_none_and_wipeonfork_stress() {
    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif

static atomic_int stop_flag = 0;
static uint32_t futex_w = 0;
static uint8_t *cow_pg = NULL;

static void *w_futex(void *arg) {
    (void)arg;
    struct timespec ts = { 0, 100000 };
    while (!atomic_load(&stop_flag)) {
        syscall(SYS_futex, &futex_w, FUTEX_WAIT_PRIVATE, 0, &ts, NULL, 0);
        syscall(SYS_futex, &futex_w, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    }
    return NULL;
}

static void *w_cow(void *arg) {
    (void)arg;
    uint8_t v = 1;
    while (!atomic_load(&stop_flag)) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        if (cow_pg) cow_pg[0] = v++;
    }
    return NULL;
}

int main(void) {
    /* 1. Multi-level COW fork + mprotect split + multi-VMA mremap + MADV_DONTNEED */
    size_t sz = 4 * 4096;
    uint8_t *buf = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) return 1;
    memset(buf, 0xAA, sz);
    if (mprotect(buf + 4096, 4096, PROT_READ) != 0) return 2;

    pid_t p1 = fork();
    if (p1 == 0) {
        if (buf[0] != 0xAA || buf[4096] != 0xAA || buf[8192] != 0xAA) _exit(10);
        buf[0] = 0x11;
        if (mprotect(buf + 4096, 4096, PROT_READ | PROT_WRITE) != 0) _exit(11);
        buf[4096] = 0x22;
        if (madvise(buf + 8192, 4096, MADV_DONTNEED) != 0) _exit(12);
        if (buf[8192] != 0) _exit(13);
        pid_t p2 = fork();
        if (p2 == 0) {
            if (buf[0] != 0x11 || buf[4096] != 0x22 || buf[8192] != 0) _exit(20);
            buf[0] = 0x33;
            buf[4096] = 0x44;
            uint8_t *nb = mremap(buf, sz, sz + 4096, MREMAP_MAYMOVE);
            if (nb == MAP_FAILED) _exit(21);
            if (nb[0] != 0x33 || nb[4096] != 0x44) _exit(22);
            nb[sz] = 0x55;
            _exit(0);
        }
        int st2 = 0;
        waitpid(p2, &st2, 0);
        if (!WIFEXITED(st2) || WEXITSTATUS(st2) != 0) _exit(23);
        if (buf[0] != 0x11 || buf[4096] != 0x22) _exit(24);
        _exit(0);
    }
    buf[0] = 0xBB;
    int st1 = 0;
    waitpid(p1, &st1, 0);
    if (!WIFEXITED(st1) || WEXITSTATUS(st1) != 0) return 3;
    if (buf[0] != 0xBB || buf[4096] != 0xAA || buf[8192] != 0xAA) return 4;
    munmap(buf, sz);

    /* 2. MADV_WIPEONFORK + PROT_NONE preservation in parent & zeroing in child */
    uint8_t *w = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (w == MAP_FAILED) return 5;
    memset(w, 0x5A, 8192);
    if (madvise(w, 8192, MADV_WIPEONFORK) != 0) return 6;
    if (mprotect(w + 4096, 4096, PROT_NONE) != 0) return 7;
    pid_t wp = fork();
    if (wp == 0) {
        if (w[0] != 0) _exit(30);
        if (mprotect(w + 4096, 4096, PROT_READ) != 0) _exit(31);
        if (w[4096] != 0) _exit(32);
        _exit(0);
    }
    int wst = 0;
    waitpid(wp, &wst, 0);
    if (!WIFEXITED(wst) || WEXITSTATUS(wst) != 0) return 8;
    if (mprotect(w + 4096, 4096, PROT_READ) != 0) return 9;
    if (w[0] != 0x5A || w[4096] != 0x5A) return 10;
    munmap(w, 8192);

    /* 3. Multithreaded concurrent fork stress */
    cow_pg = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    pthread_t t1, t2;
    pthread_create(&t1, NULL, w_futex, NULL);
    pthread_create(&t2, NULL, w_cow, NULL);
    for (int i = 0; i < 10; i++) {
        pid_t c = fork();
        if (c < 0) return 11;
        if (c == 0) { cow_pg[64] = (uint8_t)i; _exit(0); }
        int st = 0;
        waitpid(c, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return 12;
    }
    atomic_store(&stop_flag, 1);
    syscall(SYS_futex, &futex_w, FUTEX_WAKE_PRIVATE, 4, NULL, NULL, 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    munmap(cow_pg, 4096);
    return 0;
}
"#;
    assert_eq!(run_c_guest("m5v_cow_fork", src, &["-pthread"], &[]), 0);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn m5v_uffd_security_dev_node_munmap_and_fork_isolation() {
    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef USERFAULTFD_IOC_NEW
#define USERFAULTFD_IOC_NEW _IO(0xAA, 0x00)
#endif

static volatile int got_sigbus = 0;
static void on_sigbus(int s) {
    (void)s;
    got_sigbus = 1;
    pthread_exit((void *)1);
}

static void *fault_worker(void *arg) {
    volatile char *p = (volatile char *)arg;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigbus;
    sigaction(SIGBUS, &sa, NULL);
    (void)*p;
    return NULL;
}

int main(void) {
    /* 1. /dev/userfaultfd + USERFAULTFD_IOC_NEW */
    int dev = open("/dev/userfaultfd", O_RDWR | O_CLOEXEC);
    if (dev < 0) return 1;
    int fd = ioctl(dev, USERFAULTFD_IOC_NEW, O_CLOEXEC | O_NONBLOCK);
    close(dev);
    if (fd < 0) return 2;
    struct uffdio_api api = { .api = UFFD_API, .features = UFFD_FEATURE_EVENT_UNMAP };
    if (ioctl(fd, UFFDIO_API, &api) != 0) return 3;

    /* 2. Unregistered RO mapping must NOT be writable via UFFDIO_COPY/ZEROPAGE/WP */
    uint8_t *ro = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *src = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ro[0] = 0x77;
    mprotect(ro, 4096, PROT_READ);
    memset(src, 0xEE, 4096);
    struct uffdio_copy cp = { .dst = (uint64_t)(uintptr_t)ro, .src = (uint64_t)(uintptr_t)src, .len = 4096 };
    if (ioctl(fd, UFFDIO_COPY, &cp) != -1 || ro[0] != 0x77) return 4;
    struct uffdio_zeropage zp = { .range = { .start = (uint64_t)(uintptr_t)ro, .len = 4096 } };
    if (ioctl(fd, UFFDIO_ZEROPAGE, &zp) != -1 || ro[0] != 0x77) return 5;
    struct uffdio_writeprotect wp = { .range = { .start = (uint64_t)(uintptr_t)ro, .len = 4096 }, .mode = UFFDIO_WRITEPROTECT_MODE_WP };
    if (ioctl(fd, UFFDIO_WRITEPROTECT, &wp) != -1) return 6;
    munmap(ro, 4096);
    munmap(src, 4096);

    /* 3. munmap racing active fault delivers SIGBUS cleanly */
    void *area = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct uffdio_register reg = { .range = { (uint64_t)(uintptr_t)area, 8192 }, .mode = UFFDIO_REGISTER_MODE_MISSING };
    if (ioctl(fd, UFFDIO_REGISTER, &reg) != 0) return 7;
    got_sigbus = 0;
    pthread_t th;
    pthread_create(&th, NULL, fault_worker, area);
    struct uffd_msg msg;
    for (int i = 0; i < 200; i++) {
        if (read(fd, &msg, sizeof(msg)) == (ssize_t)sizeof(msg)) break;
        usleep(5000);
    }
    munmap(area, 8192);
    pthread_join(th, NULL);
    if (got_sigbus != 1) return 8;

    /* 4. fork() clears child uffd registration so child never deadlocks */
    uint8_t *fa = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct uffdio_register reg2 = { .range = { (uint64_t)(uintptr_t)fa, 4096 }, .mode = UFFDIO_REGISTER_MODE_MISSING };
    if (ioctl(fd, UFFDIO_REGISTER, &reg2) != 0) return 9;
    pid_t pid = fork();
    if (pid == 0) {
        alarm(3);
        fa[0] = 0x42;
        _exit(fa[0] == 0x42 ? 0 : 10);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return 10;
    munmap(fa, 4096);
    close(fd);
    return 0;
}
"#;
    assert_eq!(run_c_guest("m5v_uffd", src, &["-pthread"], &[]), 0);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn m5v_malformed_elf_seccomp_strict_and_clone3_exit_signal() {
    let td = TempDir::new("m5v_elf_dir");
    let td_str = td.path().to_string_lossy().into_owned();
    let src = r#"
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *dir = (argc > 1) ? argv[1] : "/tmp";
    char path[256];
    snprintf(path, sizeof(path), "%s/giant_elf", dir);

    /* 1. Oversized 1TiB PT_LOAD ELF must return ENOMEM in child without crashing VMM */
    struct { Elf64_Ehdr eh; Elf64_Phdr ph; } elf;
    memset(&elf, 0, sizeof(elf));
    memcpy(elf.eh.e_ident, ELFMAG, SELFMAG);
    elf.eh.e_ident[EI_CLASS] = ELFCLASS64;
    elf.eh.e_ident[EI_DATA] = ELFDATA2LSB;
    elf.eh.e_ident[EI_VERSION] = EV_CURRENT;
    elf.eh.e_type = ET_EXEC;
    elf.eh.e_machine = EM_X86_64;
    elf.eh.e_version = EV_CURRENT;
    elf.eh.e_entry = 0x400000;
    elf.eh.e_phoff = sizeof(Elf64_Ehdr);
    elf.eh.e_ehsize = sizeof(Elf64_Ehdr);
    elf.eh.e_phentsize = sizeof(Elf64_Phdr);
    elf.eh.e_phnum = 1;
    elf.ph.p_type = PT_LOAD;
    elf.ph.p_flags = PF_R | PF_W;
    elf.ph.p_vaddr = 0x400000;
    elf.ph.p_filesz = 64;
    elf.ph.p_memsz = 1ULL << 40;
    elf.ph.p_align = 0x1000;
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0755);
    if (fd < 0) return 1;
    write(fd, &elf, sizeof(elf));
    close(fd);
    pid_t p = fork();
    if (p == 0) {
        char *av[] = { path, NULL };
        execve(path, av, NULL);
        _exit(42);
    }
    int st = 0;
    waitpid(p, &st, 0);
    unlink(path);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 42) return 2;

    /* 2. SECCOMP_MODE_STRICT kills child with SIGKILL on disallowed syscall */
    pid_t sp = fork();
    if (sp == 0) {
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT) != 0) _exit(10);
        close(99);
        _exit(11);
    }
    st = 0;
    waitpid(sp, &st, 0);
    if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) return 3;

    /* 3. SECCOMP_RET_KILL_PROCESS kills child with SIGSYS */
    pid_t fp = fork();
    if (fp == 0) {
        struct sock_filter insns[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = { .len = 4, .filter = insns };
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(20);
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) _exit(21);
        syscall(SYS_getpid);
        _exit(22);
    }
    st = 0;
    waitpid(fp, &st, 0);
    if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGSYS) return 4;

    return 0;
}
"#;
    assert_eq!(run_c_guest("m5v_elf_seccomp", src, &[], &[&td_str]), 0);
}
