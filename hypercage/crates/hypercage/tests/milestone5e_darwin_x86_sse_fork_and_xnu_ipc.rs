#![forbid(unsafe_code)]

//! Milestone 5E regression tests for real macOS 14.8.9 Sonoma (`DarwinUserX86`)
//! bugs discovered while running unmodified Linux SQLite3, Python 3.14, D-Bus 1.16,
//! virtual `/dev/dri`, `HL_CONTAINER_SOCKET`, and upstream LTP on macOS.

use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms};
use hypercage_abi::structs::GuestRegs;
use hypercage_hvf::x86_fs_emu::emulate_fs_instruction_with_xmm;
use hypercage_kernel::loader::InitialMapping;
use hypercage_kernel::vma::SharedMemoryManager;
use hypercage_sys::{
    recv_fork_bootstrap, send_fork_bootstrap, unix_sendmsg_fds, ForkBootstrapHeader,
};

struct FlatMem {
    base: u64,
    data: Vec<u8>,
    fs_base: u64,
}

impl FlatMem {
    fn new(base: u64, len: usize) -> Self {
        Self {
            base,
            data: vec![0u8; len],
            fs_base: 0,
        }
    }
}

impl GuestMemory for FlatMem {
    fn ram_size(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_bytes(&self, addr: u64, dst: &mut [u8]) -> Result<(), MemoryError> {
        let off = addr
            .checked_sub(self.base)
            .ok_or(MemoryError::OutOfBounds {
                addr,
                len: dst.len(),
            })? as usize;
        if off + dst.len() > self.data.len() {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: dst.len(),
            });
        }
        dst.copy_from_slice(&self.data[off..off + dst.len()]);
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), MemoryError> {
        let off = addr
            .checked_sub(self.base)
            .ok_or(MemoryError::OutOfBounds {
                addr,
                len: src.len(),
            })? as usize;
        if off + src.len() > self.data.len() {
            return Err(MemoryError::OutOfBounds {
                addr,
                len: src.len(),
            });
        }
        self.data[off..off + src.len()].copy_from_slice(src);
        Ok(())
    }

    fn map_pages(&mut self, _start: u64, _len: u64, _perms: PagePerms) -> Result<(), MemoryError> {
        Ok(())
    }

    fn unmap_pages(&mut self, _start: u64, _len: u64) -> Result<(), MemoryError> {
        Ok(())
    }

    fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError> {
        self.fs_base = base;
        Ok(())
    }

    fn fs_base(&self) -> u64 {
        self.fs_base
    }
}

#[test]
fn test_milestone5e_x86_fs_emu_sse_movups_movdqu_movsd_and_cmove() {
    let mut mem = vec![0u8; 4096];
    let base: u64 = 0x2_0040_0800;
    let base_off = 0x800usize;
    let mut regs = GuestRegs {
        rbx: (-0x80i64) as u64, // -0x80 + 0x10 = -0x70 (exact dbus-daemon TLS fault)
        rflags: 1 << 6,         // ZF = 1
        ..GuestRegs::default()
    };
    let mut xmm = [[0u8; 16]; 16];
    xmm[0] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01,
    ];

    // 1. Exact dbus-daemon instruction: `64 0f 11 43 10` (`movups %xmm0, %fs:0x10(%rbx)`).
    let insn_movups_st: [u8; 5] = [0x64, 0x0F, 0x11, 0x43, 0x10];
    let n = emulate_fs_instruction_with_xmm(
        &insn_movups_st,
        &mut regs,
        Some(&mut xmm),
        base,
        |_, _| false,
        |addr, src| {
            let off = (addr - (base - base_off as u64)) as usize;
            mem[off..off + src.len()].copy_from_slice(src);
            true
        },
    )
    .expect("emulate movups %xmm0, %fs:0x10(%rbx)");
    assert_eq!(n, 5);
    assert_eq!(&mem[base_off - 0x70..base_off - 0x60], &xmm[0]);

    // 2. `64 f3 0f 6f 4b 10` (`movdqu %fs:0x10(%rbx), %xmm1`)
    let insn_movdqu_ld: [u8; 6] = [0x64, 0xF3, 0x0F, 0x6F, 0x4B, 0x10];
    let n = emulate_fs_instruction_with_xmm(
        &insn_movdqu_ld,
        &mut regs,
        Some(&mut xmm),
        base,
        |addr, dst| {
            let off = (addr - (base - base_off as u64)) as usize;
            dst.copy_from_slice(&mem[off..off + dst.len()]);
            true
        },
        |_, _| false,
    )
    .expect("emulate movdqu load");
    assert_eq!(n, 6);
    assert_eq!(xmm[1], xmm[0]);

    // 3. `64 f2 0f 10 53 10` (`movsd %fs:0x10(%rbx), %xmm2`) zero-extends upper 8 bytes.
    xmm[2] = [0xAA; 16];
    let insn_movsd_ld: [u8; 6] = [0x64, 0xF2, 0x0F, 0x10, 0x53, 0x10];
    let n = emulate_fs_instruction_with_xmm(
        &insn_movsd_ld,
        &mut regs,
        Some(&mut xmm),
        base,
        |addr, dst| {
            let off = (addr - (base - base_off as u64)) as usize;
            dst.copy_from_slice(&mem[off..off + dst.len()]);
            true
        },
        |_, _| false,
    )
    .expect("emulate movsd load");
    assert_eq!(n, 6);
    assert_eq!(&xmm[2][..8], &xmm[0][..8]);
    assert_eq!(&xmm[2][8..], &[0u8; 8]);

    // 4. `64 48 0f 44 43 10` (`cmove %fs:0x10(%rbx), %rax`) with ZF=1 loads 64-bit value.
    let insn_cmove: [u8; 6] = [0x64, 0x48, 0x0F, 0x44, 0x43, 0x10];
    let n = emulate_fs_instruction_with_xmm(
        &insn_cmove,
        &mut regs,
        Some(&mut xmm),
        base,
        |addr, dst| {
            let off = (addr - (base - base_off as u64)) as usize;
            dst.copy_from_slice(&mem[off..off + dst.len()]);
            true
        },
        |_, _| false,
    )
    .expect("emulate cmove");
    assert_eq!(n, 6);
    assert_eq!(regs.rax, u64::from_le_bytes(xmm[0][..8].try_into().unwrap()));
}

#[test]
fn test_milestone5e_fork_set_brk_current_preserves_restored_heap_and_scm_ack() {
    // 1. Regression for Python 3.14 `multiprocessing` fork child `Executing a cache.` crash:
    //    `set_brk_current` MUST advance `brk_mapped_end` so the child's next `brk()` expansion
    //    never zeroes already-restored `[heap]` pages.
    let brk_start = 0x0060_0000u64;
    let restored_brk = brk_start + 0x2000;
    let init_maps = vec![InitialMapping {
        start: brk_start,
        len: 0x2000,
        perms: PagePerms::USER_RW,
        label: "fork-vma".to_string(),
    }];
    let vma = SharedMemoryManager::with_initial_mappings(brk_start, 0x1000_0000, &init_maps);
    vma.set_brk_current(restored_brk);

    let mut mem = FlatMem::new(brk_start, 0x8000);
    mem.write_bytes(brk_start + 0x100, b"PYTHON314_CODE_OBJECT_INTACT")
        .unwrap();

    let expanded = vma.brk(&mut mem, brk_start + 0x4000);
    assert_eq!(expanded, brk_start + 0x4000);
    let mut check = [0u8; 28];
    mem.read_bytes(brk_start + 0x100, &mut check).unwrap();
    assert_eq!(
        &check, b"PYTHON314_CODE_OBJECT_INTACT",
        "brk() expansion after fork must NOT zero restored heap pages"
    );

    // 2. Verify XNU-safe fork bootstrap 1-byte ACK keeps transferred `UnixStream` alive.
    let (mut boot_p, boot_c) = UnixStream::pair().expect("boot pair");
    let (mut status_rx, status_tx) = UnixStream::pair().expect("status pair");
    let hdr = ForkBootstrapHeader {
        child_guest_pid: 4242,
        parent_guest_pid: 4200,
        ram_size: 64 * 1024 * 1024,
        entry_pc: 0x401000,
        initial_sp: 0x7fff0000,
        fd_count: 1,
        flags: 0,
        payload_len: 0,
    };
    send_fork_bootstrap(boot_p.as_raw_fd(), &hdr, &[], &[status_tx.as_raw_fd()])
        .expect("send_fork_bootstrap");
    let (_, _, mut files) = recv_fork_bootstrap(boot_c.as_raw_fd()).expect("recv_fork_bootstrap");
    assert_eq!(files.len(), 1);
    unix_sendmsg_fds(boot_c.as_raw_fd(), b"A", &[], 0).expect("send 1-byte bootstrap ACK");
    let mut ack = [0u8; 1];
    std::io::Read::read_exact(&mut boot_p, &mut ack).expect("parent read 1-byte ACK");
    assert_eq!(ack, *b"A");
    drop(status_tx);
    drop(boot_p);
    drop(boot_c);

    let mut child_sock = UnixStream::from(std::os::unix::io::OwnedFd::from(files.remove(0)));
    std::io::Write::write_all(&mut status_rx, b"SIGTERM_DELIVER!").expect("write ctrl");
    let mut got = [0u8; 16];
    std::io::Read::read_exact(&mut child_sock, &mut got).expect("child read ctrl");
    assert_eq!(&got, b"SIGTERM_DELIVER!");
}

#[test]
fn test_milestone5e_export_import_fork_fd_specs_preserves_unix_socketpair() {
    use hypercage_kernel::vfs::JailedFs;
    use hypercage_kernel::StdioMode;

    let mut parent_fs = JailedFs::new(Path::new("/tmp"), true, &[], StdioMode::Capture)
        .expect("parent JailedFs");
    let (fd_a, fd_b) = parent_fs
        .unix_socketpair(false, false, false)
        .expect("unix_socketpair");
    let (specs, raw_fds) = parent_fs.export_fork_fd_specs();
    assert!(
        specs.iter().any(|s| s.guest_fd == fd_b),
        "UnixSocket FD must be exported in fork FD specs for multiprocessing.Pipe()"
    );
    let (boot_p, boot_c) = UnixStream::pair().expect("scm pair");
    let hdr = ForkBootstrapHeader {
        child_guest_pid: 4243,
        parent_guest_pid: 4200,
        ram_size: 64 * 1024 * 1024,
        entry_pc: 0x401000,
        initial_sp: 0x7fff0000,
        fd_count: raw_fds.len() as u32,
        flags: 0,
        payload_len: 0,
    };
    send_fork_bootstrap(boot_p.as_raw_fd(), &hdr, &[], &raw_fds).expect("send fork FDs");
    let (_, _, received_files) = recv_fork_bootstrap(boot_c.as_raw_fd()).expect("recv fork FDs");

    let mut child_fs =
        JailedFs::new(Path::new("/tmp"), true, &[], StdioMode::Capture).expect("child JailedFs");
    child_fs.import_fork_fd_specs(&specs, received_files);
    assert!(child_fs.is_unix_socket(fd_b));

    let wrote = child_fs
        .write(fd_b, b"MP_FORK_SOCK_OK", 0)
        .expect("child write to inherited Unix socketpair");
    assert_eq!(wrote, 15);

    let mut buf = [0u8; 32];
    let n = parent_fs
        .read_interruptible(fd_a, 1, &mut buf, || false)
        .expect("parent read from Unix socketpair");
    assert_eq!(&buf[..n], b"MP_FORK_SOCK_OK");
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_kvm_milestone5e_fork_brk_socketpair_and_peercred() {
    use hypercage::{run_elf_live, SandboxConfig};
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("hc_m5e_kvm_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let src = tmp.join("m5e_kvm.c");
    let bin = tmp.join("m5e_kvm");
    let c_code = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define MUST(m, c) do { if (!(c)) { fprintf(stderr, "FAIL:%s line=%d errno=%d\n", m, __LINE__, errno); return 1; } } while (0)

int main(void) {
    // 1. Allocate on brk heap before fork, expand brk in child, verify pre-fork heap intact.
    char *heap = malloc(8192);
    MUST("malloc", heap != NULL);
    strcpy(heap, "PRE_FORK_HEAP_SENTINEL");

    int sv[2];
    MUST("socketpair", socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    struct ucred cred = {0};
    socklen_t clen = sizeof(cred);
    MUST("so_peercred", getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 && cred.uid == geteuid());

    pid_t pid = fork();
    MUST("fork", pid >= 0);
    if (pid == 0) {
        close(sv[0]);
        char *more = malloc(131072);
        if (!more || strcmp(heap, "PRE_FORK_HEAP_SENTINEL") != 0) _exit(10);
        memset(more, 0x5A, 131072);
        if (write(sv[1], heap, strlen(heap)) != (ssize_t)strlen(heap)) _exit(11);
        close(sv[1]);
        _exit(0);
    }
    close(sv[1]);
    char buf[64] = {0};
    ssize_t n = read(sv[0], buf, sizeof(buf) - 1);
    MUST("read_child_sock", n == (ssize_t)strlen("PRE_FORK_HEAP_SENTINEL") && strcmp(buf, "PRE_FORK_HEAP_SENTINEL") == 0);
    close(sv[0]);
    int st = 0;
    MUST("waitpid", waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("M5E-KVM-FORK-BRK-SOCKETPAIR-PEERCRED-OK\n");
    return 0;
}
"#;
    std::fs::write(&src, c_code).expect("write m5e_kvm.c");
    let cc = Command::new("gcc")
        .args(["-O2", src.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .status()
        .expect("gcc m5e_kvm.c");
    assert!(cc.success(), "gcc failed");
    let elf = std::fs::read(&bin).expect("read m5e_kvm");
    let mut cfg = SandboxConfig::transparent();
    cfg.stdio = hypercage_kernel::StdioMode::Capture;
    let report = run_elf_live(&elf, &["/m5e_kvm".to_string()], &[], &cfg).expect("run_elf_live");
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_dir(&tmp);
    assert_eq!(
        report.exit_code,
        0,
        "m5e_kvm failed: stdout=[{}] stderr=[{}]",
        String::from_utf8_lossy(&report.captured_stdout),
        String::from_utf8_lossy(&report.captured_stderr)
    );
    assert!(String::from_utf8_lossy(&report.captured_stdout)
        .contains("M5E-KVM-FORK-BRK-SOCKETPAIR-PEERCRED-OK"));
}
