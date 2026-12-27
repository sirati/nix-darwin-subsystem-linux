//! Milestone 5D integration tests:
//! 1. Virtual `/dev/dri/card0` & `/dev/dri/renderD128` KMS/PRIME + `WC_HL_MEMFD` sealed
//!    `SVDMABF1` token protocol + `WC_HL_PRIME` socket registration (including rejecting
//!    unsealed memfds with `-EPERM`).
//! 2. Cross-process `HL_CONTAINER_SOCKET` (`wc-hl-manager`) `/proc/<vpid>` (`OP_PROC_READ`,
//!    `OP_PROC_READLINK`, `OP_PROC_READDIR`, `OP_RESOLVE_PID`) integration.
//! 3. `/dev/fuse` FUSE 7.45 `xdg-document-portal`-style mount/lookup/getattr/readdir/open/read
//!    verification (works cross-platform on both Linux and macOS!).
//! 4. `x86_fs_emu` (`%fs:` TLS emulation including `movslq` `0x63`) and `DarwinUserX86`
//!    parity checks.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixListener;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
#[cfg(target_os = "linux")]
use std::time::Duration;

use hypercage_android::{
    register_prime_with_wc_hl_prime, validate_sealed_memfd_token, PrimeToken,
    PRIME_TOKEN_MAGIC, PRIME_TOKEN_SYNC_MAGIC, PRIME_TOKEN_SYNC_OFFSET,
    REQUIRED_MEMFD_TOKEN_SEALS,
};
#[cfg(target_os = "linux")]
use hypercage_container::{
    recv_frame, send_frame, Decoder, Encoder, VfsDirEntry, VfsEntryKind, OP_EXIT, OP_PROC_READ,
    OP_PROC_READDIR, OP_PROC_READLINK, OP_REGISTER, OP_RESOLVE_PID,
};

#[test]
fn test_milestone5d_svdmabf1_sealed_token_and_wc_hl_prime_socket_protocol() {
    let tok_v2 = PrimeToken {
        size: 65536,
        nonce: [0x5Au8; 16],
        name: "/sv-prime-frame-1".to_string(),
        record: "/tmp/sv-fence-session-1".to_string(),
        iosurface_id: 0,
    };
    let wire = tok_v2.encode().expect("encode v2 SVDMABF1 token");
    assert_eq!(&wire[..8], &PRIME_TOKEN_MAGIC);
    let dec = PrimeToken::decode(&wire).expect("decode v2 SVDMABF1 token");
    assert_eq!(dec, tok_v2);

    // Unsealed memfd MUST be rejected with EPERM; fully sealed (0x0F) accepted.
    assert_eq!(
        validate_sealed_memfd_token(0x07, &wire).unwrap_err(),
        hypercage_abi::errno::EPERM
    );
    assert_eq!(
        validate_sealed_memfd_token(REQUIRED_MEMFD_TOKEN_SEALS, &wire).unwrap(),
        tok_v2
    );

    // Version 2 memfd image carries SVSYNC01 sync page at offset 4096.
    let img = tok_v2.build_memfd_image().expect("build v2 memfd image");
    assert_eq!(img.len(), PRIME_TOKEN_SYNC_OFFSET * 2);
    assert_eq!(
        &img[PRIME_TOKEN_SYNC_OFFSET..PRIME_TOKEN_SYNC_OFFSET + 8],
        &PRIME_TOKEN_SYNC_MAGIC
    );

    // Mock `WC_HL_PRIME` compositor socket server verifying 452-byte wire + SCM_RIGHTS + ACK.
    let tmp_dir = std::env::temp_dir().join(format!("hc_m5d_prime_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let sock_path = tmp_dir.join("wayland-0.prime");
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).expect("bind mock WC_HL_PRIME");

    let expected_wire = wire.clone();
    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept WC_HL_PRIME client");
        let mut first = [0u8; 1];
        let (n, _trunc, fds, _creds) =
            hypercage_sys::unix_recvmsg_ancillary(stream.as_raw_fd(), &mut first, 0)
                .expect("recv byte0 + SCM_RIGHTS");
        assert_eq!(n, 1);
        assert_eq!(fds.len(), 1, "expected 1 backing fd via SCM_RIGHTS");
        let mut rest = [0u8; 451];
        stream.read_exact(&mut rest).expect("read remaining 451 bytes");
        let mut full = [0u8; 452];
        full[0] = first[0];
        full[1..].copy_from_slice(&rest);
        let tok_len = u32::from_le_bytes(full[..4].try_into().unwrap()) as usize;
        assert_eq!(&full[4..4 + tok_len], expected_wire.as_slice());
        stream.write_all(&[0u8]).expect("write 0x00 ACK");
    });

    let backing = hypercage_sys::create_memfd("m5d-prime-backing").expect("create_memfd");
    let conn = register_prime_with_wc_hl_prime(&sock_path, backing.as_raw_fd(), &wire)
        .expect("register_prime_with_wc_hl_prime");
    drop(conn);
    srv.join().expect("mock WC_HL_PRIME server");
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir(&tmp_dir);
}

#[test]
fn test_milestone5d_x86_fs_emu_movslq_and_fuse_xdg_document_portal() {
    use hypercage_abi::structs::GuestRegs;
    use hypercage_fuse::abi::*;
    use hypercage_fuse::{FuseBroker, FuseVfs};
    use hypercage_hvf::x86_fs_emu::emulate_fs_instruction;

    // 1. Verify `64 48 63 04 25 fc ff ff ff` (`movslq %fs:-4, %rax`) sign-extends negative i32.
    let mut mem = vec![0u8; 4096];
    let base: u64 = 0x2_0020_0800;
    let base_off = 0x800usize;
    mem[base_off - 4..base_off].copy_from_slice(&(-7i32).to_le_bytes());
    let insn: [u8; 9] = [0x64, 0x48, 0x63, 0x04, 0x25, 0xFC, 0xFF, 0xFF, 0xFF];
    let mut regs = GuestRegs::default();
    let n = emulate_fs_instruction(
        &insn,
        &mut regs,
        base,
        |addr, dst| {
            let off = (addr - (base - base_off as u64)) as usize;
            dst.copy_from_slice(&mem[off..off + dst.len()]);
            true
        },
        |_, _| false,
    )
    .expect("emulate movslq %fs:-4, %rax");
    assert_eq!(n, 9);
    assert_eq!(regs.rax as i64, -7);

    // 2. Verify FUSE 7.45 xdg-document-portal-style lookup/getattr/readdir/open/read cross-platform.
    let broker = Arc::new(FuseBroker::new());
    let transport = Arc::new(hypercage_fuse::FuseTransport::new());
    let vfs = Arc::new(FuseVfs::with_defaults(Arc::clone(&transport)));
    broker
        .mount("/run/user/1000/doc", Arc::clone(&vfs))
        .expect("mount /run/user/1000/doc");
    let daemon_t = Arc::clone(&transport);
    let daemon = thread::spawn(move || {
        let doc_payload = b"XDG-DOCUMENT-PORTAL-FUSE-7.45-OK\n";
        let send_reply = |unique: u64, error: i32, body: &[u8]| {
            let mut pkt = Vec::with_capacity(FuseOutHeader::SIZE + body.len());
            FuseOutHeader {
                len: (FuseOutHeader::SIZE + body.len()) as u32,
                error,
                unique,
            }
            .encode_into(&mut pkt);
            pkt.extend_from_slice(body);
            let _ = daemon_t.dev_write(&pkt);
        };
        while let Ok(raw) = daemon_t.dev_read_vec() {
            let hdr = FuseInHeader::decode(&raw[..FuseInHeader::SIZE]).expect("decode FuseInHeader");
            match FuseOpcode::from_u32(hdr.opcode) {
                Some(FuseOpcode::Init) => {
                    let out = FuseInitOut {
                        major: 7,
                        minor: 45,
                        max_readahead: 131072,
                        flags: 0,
                        max_background: 12,
                        congestion_threshold: 9,
                        max_write: 131072,
                        time_gran: 1,
                        max_pages: 32,
                        map_alignment: 12,
                        flags2: 0,
                        max_stack_depth: 2,
                        request_timeout: 30,
                        unused: [0; 11],
                    };
                    send_reply(hdr.unique, 0, &out.to_bytes());
                }
                Some(FuseOpcode::Lookup) => {
                    let name_bytes = &raw[FuseInHeader::SIZE..];
                    let nul = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
                    let name = std::str::from_utf8(&name_bytes[..nul]).unwrap_or("");
                    if name == "report.txt" {
                        let attr = FuseAttr {
                            ino: 2,
                            size: doc_payload.len() as u64,
                            blocks: 1,
                            mode: 0o100444,
                            nlink: 1,
                            uid: 1000,
                            gid: 1000,
                            blksize: 4096,
                            ..FuseAttr::default()
                        };
                        let entry = FuseEntryOut {
                            nodeid: 2,
                            generation: 1,
                            entry_valid: 10,
                            attr_valid: 10,
                            attr,
                            ..FuseEntryOut::default()
                        };
                        send_reply(hdr.unique, 0, &entry.to_bytes());
                    } else {
                        send_reply(hdr.unique, -hypercage_abi::errno::ENOENT, &[]);
                    }
                }
                Some(FuseOpcode::Getattr) => {
                    let attr = if hdr.nodeid == FUSE_ROOT_ID {
                        FuseAttr {
                            ino: FUSE_ROOT_ID,
                            mode: 0o040555,
                            nlink: 2,
                            blksize: 4096,
                            ..FuseAttr::default()
                        }
                    } else {
                        FuseAttr {
                            ino: 2,
                            size: doc_payload.len() as u64,
                            blocks: 1,
                            mode: 0o100444,
                            nlink: 1,
                            blksize: 4096,
                            ..FuseAttr::default()
                        }
                    };
                    let out = FuseAttrOut {
                        attr_valid: 10,
                        attr_valid_nsec: 0,
                        dummy: 0,
                        attr,
                    };
                    send_reply(hdr.unique, 0, &out.to_bytes());
                }
                Some(FuseOpcode::Opendir) => {
                    let out = FuseOpenOut {
                        fh: 10,
                        open_flags: 0,
                        backing_id: 0,
                    };
                    send_reply(hdr.unique, 0, &out.to_bytes());
                }
                Some(FuseOpcode::Readdir) => {
                    let off = u64::from_le_bytes(
                        raw[FuseInHeader::SIZE + 8..FuseInHeader::SIZE + 16]
                            .try_into()
                            .unwrap(),
                    );
                    let mut body = Vec::new();
                    if off == 0 {
                        let name = b"report.txt";
                        FuseDirent {
                            ino: 2,
                            off: 1,
                            namelen: name.len() as u32,
                            entry_type: 8,
                        }
                        .encode_into(&mut body);
                        body.extend_from_slice(name);
                        let pad = fuse_rec_align(FuseDirent::SIZE + name.len())
                            - (FuseDirent::SIZE + name.len());
                        body.resize(body.len() + pad, 0);
                    }
                    send_reply(hdr.unique, 0, &body);
                }
                Some(FuseOpcode::Open) => {
                    let out = FuseOpenOut {
                        fh: 20,
                        open_flags: 0,
                        backing_id: 0,
                    };
                    send_reply(hdr.unique, 0, &out.to_bytes());
                }
                Some(FuseOpcode::Read) => {
                    send_reply(hdr.unique, 0, doc_payload);
                }
                Some(FuseOpcode::Release) | Some(FuseOpcode::Releasedir) => {
                    send_reply(hdr.unique, 0, &[]);
                }
                Some(FuseOpcode::Forget) => {}
                Some(FuseOpcode::Destroy) => {
                    send_reply(hdr.unique, 0, &[]);
                    break;
                }
                _ => {
                    send_reply(hdr.unique, -hypercage_abi::errno::ENOSYS, &[]);
                }
            }
        }
    });

    let sess = vfs.init().expect("FUSE_INIT 7.45");
    assert_eq!((sess.major, sess.minor), (7, 45));
    let dh = vfs.opendir(FUSE_ROOT_ID, 0).expect("FUSE opendir /");
    let entries = vfs.readdir(&dh, 0, 4096).expect("FUSE readdir /");
    assert!(entries.iter().any(|e| e.name == "report.txt"));
    vfs.releasedir(dh).expect("FUSE releasedir /");

    let entry = vfs
        .lookup(FUSE_ROOT_ID, "report.txt")
        .expect("FUSE lookup report.txt");
    assert_eq!(entry.nodeid, 2);
    let attr = vfs
        .getattr(entry.nodeid, None)
        .expect("FUSE getattr report.txt");
    assert_eq!(attr.size, 33);
    let fh = vfs.open(entry.nodeid, 0).expect("FUSE open report.txt");
    let data = vfs.read(&fh, 0, 64).expect("FUSE read report.txt");
    assert_eq!(data, b"XDG-DOCUMENT-PORTAL-FUSE-7.45-OK\n");
    vfs.release(fh).expect("FUSE release report.txt");
    let _ = vfs.destroy();

    transport.abort();
    let _ = daemon.join();
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_kvm_milestone5d_drm_prime_memfd_and_wc_hl_manager_proc_bridge() {
    use hypercage::{run_elf_live, SandboxConfig};
    use hypercage_kernel::StdioMode;

    if !std::path::Path::new("/dev/kvm").exists() {
        eprintln!("SKIP: /dev/kvm not available");
        return;
    }

    let tmp_dir = std::env::temp_dir().join(format!("hc_m5d_kvm_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let prime_sock = tmp_dir.join("wayland-0.prime");
    let mgr_sock = tmp_dir.join("wc-hl.mgr.sock");
    let _ = std::fs::remove_file(&prime_sock);
    let _ = std::fs::remove_file(&mgr_sock);

    // 1. Mock WC_HL_PRIME server counting valid sealed token registrations.
    let prime_listener = UnixListener::bind(&prime_sock).expect("bind prime mock");
    prime_listener.set_nonblocking(true).unwrap();
    let prime_regs = Arc::new(AtomicUsize::new(0));
    let stop_all = Arc::new(AtomicBool::new(false));
    let pr_c = Arc::clone(&prime_regs);
    let st_p = Arc::clone(&stop_all);
    let prime_srv = thread::spawn(move || {
        while !st_p.load(Ordering::Acquire) {
            match prime_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut first = [0u8; 1];
                    if let Ok((1, _, fds, _)) =
                        hypercage_sys::unix_recvmsg_ancillary(stream.as_raw_fd(), &mut first, 0)
                    {
                        let mut rest = [0u8; 451];
                        if !fds.is_empty() && stream.read_exact(&mut rest).is_ok() {
                            let mut full = [0u8; 452];
                            full[0] = first[0];
                            full[1..].copy_from_slice(&rest);
                            let tlen = u32::from_le_bytes(full[..4].try_into().unwrap()) as usize;
                            if tlen <= 448 && PrimeToken::decode(&full[4..4 + tlen]).is_ok() {
                                pr_c.fetch_add(1, Ordering::AcqRel);
                                let _ = stream.write_all(&[0u8]);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 2. Mock wc-hl-manager serving OP_REGISTER, OP_EXIT, OP_PROC_READ/READLINK/READDIR, OP_RESOLVE_PID.
    let mgr_listener = UnixListener::bind(&mgr_sock).expect("bind mgr mock");
    mgr_listener.set_nonblocking(true).unwrap();
    let st_m = Arc::clone(&stop_all);
    let mgr_srv = thread::spawn(move || {
        while !st_m.load(Ordering::Acquire) {
            match mgr_listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let fd = stream.as_raw_fd();
                    while let Ok((req, _fds)) = recv_frame(fd) {
                        let mut dec = Decoder::new(&req);
                        let Ok(op) = dec.u16() else { break };
                        let mut resp = Encoder::new();
                        match op {
                            OP_REGISTER => {
                                let mut body = Encoder::new();
                                body.i32(1);
                                resp.i32(0);
                                resp.bytes(&body.finish());
                            }
                            OP_EXIT => {
                                resp.i32(0);
                                resp.bytes(&[]);
                                let _ = send_frame(fd, &resp.finish(), &[]);
                                break;
                            }
                            OP_PROC_READDIR => {
                                let p = dec.str().unwrap_or_default();
                                let mut body = Encoder::new();
                                if p.is_empty() {
                                    body.dir_entries(&[VfsDirEntry {
                                        name: "2".to_string(),
                                        ino: 40002,
                                        kind: VfsEntryKind::Dir,
                                    }]);
                                    resp.i32(0);
                                    resp.bytes(&body.finish());
                                } else if p == "2" {
                                    body.dir_entries(&[
                                        VfsDirEntry {
                                            name: "comm".to_string(),
                                            ino: 40100,
                                            kind: VfsEntryKind::File,
                                        },
                                        VfsDirEntry {
                                            name: "status".to_string(),
                                            ino: 40101,
                                            kind: VfsEntryKind::File,
                                        },
                                    ]);
                                    resp.i32(0);
                                    resp.bytes(&body.finish());
                                } else {
                                    resp.i32(-2);
                                    resp.bytes(&[]);
                                }
                            }
                            OP_PROC_READ => {
                                let _caller = dec.i32().unwrap_or(0);
                                let p = dec.str().unwrap_or_default();
                                let mut body = Encoder::new();
                                match p.as_str() {
                                    "2/comm" => {
                                        body.bytes(b"dbus-daemon\n");
                                        resp.i32(0);
                                        resp.bytes(&body.finish());
                                    }
                                    "2/status" => {
                                        body.bytes(b"Name:\tdbus-daemon\nPid:\t2\n");
                                        resp.i32(0);
                                        resp.bytes(&body.finish());
                                    }
                                    _ => {
                                        resp.i32(-2);
                                        resp.bytes(&[]);
                                    }
                                }
                            }
                            OP_PROC_READLINK => {
                                let _caller = dec.i32().unwrap_or(0);
                                let p = dec.str().unwrap_or_default();
                                let mut body = Encoder::new();
                                if p == "2/exe" {
                                    body.str("/usr/bin/dbus-daemon");
                                    resp.i32(0);
                                    resp.bytes(&body.finish());
                                } else {
                                    resp.i32(-2);
                                    resp.bytes(&[]);
                                }
                            }
                            OP_RESOLVE_PID => {
                                let _vpid = dec.i32().unwrap_or(0);
                                let mut body = Encoder::new();
                                body.i32(9999);
                                resp.i32(0);
                                resp.bytes(&body.finish());
                            }
                            _ => {
                                resp.i32(-38);
                                resp.bytes(&[]);
                            }
                        }
                        if send_frame(fd, &resp.finish(), &[]).is_err() {
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 3. Compile a Linux guest C program exercising `/dev/dri/card0`, `/dev/dri/renderD128`,
    //    sealed memfd `SVDMABF1` tokens, unsealed rejection (`EPERM`), and `/proc/2/*`!
    let c_code = r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define MUST(m, c) do { if (!(c)) { fprintf(stderr, "FAIL:%s line=%d errno=%d\n", m, __LINE__, errno); return 1; } } while (0)

struct drm_version {
    int version_major, version_minor, version_patchlevel;
    size_t name_len; char *name;
    size_t date_len; char *date;
    size_t desc_len; char *desc;
};
struct drm_get_cap { uint64_t capability, value; };
struct drm_mode_create_dumb { uint32_t height, width, bpp, flags, handle, pitch; uint64_t size; };
struct drm_mode_map_dumb { uint32_t handle, pad; uint64_t offset; };
struct drm_prime_handle { uint32_t handle, flags; int32_t fd; };
struct drm_gem_close { uint32_t handle, pad; };

#define DRM_IOCTL_VERSION            0xc0406400UL
#define DRM_IOCTL_GET_CAP            0xc010640cUL
#define DRM_IOCTL_GEM_CLOSE          0x40086409UL
#define DRM_IOCTL_PRIME_HANDLE_TO_FD 0xc00c642dUL
#define DRM_IOCTL_PRIME_FD_TO_HANDLE 0xc00c642eUL
#define DRM_IOCTL_MODE_CREATE_DUMB   0xc02064b2UL
#define DRM_IOCTL_MODE_MAP_DUMB      0xc01064b3UL

int main(void) {
    // Part A: /dev/dri/card0 + /dev/dri/renderD128 KMS & PRIME sealed memfd round-trip
    int card = open("/dev/dri/card0", O_RDWR);
    int render = open("/dev/dri/renderD128", O_RDWR);
    MUST("open_dri", card >= 0 && render >= 0);

    char name[32] = {0}, date[32] = {0}, desc[64] = {0};
    struct drm_version ver = { .name_len = 31, .name = name, .date_len = 31, .date = date, .desc_len = 63, .desc = desc };
    MUST("drm_version", ioctl(card, DRM_IOCTL_VERSION, &ver) == 0 && strcmp(name, "hypercage_drm") == 0);

    struct drm_get_cap cap = { .capability = 5 /* DRM_CAP_PRIME */ };
    MUST("drm_cap_prime", ioctl(card, DRM_IOCTL_GET_CAP, &cap) == 0 && cap.value == 3);

    struct drm_mode_create_dumb dumb = { .height = 720, .width = 1280, .bpp = 32 };
    MUST("create_dumb", ioctl(card, DRM_IOCTL_MODE_CREATE_DUMB, &dumb) == 0 && dumb.handle > 0 && dumb.size == 1280ULL * 720 * 4);

    struct drm_mode_map_dumb md = { .handle = dumb.handle };
    MUST("map_dumb", ioctl(card, DRM_IOCTL_MODE_MAP_DUMB, &md) == 0 && md.offset >= 0x10000000ULL);

    // Export GEM handle -> sealed SVDMABF1 memfd
    struct drm_prime_handle exp = { .handle = dumb.handle, .flags = O_CLOEXEC, .fd = -1 };
    MUST("prime_export", ioctl(card, DRM_IOCTL_PRIME_HANDLE_TO_FD, &exp) == 0 && exp.fd >= 0);
    int seals = fcntl(exp.fd, F_GET_SEALS);
    MUST("prime_seals", (seals & 0x0F) == 0x0F);
    char magic[8] = {0};
    MUST("prime_magic", pread(exp.fd, magic, 8, 0) == 8 && memcmp(magic, "SVDMABF1", 8) == 0);

    // Unsealed memfd MUST be rejected with EPERM
    int bad_mfd = memfd_create("unsealed", MFD_ALLOW_SEALING);
    MUST("bad_mfd", bad_mfd >= 0);
    char hdr[64] = {0};
    MUST("copy_hdr", pread(exp.fd, hdr, sizeof(hdr), 0) == (ssize_t)sizeof(hdr) && write(bad_mfd, hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr));
    struct drm_prime_handle bad_imp = { .fd = bad_mfd };
    MUST("reject_unsealed", ioctl(render, DRM_IOCTL_PRIME_FD_TO_HANDLE, &bad_imp) == -1 && errno == EPERM);
    close(bad_mfd);

    // Sealed memfd imports cleanly into renderD128 and registers over WC_HL_PRIME!
    struct drm_prime_handle imp = { .fd = exp.fd };
    MUST("prime_import", ioctl(render, DRM_IOCTL_PRIME_FD_TO_HANDLE, &imp) == 0 && imp.handle > 0);
    struct drm_gem_close cl1 = { .handle = imp.handle };
    struct drm_gem_close cl2 = { .handle = dumb.handle };
    MUST("gem_close", ioctl(render, DRM_IOCTL_GEM_CLOSE, &cl1) == 0 && ioctl(card, DRM_IOCTL_GEM_CLOSE, &cl2) == 0);
    close(exp.fd); close(render); close(card);

    // Part B: Cross-process HL_CONTAINER_SOCKET /proc/2/* queries
    DIR *dp = opendir("/proc");
    MUST("opendir_proc", dp != NULL);
    int saw_pid2 = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, "2") == 0) saw_pid2 = 1;
    }
    closedir(dp);
    MUST("proc_lists_vpid2", saw_pid2 == 1);

    int cfd = open("/proc/2/comm", O_RDONLY);
    char cbuf[64] = {0};
    MUST("proc2_comm", cfd >= 0 && read(cfd, cbuf, sizeof(cbuf) - 1) > 0 && strstr(cbuf, "dbus-daemon") != NULL);
    close(cfd);

    char linkbuf[128] = {0};
    ssize_t ln = readlink("/proc/2/exe", linkbuf, sizeof(linkbuf) - 1);
    MUST("proc2_exe", ln > 0 && strcmp(linkbuf, "/usr/bin/dbus-daemon") == 0);

    printf("M5D-DRM-PRIME-MEMFD-AND-PROC-BRIDGE-ALL-OK\n");
    return 0;
}
"#;
    let src = tmp_dir.join("m5d_drm_proc.c");
    let bin = tmp_dir.join("m5d_drm_proc");
    std::fs::write(&src, c_code).expect("write C source");
    let status = std::process::Command::new("gcc")
        .args(["-O2", src.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .status()
        .expect("run gcc");
    assert!(status.success(), "gcc failed");

    let elf = std::fs::read(&bin).expect("read guest bin");
    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 128 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.allow_drm_virtual = true;
    cfg.wc_hl_prime_socket = Some(prime_sock.clone());
    cfg.container_socket = Some(mgr_sock.clone());
    cfg.timeout = Some(Duration::from_secs(15));

    let argv = vec![bin.to_string_lossy().into_owned()];
    let envp: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
    let report = run_elf_live(&elf, &argv, &envp, &cfg).expect("run m5d_drm_proc in KVM");

    stop_all.store(true, Ordering::Release);
    let _ = prime_srv.join();
    let _ = mgr_srv.join();
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_file(&prime_sock);
    let _ = std::fs::remove_file(&mgr_sock);
    let _ = std::fs::remove_dir(&tmp_dir);

    let stdout = String::from_utf8_lossy(&report.captured_stdout);
    let stderr = String::from_utf8_lossy(&report.captured_stderr);
    assert_eq!(
        report.exit_code, 0,
        "m5d_drm_proc failed (rc={}): stdout=[{stdout}] stderr=[{stderr}]",
        report.exit_code
    );
    assert!(stdout.contains("M5D-DRM-PRIME-MEMFD-AND-PROC-BRIDGE-ALL-OK"));
    assert_eq!(
        prime_regs.load(Ordering::Acquire),
        1,
        "expected exactly 1 validated WC_HL_PRIME registration"
    );
}
