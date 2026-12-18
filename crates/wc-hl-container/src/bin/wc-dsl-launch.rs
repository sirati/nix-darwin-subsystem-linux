#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

//! Native multi-call launcher for Darwin Subsystem for Linux CLI entry points.
//!
//! Replaces the multi-hop Bash + Perl wrapper chain for:
//! - `darwin-subsystem-linux-bash`
//! - `darwin-subsystem-linux-htop`
//! - `darwin-subsystem-linux-btop`
//! - `darwin-subsystem-linux-desktop --cmd <program> [args...]`
//! - `darwin-subsystem-linux-kwin --cmd <program> [args...]`
//! - `wc-hl-host-runner <session> <program> [args...]`
//! - `wc-dsl-launch [--config <path>] [--session <dir>] [--cmd | --] <program> [args...]`
//!
//! When invoked as `darwin-subsystem-linux-desktop` or `darwin-subsystem-linux-kwin`
//! without `--cmd`, execs the full desktop session starter directly.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

const DEFAULT_RESOLV_CONF: &str = "nameserver 1.1.1.1\nnameserver 8.8.8.8\n";
const RESOLV_SOURCES: &[&str] = &["/private/var/run/resolv.conf", "/etc/resolv.conf"];
const STORE_PREFIX: &str = "/nix/store/";

const UNSET_ENV_VARS: &[&str] = &[
    "DYLD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "VK_DRIVER_FILES",
    "VK_ICD_FILENAMES",
    "MESA_LOADER_DRIVER_OVERRIDE",
    "GALLIUM_DRIVER",
    "LIBGL_DRIVERS_PATH",
    "__EGL_VENDOR_LIBRARY_FILENAMES",
    "LIBVA_DRIVER_NAME",
    "LIBVA_DRIVERS_PATH",
    "LD_LIBRARY_PATH",
];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
struct LaunchConfig {
    hl_bin: PathBuf,
    sysroot: PathBuf,
    trampoline_bin: PathBuf,
    linux_bash: PathBuf,
    linux_htop: PathBuf,
    linux_btop: PathBuf,
    guest_coreutils_env: PathBuf,
    guest_path: String,
    plasma_data_dirs: String,
    plasma_config_dirs: String,
    plasma_plugin_paths: String,
    plasma_qml_paths: String,
    plasma_icon_dirs: String,
    xkb_config_root: String,
    spa_plugin_dir: String,
    pipewire_module_dir: String,
    native_terminfo_dir: String,
    desktop_session: Option<PathBuf>,
}

impl LaunchConfig {
    fn parse(content: &str) -> Result<Self, String> {
        let mut hl_bin = None;
        let mut sysroot = None;
        let mut trampoline_bin = None;
        let mut linux_bash = None;
        let mut linux_htop = None;
        let mut linux_btop = None;
        let mut guest_coreutils_env = None;
        let mut guest_path = None;
        let mut plasma_data_dirs = String::new();
        let mut plasma_config_dirs = String::new();
        let mut plasma_plugin_paths = String::new();
        let mut plasma_qml_paths = String::new();
        let mut plasma_icon_dirs = String::new();
        let mut xkb_config_root = String::new();
        let mut spa_plugin_dir = String::new();
        let mut pipewire_module_dir = String::new();
        let mut native_terminfo_dir = String::new();
        let mut desktop_session = None;

        for (line_idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                return Err(format!(
                    "host-runner.conf:{}: expected KEY=VALUE",
                    line_idx + 1
                ));
            };
            let key = key.trim();
            let val = val.trim();
            match key {
                "hl_bin" => hl_bin = Some(PathBuf::from(val)),
                "sysroot" => sysroot = Some(PathBuf::from(val)),
                "trampoline_bin" => trampoline_bin = Some(PathBuf::from(val)),
                "linux_bash" => linux_bash = Some(PathBuf::from(val)),
                "linux_htop" => linux_htop = Some(PathBuf::from(val)),
                "linux_btop" => linux_btop = Some(PathBuf::from(val)),
                "guest_coreutils_env" => guest_coreutils_env = Some(PathBuf::from(val)),
                "guest_path" => guest_path = Some(val.to_owned()),
                "plasma_data_dirs" => plasma_data_dirs = val.to_owned(),
                "plasma_config_dirs" => plasma_config_dirs = val.to_owned(),
                "plasma_plugin_paths" => plasma_plugin_paths = val.to_owned(),
                "plasma_qml_paths" => plasma_qml_paths = val.to_owned(),
                "plasma_icon_dirs" => plasma_icon_dirs = val.to_owned(),
                "xkb_config_root" => xkb_config_root = val.to_owned(),
                "spa_plugin_dir" => spa_plugin_dir = val.to_owned(),
                "pipewire_module_dir" => pipewire_module_dir = val.to_owned(),
                "native_terminfo_dir" => native_terminfo_dir = val.to_owned(),
                "desktop_session" if !val.is_empty() => desktop_session = Some(PathBuf::from(val)),
                "desktop_session" => desktop_session = None,
                _ => {}
            }
        }

        let req_path = |opt: Option<PathBuf>, name: &str| -> Result<PathBuf, String> {
            match opt {
                Some(p) if !p.as_os_str().is_empty() => Ok(p),
                _ => Err(format!("host-runner.conf: missing required key '{name}'")),
            }
        };
        let req_str = |opt: Option<String>, name: &str| -> Result<String, String> {
            match opt {
                Some(s) if !s.is_empty() => Ok(s),
                _ => Err(format!("host-runner.conf: missing required key '{name}'")),
            }
        };

        Ok(Self {
            hl_bin: req_path(hl_bin, "hl_bin")?,
            sysroot: req_path(sysroot, "sysroot")?,
            trampoline_bin: req_path(trampoline_bin, "trampoline_bin")?,
            linux_bash: req_path(linux_bash, "linux_bash")?,
            linux_htop: req_path(linux_htop, "linux_htop")?,
            linux_btop: req_path(linux_btop, "linux_btop")?,
            guest_coreutils_env: req_path(guest_coreutils_env, "guest_coreutils_env")?,
            guest_path: req_str(guest_path, "guest_path")?,
            plasma_data_dirs,
            plasma_config_dirs,
            plasma_plugin_paths,
            plasma_qml_paths,
            plasma_icon_dirs,
            xkb_config_root,
            spa_plugin_dir,
            pipewire_module_dir,
            native_terminfo_dir,
            desktop_session,
        })
    }

    fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
        Self::parse(&raw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LaunchTarget {
    Bash(Vec<OsString>),
    Htop(Vec<OsString>),
    Btop(Vec<OsString>),
    Command(Vec<OsString>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DispatchAction {
    DesktopSession {
        config_override: Option<PathBuf>,
        args: Vec<OsString>,
    },
    LaunchHost {
        config_override: Option<PathBuf>,
        session_override: Option<PathBuf>,
        target: LaunchTarget,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UserIdentity {
    uid: u32,
    gid: u32,
    user: String,
    group: String,
    home: PathBuf,
}

fn default_config_path(canonical_exe: &Path) -> Option<PathBuf> {
    Some(
        canonical_exe
            .parent()?
            .parent()?
            .join("share/darwin-subsystem-linux/host-runner.conf"),
    )
}

fn default_desktop_session_path(canonical_exe: &Path) -> Option<PathBuf> {
    Some(
        canonical_exe
            .parent()?
            .parent()?
            .join("libexec/darwin-subsystem-linux-desktop-session"),
    )
}

fn parse_invocation(argv0: &OsStr, args: &[OsString]) -> Result<DispatchAction, (u8, String)> {
    let prog = Path::new(argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wc-dsl-launch");

    match prog {
        "darwin-subsystem-linux-bash" => Ok(DispatchAction::LaunchHost {
            config_override: None,
            session_override: None,
            target: LaunchTarget::Bash(args.to_vec()),
        }),
        "darwin-subsystem-linux-htop" => Ok(DispatchAction::LaunchHost {
            config_override: None,
            session_override: None,
            target: LaunchTarget::Htop(args.to_vec()),
        }),
        "darwin-subsystem-linux-btop" => Ok(DispatchAction::LaunchHost {
            config_override: None,
            session_override: None,
            target: LaunchTarget::Btop(args.to_vec()),
        }),
        "darwin-subsystem-linux-desktop" | "darwin-subsystem-linux-kwin" => {
            if args.first().is_some_and(|a| a == "--cmd") {
                if args.len() < 2 {
                    return Err((
                        2,
                        "Usage: darwin-subsystem-linux-desktop --cmd <program> [args...]".into(),
                    ));
                }
                Ok(DispatchAction::LaunchHost {
                    config_override: None,
                    session_override: None,
                    target: LaunchTarget::Command(args[1..].to_vec()),
                })
            } else {
                Ok(DispatchAction::DesktopSession {
                    config_override: None,
                    args: args.to_vec(),
                })
            }
        }
        "wc-hl-host-runner" => {
            let mut idx = 0usize;
            let mut config_override = None;
            if let Some(arg) = args.get(idx) {
                if arg == "--config" {
                    let Some(val) = args.get(idx + 1) else {
                        return Err((
                            2,
                            "Usage: wc-hl-host-runner [--config <path>] <session> <program> [args...]"
                                .into(),
                        ));
                    };
                    config_override = Some(PathBuf::from(val));
                    idx += 2;
                } else if let Some(rest) = arg.as_bytes().strip_prefix(b"--config=") {
                    config_override = Some(PathBuf::from(OsStr::from_bytes(rest)));
                    idx += 1;
                }
            }
            let Some(session_arg) = args.get(idx) else {
                return Err((
                    2,
                    "Usage: wc-hl-host-runner [--config <path>] <session> <program> [args...]"
                        .into(),
                ));
            };
            let cmd_args = &args[idx + 1..];
            if cmd_args.is_empty() {
                return Err((
                    2,
                    "Usage: wc-hl-host-runner [--config <path>] <session> <program> [args...]"
                        .into(),
                ));
            }
            Ok(DispatchAction::LaunchHost {
                config_override,
                session_override: Some(PathBuf::from(session_arg)),
                target: LaunchTarget::Command(cmd_args.to_vec()),
            })
        }
        _ => {
            let mut idx = 0usize;
            let mut config_override = None;
            let mut session_override = None;
            while let Some(arg) = args.get(idx) {
                if arg == "--config" {
                    let Some(val) = args.get(idx + 1) else {
                        return Err((2, "wc-dsl-launch: --config requires a value".into()));
                    };
                    config_override = Some(PathBuf::from(val));
                    idx += 2;
                } else if let Some(rest) = arg.as_bytes().strip_prefix(b"--config=") {
                    config_override = Some(PathBuf::from(OsStr::from_bytes(rest)));
                    idx += 1;
                } else if arg == "--session" {
                    let Some(val) = args.get(idx + 1) else {
                        return Err((2, "wc-dsl-launch: --session requires a value".into()));
                    };
                    session_override = Some(PathBuf::from(val));
                    idx += 2;
                } else if let Some(rest) = arg.as_bytes().strip_prefix(b"--session=") {
                    session_override = Some(PathBuf::from(OsStr::from_bytes(rest)));
                    idx += 1;
                } else if arg == "--" || arg == "--cmd" {
                    idx += 1;
                    break;
                } else {
                    break;
                }
            }
            let cmd_args = &args[idx..];
            if cmd_args.is_empty() {
                return Err((
                    2,
                    "Usage: wc-dsl-launch [--config <path>] [--session <dir>] [--cmd | --] <program> [args...]".into(),
                ));
            }
            Ok(DispatchAction::LaunchHost {
                config_override,
                session_override,
                target: LaunchTarget::Command(cmd_args.to_vec()),
            })
        }
    }
}

fn lookup_passwd(uid: u32) -> Option<(String, PathBuf)> {
    let mut buf_len: usize = 1024;
    loop {
        let mut buf = vec![0u8; buf_len];
        // SAFETY: `libc::passwd` is a plain C struct; all-zero initialization is valid
        // before passing to `getpwuid_r`.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `pwd`, `buf` (with length `buf_len`), and `result` are valid writable
        // buffers for the duration of the `getpwuid_r` call.
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf_len < 1024 * 1024 {
            buf_len *= 2;
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        let name = if pwd.pw_name.is_null() {
            uid.to_string()
        } else {
            // SAFETY: `getpwuid_r` succeeded with non-null `result` and `pw_name` points
            // to a NUL-terminated string inside `buf`, which is still live.
            unsafe { CStr::from_ptr(pwd.pw_name) }
                .to_string_lossy()
                .into_owned()
        };
        let home = if pwd.pw_dir.is_null() {
            PathBuf::from("/")
        } else {
            // SAFETY: `pw_dir` points to a NUL-terminated path string inside `buf`.
            let bytes = unsafe { CStr::from_ptr(pwd.pw_dir) }.to_bytes();
            PathBuf::from(OsStr::from_bytes(bytes))
        };
        return Some((name, home));
    }
}

fn lookup_group(gid: u32) -> Option<String> {
    let mut buf_len: usize = 1024;
    loop {
        let mut buf = vec![0u8; buf_len];
        // SAFETY: `libc::group` is a plain C struct; all-zero initialization is valid
        // before passing to `getgrgid_r`.
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        // SAFETY: `grp`, `buf` (with length `buf_len`), and `result` are valid writable
        // buffers for the duration of the `getgrgid_r` call.
        let rc = unsafe {
            libc::getgrgid_r(
                gid as libc::gid_t,
                &mut grp,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf_len < 1024 * 1024 {
            buf_len *= 2;
            continue;
        }
        if rc != 0 || result.is_null() || grp.gr_name.is_null() {
            return None;
        }
        // SAFETY: `getgrgid_r` succeeded with non-null `result` and `gr_name` points
        // to a NUL-terminated string inside `buf`, which is still live.
        let name = unsafe { CStr::from_ptr(grp.gr_name) }
            .to_string_lossy()
            .into_owned();
        return Some(name);
    }
}

fn current_user_identity(env_user: Option<String>, env_home: Option<OsString>) -> UserIdentity {
    // SAFETY: `geteuid` and `getegid` are thread-safe, always succeed, and take no pointers.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: `getegid` is thread-safe, always succeeds, and takes no pointers.
    let gid = unsafe { libc::getegid() };
    let pw = lookup_passwd(uid);

    let user = env_user
        .filter(|s| !s.is_empty())
        .or_else(|| pw.as_ref().map(|(name, _)| name.clone()))
        .unwrap_or_else(|| uid.to_string());
    let group = lookup_group(gid).unwrap_or_else(|| user.clone());
    let home = env_home
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .or_else(|| pw.map(|(_, dir)| dir))
        .unwrap_or_else(|| PathBuf::from("/"));

    UserIdentity {
        uid,
        gid,
        user,
        group,
        home,
    }
}

fn default_session_dir(home: &Path, uid: u32) -> PathBuf {
    home.join("Library/Caches/waycompose")
        .join(format!("session-{uid}"))
}

fn ensure_session_dirs(session: &Path, uid: u32) -> io::Result<()> {
    if !session.exists() {
        fs::create_dir_all(session)?;
        let _ = fs::set_permissions(session, fs::Permissions::from_mode(0o700));
    }
    let meta = fs::metadata(session)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("session path '{}' is not a directory", session.display()),
        ));
    }
    if meta.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "session directory '{}' is not owned by uid {uid}",
                session.display()
            ),
        ));
    }

    let user_run = format!("run/user/{uid}");
    for sub in [
        "shm",
        user_run.as_str(),
        "run/systemd/system",
        "run/opengl-driver",
        "run/current-system",
    ] {
        let dir = session.join(sub);
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
        }
    }
    Ok(())
}

fn atomic_write_file(dest: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let parent = dest.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no parent directory for '{}'", dest.display()),
        )
    })?;
    let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        file.write_all(contents)?;
        file.flush()?;
        drop(file);
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        fs::rename(&tmp, dest)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn ensure_passwd_group(session: &Path, id: &UserIdentity) -> io::Result<()> {
    let sig_path = session.join(".id.sig");
    let passwd_path = session.join("passwd");
    let group_path = session.join("group");
    let home_str = id.home.to_string_lossy();
    let expected_sig = format!("{}:{}:{}:{home_str}", id.user, id.uid, id.gid);

    if passwd_path.is_file()
        && group_path.is_file()
        && fs::read_to_string(&sig_path)
            .map(|s| s.trim_end_matches(['\r', '\n']) == expected_sig)
            .unwrap_or(false)
    {
        return Ok(());
    }

    let passwd_content = format!(
        "root:x:0:0:root:/var/root:/bin/sh\n{user}:x:{uid}:{gid}:{user}:{home_str}:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n",
        user = id.user,
        uid = id.uid,
        gid = id.gid,
    );
    let group_content = format!(
        "root:x:0:\n{group}:x:{gid}:{user}\nnogroup:x:65534:\n",
        group = id.group,
        gid = id.gid,
        user = id.user,
    );
    let sig_content = format!("{expected_sig}\n");

    atomic_write_file(&passwd_path, passwd_content.as_bytes(), 0o644)?;
    atomic_write_file(&group_path, group_content.as_bytes(), 0o644)?;
    atomic_write_file(&sig_path, sig_content.as_bytes(), 0o644)?;
    Ok(())
}

fn filter_resolv_conf(raw: &str) -> String {
    let mut out = String::new();
    let mut has_nameserver = false;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        if parts.next().is_none() {
            continue;
        }
        if matches!(keyword, "nameserver" | "search" | "domain" | "options") {
            if keyword == "nameserver" {
                has_nameserver = true;
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    if has_nameserver {
        out
    } else {
        DEFAULT_RESOLV_CONF.to_owned()
    }
}

fn ensure_resolv_conf(session: &Path, sources: &[&Path]) -> io::Result<()> {
    let dest = session.join("resolv.conf");
    let active_src = sources.iter().copied().find(|p| File::open(p).is_ok());

    let needs_write = match fs::metadata(&dest) {
        Ok(dst_meta) if dst_meta.is_file() && dst_meta.len() > 0 => match active_src {
            Some(src) => match (
                fs::metadata(src).and_then(|m| m.modified()),
                dst_meta.modified(),
            ) {
                (Ok(src_mtime), Ok(dst_mtime)) => src_mtime > dst_mtime,
                _ => false,
            },
            None => false,
        },
        _ => true,
    };

    if !needs_write {
        return Ok(());
    }

    let content = match active_src.and_then(|src| fs::read_to_string(src).ok()) {
        Some(raw) => filter_resolv_conf(&raw),
        None => DEFAULT_RESOLV_CONF.to_owned(),
    };
    atomic_write_file(&dest, content.as_bytes(), 0o644)
}

fn host_cpu_count() -> usize {
    // SAFETY: `sysconf(_SC_NPROCESSORS_ONLN)` is a standard read-only POSIX query.
    let raw = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if raw <= 0 {
        4
    } else {
        (raw as usize).clamp(1, 64)
    }
}

fn ensure_sys_cpu(sys_cpu: &Path, raw_ncpu: usize) -> io::Result<()> {
    if sys_cpu.join(".ncpu").is_file()
        && sys_cpu.join("possible").is_file()
        && sys_cpu.join("cpu0/online").is_file()
    {
        return Ok(());
    }

    let ncpu = raw_ncpu.clamp(1, 64);
    let parent = sys_cpu.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no parent directory for '{}'", sys_cpu.display()),
        )
    })?;
    let name = sys_cpu
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sys-cpu");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!("{name}.tmp.{}.{seq}", std::process::id()));

    let build_res = (|| -> io::Result<()> {
        fs::create_dir_all(&tmp)?;
        let range = if ncpu > 1 {
            format!("0-{}", ncpu - 1)
        } else {
            "0".to_owned()
        };
        let range_line = format!("{range}\n");
        fs::write(tmp.join("present"), &range_line)?;
        fs::write(tmp.join("online"), &range_line)?;
        fs::write(tmp.join("possible"), &range_line)?;

        for i in 0..ncpu {
            let cpu_dir = tmp.join(format!("cpu{i}"));
            let topo_dir = cpu_dir.join("topology");
            let regs_dir = cpu_dir.join("regs/identification");
            fs::create_dir_all(&topo_dir)?;
            fs::create_dir_all(&regs_dir)?;

            fs::write(cpu_dir.join("online"), "1\n")?;
            fs::write(topo_dir.join("physical_package_id"), "0\n")?;
            fs::write(topo_dir.join("core_id"), format!("{i}\n"))?;
            fs::write(topo_dir.join("thread_siblings_list"), format!("{i}\n"))?;
            fs::write(topo_dir.join("core_siblings_list"), &range_line)?;
            let siblings = if i < 32 {
                format!("{:x}\n", 1u64 << i)
            } else {
                format!("{:x},{:08x}\n", 1u64 << (i - 32), 0u32)
            };
            fs::write(topo_dir.join("thread_siblings"), siblings)?;
            fs::write(regs_dir.join("midr_el1"), "0x00000000610f0000\n")?;
        }

        fs::write(tmp.join(".ncpu"), format!("{ncpu}\n"))?;
        Ok(())
    })();

    if let Err(err) = build_res {
        let _ = fs::remove_dir_all(&tmp);
        return Err(err);
    }

    if sys_cpu.is_dir() {
        let old = parent.join(format!("{name}.old.{}.{seq}", std::process::id()));
        let _ = fs::rename(sys_cpu, &old);
        if fs::rename(&tmp, sys_cpu).is_err() {
            let _ = fs::remove_dir_all(&tmp);
        }
        let _ = fs::remove_dir_all(&old);
    } else if fs::rename(&tmp, sys_cpu).is_err() {
        let _ = fs::remove_dir_all(&tmp);
    }

    Ok(())
}

/// Non-blocking Unix domain stream socket liveness probe (< 0.05 ms).
///
/// Returns `true` only if `path` is a socket and a listener accepts a non-blocking
/// `connect()` (or reports `EINPROGRESS`/`EAGAIN`/`EWOULDBLOCK`). Stale dead socket
/// inodes return `ECONNREFUSED` and evaluate to `false`.
fn is_live_unix_socket(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.file_type().is_socket() {
        return false;
    }

    let bytes = path.as_os_str().as_bytes();
    // SAFETY: `libc::sockaddr_un` is a plain C struct; zero-initialization sets all
    // padding and trailing NUL bytes cleanly.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
        return false;
    }

    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = src as libc::c_char;
    }

    let sun_path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);
    let addr_len_usize = sun_path_offset + bytes.len() + 1;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        addr.sun_len = addr_len_usize as u8;
    }
    let addr_len = addr_len_usize as libc::socklen_t;

    // SAFETY: Creating a local AF_UNIX SOCK_STREAM socket with valid constants.
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw_fd < 0 {
        return false;
    }
    // SAFETY: `raw_fd >= 0` was freshly returned by `libc::socket` and is exclusively owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // SAFETY: `fd` is a valid open socket descriptor owned by this scope.
    unsafe {
        let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL, 0);
        if flags >= 0 {
            let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    // SAFETY: `fd` is a valid non-blocking AF_UNIX socket and `addr` is a properly
    // initialized `sockaddr_un` of length `addr_len`.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    if rc == 0 {
        return true;
    }

    io::Error::last_os_error()
        .raw_os_error()
        .is_some_and(|e| e == libc::EINPROGRESS || e == libc::EAGAIN || e == libc::EWOULDBLOCK)
}

fn probe_session_sockets<F>(session: &Path, uid: u32, env_get: F) -> Vec<(&'static str, OsString)>
where
    F: Fn(&str) -> Option<OsString>,
{
    let non_empty = |key: &str| -> Option<OsString> { env_get(key).filter(|v| !v.is_empty()) };
    let mut updates: Vec<(&'static str, OsString)> = Vec::new();

    if let Some(wd) = non_empty("WAYLAND_DISPLAY") {
        let wd_bytes = wd.as_bytes();
        if !wd_bytes.starts_with(b"/")
            && !is_live_unix_socket(&session.join(Path::new(&wd)))
            && (is_live_unix_socket(&session.join("wayland-0")) || wd_bytes == b"kwin-0")
        {
            updates.push(("WAYLAND_DISPLAY", OsString::from("wayland-0")));
        }
    } else if is_live_unix_socket(&session.join("kwin-0")) {
        updates.push(("WAYLAND_DISPLAY", OsString::from("kwin-0")));
    } else if is_live_unix_socket(&session.join("wayland-0")) {
        updates.push(("WAYLAND_DISPLAY", OsString::from("wayland-0")));
    }

    if non_empty("DBUS_SESSION_BUS_ADDRESS").is_none() && is_live_unix_socket(&session.join("bus"))
    {
        updates.push((
            "DBUS_SESSION_BUS_ADDRESS",
            OsString::from(format!("unix:path=/run/user/{uid}/bus")),
        ));
    }

    let prime_path = session.join("wayland-0.prime");
    if non_empty("WC_HL_PRIME").is_none() && is_live_unix_socket(&prime_path) {
        updates.push(("WC_HL_PRIME", prime_path.into_os_string()));
    }

    let relay_path = session.join("sv-gpu.relay");
    if non_empty("WC_HL_RELAY").is_none() && is_live_unix_socket(&relay_path) {
        updates.push(("WC_HL_RELAY", relay_path.into_os_string()));
    }

    if non_empty("SV_SOCKET").is_none() && is_live_unix_socket(&session.join("sv-gpu")) {
        updates.push((
            "SV_SOCKET",
            OsString::from(format!("/run/user/{uid}/sv-gpu")),
        ));
    }

    if non_empty("SV_BELL").is_none() && is_live_unix_socket(&session.join("sv-gpu.bell")) {
        updates.push((
            "SV_BELL",
            OsString::from(format!("/run/user/{uid}/sv-gpu.bell")),
        ));
    }

    updates
}

fn map_guest_cwd(cwd: &Path, home: &Path, session: &Path) -> PathBuf {
    let mapped = if cwd == Path::new("/private/tmp") {
        PathBuf::from("/tmp")
    } else if let Ok(rel) = cwd.strip_prefix("/private/tmp") {
        Path::new("/tmp").join(rel)
    } else {
        cwd.to_path_buf()
    };

    let allowed = mapped == Path::new("/")
        || mapped.starts_with(home)
        || mapped.starts_with("/Users")
        || mapped.starts_with("/Applications")
        || mapped.starts_with("/Volumes")
        || mapped.starts_with("/tmp")
        || mapped.starts_with("/nix/store")
        || mapped.starts_with(session);

    if allowed { mapped } else { home.to_path_buf() }
}

fn join_bind(host: &Path, guest: &str, ro: bool) -> OsString {
    let mut spec = OsString::from(host.as_os_str());
    spec.push(":");
    spec.push(guest);
    if ro {
        spec.push(":ro");
    }
    spec
}

fn build_binds(sysroot: &Path, session: &Path, home: &Path, uid: u32) -> Vec<OsString> {
    let guest_runtime = format!("/run/user/{uid}");
    let mut binds = vec![
        join_bind(&session.join("run"), "/run", false),
        join_bind(session, &guest_runtime, false),
        join_bind(&session.join("shm"), "/dev/shm", false),
        OsString::from("/tmp:/tmp"),
        OsString::from("/tmp:/var/tmp"),
        join_bind(&sysroot.join("dev/dri"), "/dev/dri", true),
        join_bind(&sysroot.join("sys"), "/sys", true),
        join_bind(&session.join("sys-cpu"), "/sys/devices/system/cpu", true),
        join_bind(
            &sysroot.join("run/opengl-driver"),
            "/run/opengl-driver",
            true,
        ),
        join_bind(&sysroot.join("etc"), "/etc", true),
        join_bind(&session.join("passwd"), "/etc/passwd", true),
        join_bind(&session.join("group"), "/etc/group", true),
        join_bind(&session.join("resolv.conf"), "/etc/resolv.conf", true),
        join_bind(&sysroot.join("usr"), "/usr", true),
        join_bind(&sysroot.join("bin"), "/bin", true),
        OsString::from("/nix/store:/nix/store:ro"),
    ];

    for (host, ro) in [
        ("/etc/profiles", true),
        ("/etc/static", true),
        ("/run/current-system", true),
        ("/Users", false),
        ("/Applications", true),
        ("/Volumes", false),
    ] {
        let p = Path::new(host);
        if p.is_dir() {
            binds.push(join_bind(p, host, ro));
        }
    }

    if home.is_dir() && !home.starts_with("/Users") && !home.starts_with("/tmp") {
        let mut spec = OsString::from(home.as_os_str());
        spec.push(":");
        spec.push(home.as_os_str());
        binds.push(spec);
    }

    binds
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path string and `X_OK` is a valid access mode.
    unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
}

fn resolve_guest_command(
    target: &LaunchTarget,
    cfg: &LaunchConfig,
    home: &Path,
    store_prefix: &str,
) -> Result<Vec<OsString>, String> {
    match target {
        LaunchTarget::Bash(args) => {
            let mut out = vec![cfg.linux_bash.as_os_str().to_os_string()];
            if args.is_empty() {
                let bashrc = home.join(".bashrc");
                if bashrc.is_file() {
                    out.push(OsString::from("--rcfile"));
                    out.push(bashrc.into_os_string());
                }
                out.push(OsString::from("-i"));
            } else {
                out.extend(args.iter().cloned());
            }
            Ok(out)
        }
        LaunchTarget::Htop(args) => {
            let mut out = vec![cfg.linux_htop.as_os_str().to_os_string()];
            out.extend(args.iter().cloned());
            Ok(out)
        }
        LaunchTarget::Btop(args) => {
            let mut out = vec![cfg.linux_btop.as_os_str().to_os_string()];
            out.extend(args.iter().cloned());
            Ok(out)
        }
        LaunchTarget::Command(args) => {
            let Some(first) = args.first() else {
                return Err("missing command to execute".into());
            };
            let first_bytes = first.as_bytes();
            if first_bytes.starts_with(b"/") || first_bytes.contains(&b'=') {
                return Ok(args.clone());
            }

            if !first_bytes.contains(&b'/') {
                for dir in cfg.guest_path.split(':') {
                    if dir.starts_with(store_prefix) {
                        let candidate = Path::new(dir).join(first);
                        if is_executable_file(&candidate) {
                            let mut out = Vec::with_capacity(args.len());
                            out.push(candidate.into_os_string());
                            out.extend(args[1..].iter().cloned());
                            return Ok(out);
                        }
                    }
                }
            }

            let mut out = Vec::with_capacity(args.len() + 2);
            out.push(cfg.guest_coreutils_env.as_os_str().to_os_string());
            out.push(OsString::from("--"));
            out.extend(args.iter().cloned());
            Ok(out)
        }
    }
}

fn join_colon_paths(parts: &[&str]) -> String {
    parts
        .iter()
        .copied()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(":")
}

struct LaunchRequest<'a> {
    cfg: &'a LaunchConfig,
    id: &'a UserIdentity,
    session: &'a Path,
    cwd: &'a Path,
    target: &'a LaunchTarget,
    resolv_sources: &'a [&'a Path],
    ncpu: usize,
    store_prefix: &'a str,
}

fn prepare_host_command<F>(req: &LaunchRequest<'_>, env_get: F) -> Result<Command, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    ensure_session_dirs(req.session, req.id.uid)
        .map_err(|e| format!("failed to prepare session '{}': {e}", req.session.display()))?;
    ensure_passwd_group(req.session, req.id)
        .map_err(|e| format!("failed to generate passwd/group: {e}"))?;
    ensure_resolv_conf(req.session, req.resolv_sources)
        .map_err(|e| format!("failed to generate resolv.conf: {e}"))?;
    ensure_sys_cpu(&req.session.join("sys-cpu"), req.ncpu)
        .map_err(|e| format!("failed to generate sys-cpu topology: {e}"))?;

    let non_empty = |key: &str| -> Option<OsString> { env_get(key).filter(|v| !v.is_empty()) };

    let guest_runtime = format!("/run/user/{}", req.id.uid);
    let guest_cwd = map_guest_cwd(req.cwd, &req.id.home, req.session);
    let binds = build_binds(&req.cfg.sysroot, req.session, &req.id.home, req.id.uid);
    let guest_cmd = resolve_guest_command(req.target, req.cfg, &req.id.home, req.store_prefix)?;
    let socket_updates = probe_session_sockets(req.session, req.id.uid, &env_get);

    let host_path = non_empty("HL_HOST_PATH")
        .or_else(|| env_get("PATH"))
        .unwrap_or_default();

    let home_str = req.id.home.to_string_lossy();
    let xdg_config_home = non_empty("XDG_CONFIG_HOME")
        .unwrap_or_else(|| req.id.home.join(".config").into_os_string());
    let xdg_data_home = non_empty("XDG_DATA_HOME")
        .unwrap_or_else(|| req.id.home.join(".local/share").into_os_string());
    let xdg_state_home = non_empty("XDG_STATE_HOME")
        .unwrap_or_else(|| req.id.home.join(".local/state").into_os_string());
    let xdg_cache_home =
        non_empty("XDG_CACHE_HOME").unwrap_or_else(|| req.id.home.join(".cache").into_os_string());
    let home_data_dir = format!("{home_str}/.local/share");
    let home_icons_dir = format!("{home_str}/.local/share/icons");

    let xdg_data_dirs = join_colon_paths(&[
        home_data_dir.as_str(),
        req.cfg.plasma_data_dirs.as_str(),
        "/usr/share",
    ]);
    let xdg_config_dirs = join_colon_paths(&[req.cfg.plasma_config_dirs.as_str(), "/etc/xdg"]);
    let xcursor_path = join_colon_paths(&[
        home_icons_dir.as_str(),
        req.cfg.plasma_icon_dirs.as_str(),
        "/usr/share/icons",
    ]);
    let terminfo_dirs =
        join_colon_paths(&["/usr/share/terminfo", req.cfg.native_terminfo_dir.as_str()]);

    let xcursor_theme =
        non_empty("XCURSOR_THEME").unwrap_or_else(|| OsString::from("breeze_cursors"));
    let xcursor_size = non_empty("XCURSOR_SIZE").unwrap_or_else(|| OsString::from("24"));
    let term = non_empty("TERM").unwrap_or_else(|| OsString::from("xterm-256color"));

    let mut cmd = Command::new(&req.cfg.hl_bin);

    if let Some(timeout) = non_empty("HL_TIMEOUT") {
        cmd.arg("--timeout").arg(timeout);
    }

    cmd.args([
        "--audio-backend",
        "null",
        "--fs-mode=rooted",
        "--isolated",
        "--sysroot",
    ])
    .arg(&req.cfg.sysroot)
    .arg("--guest-home")
    .arg(&req.id.home)
    .arg("--guest-cwd")
    .arg(&guest_cwd);

    for bind in binds {
        cmd.arg("--bind").arg(bind);
    }
    cmd.args(guest_cmd);

    for key in UNSET_ENV_VARS {
        cmd.env_remove(key);
    }

    cmd.env("HOME", &req.id.home)
        .env("USER", &req.id.user)
        .env("LOGNAME", &req.id.user)
        .env("SHELL", "/bin/bash")
        .env("XDG_RUNTIME_DIR", &guest_runtime)
        .env("TMPDIR", "/tmp")
        .env("XDG_CONFIG_HOME", xdg_config_home)
        .env("XDG_DATA_HOME", xdg_data_home)
        .env("XDG_STATE_HOME", xdg_state_home)
        .env("XDG_CACHE_HOME", xdg_cache_home)
        .env("XDG_DATA_DIRS", xdg_data_dirs)
        .env("XDG_CONFIG_DIRS", xdg_config_dirs)
        .env("QT_PLUGIN_PATH", &req.cfg.plasma_plugin_paths)
        .env("QML_IMPORT_PATH", &req.cfg.plasma_qml_paths)
        .env("QML2_IMPORT_PATH", &req.cfg.plasma_qml_paths)
        .env("NIXPKGS_QT6_QML_IMPORT_PATH", &req.cfg.plasma_qml_paths)
        .env("XCURSOR_PATH", xcursor_path)
        .env("XCURSOR_THEME", xcursor_theme)
        .env("XCURSOR_SIZE", xcursor_size)
        .env("XKB_CONFIG_ROOT", &req.cfg.xkb_config_root)
        .env("SPA_PLUGIN_DIR", &req.cfg.spa_plugin_dir)
        .env("PIPEWIRE_MODULE_DIR", &req.cfg.pipewire_module_dir)
        .env("TERMINFO_DIRS", terminfo_dirs)
        .env("TERM", term)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .env("HL_BINFMT_MIRROR_ROOT", req.session.join("binfmt"))
        .env("HL_ELF_TRAMPOLINE", &req.cfg.trampoline_bin)
        .env("HL_HOST_PATH", host_path)
        .env("SV_DRM_NODE", "/dev/dri/renderD128")
        .env("PATH", &req.cfg.guest_path);

    for (key, val) in socket_updates {
        cmd.env(key, val);
    }

    Ok(cmd)
}

fn prepare_desktop_session_command(
    canonical_exe: &Path,
    config_override: Option<&Path>,
    args: &[OsString],
) -> Result<Command, String> {
    let cfg_path = config_override
        .map(Path::to_path_buf)
        .or_else(|| default_config_path(canonical_exe));
    let configured_session = cfg_path
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| LaunchConfig::load(p).ok())
        .and_then(|c| c.desktop_session);

    let session_bin = configured_session
        .or_else(|| default_desktop_session_path(canonical_exe))
        .ok_or_else(|| "unable to resolve desktop session launcher path".to_owned())?;

    let mut cmd = Command::new(session_bin);
    cmd.args(args);
    Ok(cmd)
}

fn run() -> Result<(), (u8, String)> {
    let mut raw_args = std::env::args_os();
    let argv0 = raw_args
        .next()
        .unwrap_or_else(|| OsString::from("wc-dsl-launch"));
    let args: Vec<OsString> = raw_args.collect();

    let action = parse_invocation(&argv0, &args)?;
    let exe_path = std::env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(|e| (1u8, format!("failed to resolve launcher binary path: {e}")))?;

    match action {
        DispatchAction::DesktopSession {
            config_override,
            args,
        } => {
            let mut cmd =
                prepare_desktop_session_command(&exe_path, config_override.as_deref(), &args)
                    .map_err(|e| (1u8, e))?;
            let err = cmd.exec();
            let code = if err.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            Err((code, format!("failed to exec desktop session: {err}")))
        }
        DispatchAction::LaunchHost {
            config_override,
            session_override,
            target,
        } => {
            let cfg_path = config_override
                .or_else(|| default_config_path(&exe_path))
                .ok_or_else(|| (1u8, "unable to locate host-runner.conf".to_owned()))?;
            let cfg = LaunchConfig::load(&cfg_path).map_err(|e| (1u8, e))?;

            let env_user = std::env::var("USER").ok();
            let env_home = std::env::var_os("HOME");
            let id = current_user_identity(env_user, env_home);
            let session = session_override.unwrap_or_else(|| default_session_dir(&id.home, id.uid));
            let cwd = std::env::current_dir().unwrap_or_else(|_| id.home.clone());
            let resolv_sources: Vec<&Path> = RESOLV_SOURCES.iter().map(Path::new).collect();

            let req = LaunchRequest {
                cfg: &cfg,
                id: &id,
                session: &session,
                cwd: &cwd,
                target: &target,
                resolv_sources: &resolv_sources,
                ncpu: host_cpu_count(),
                store_prefix: STORE_PREFIX,
            };
            let mut cmd =
                prepare_host_command(&req, |k| std::env::var_os(k)).map_err(|e| (1u8, e))?;
            let err = cmd.exec();
            let code = if err.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            Err((
                code,
                format!("failed to exec '{}': {err}", cfg.hl_bin.display()),
            ))
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicUsize;

    static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "wc-dsl-launch-{prefix}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_config_text(hl_bin: &Path, sysroot: &Path, store_bin: &Path) -> String {
        format!(
            "\
# host-runner.conf test fixture
hl_bin={}
sysroot={}
trampoline_bin=/nix/store/aaaa-tools/bin/wc-elf-trampoline
linux_bash=/nix/store/bbbb-bash/bin/bash
linux_htop=/nix/store/cccc-htop/bin/htop
linux_btop=/nix/store/dddd-btop/bin/btop
guest_coreutils_env=/nix/store/eeee-coreutils/bin/env
guest_path={}:/bin:/usr/bin
plasma_data_dirs=/nix/store/p1/share:/nix/store/p2/share
plasma_config_dirs=/nix/store/p1/etc/xdg
plasma_plugin_paths=/nix/store/p1/lib/qt-6/plugins
plasma_qml_paths=/nix/store/p1/lib/qt-6/qml
plasma_icon_dirs=/nix/store/p1/share/icons
xkb_config_root=/nix/store/xkb/share/X11/xkb
spa_plugin_dir=/nix/store/pw/lib/spa-0.2
pipewire_module_dir=/nix/store/pw/lib/pipewire-0.3
native_terminfo_dir=/nix/store/nc/share/terminfo
",
            hl_bin.display(),
            sysroot.display(),
            store_bin.display(),
        )
    }

    #[test]
    fn parses_valid_and_rejects_incomplete_config() {
        let raw = sample_config_text(
            Path::new("/nix/store/hl/bin/hl"),
            Path::new("/nix/store/sysroot"),
            Path::new("/nix/store/cli/bin"),
        );
        let cfg = LaunchConfig::parse(&raw).unwrap();
        assert_eq!(cfg.hl_bin, Path::new("/nix/store/hl/bin/hl"));
        assert_eq!(cfg.sysroot, Path::new("/nix/store/sysroot"));
        assert_eq!(
            cfg.trampoline_bin,
            Path::new("/nix/store/aaaa-tools/bin/wc-elf-trampoline")
        );
        assert_eq!(cfg.linux_bash, Path::new("/nix/store/bbbb-bash/bin/bash"));
        assert_eq!(cfg.linux_htop, Path::new("/nix/store/cccc-htop/bin/htop"));
        assert_eq!(cfg.linux_btop, Path::new("/nix/store/dddd-btop/bin/btop"));
        assert_eq!(
            cfg.guest_coreutils_env,
            Path::new("/nix/store/eeee-coreutils/bin/env")
        );
        assert_eq!(cfg.guest_path, "/nix/store/cli/bin:/bin:/usr/bin");
        assert_eq!(cfg.desktop_session, None);

        let err = LaunchConfig::parse("hl_bin=/bin/hl\n").unwrap_err();
        assert!(err.contains("sysroot"), "unexpected error: {err}");

        let bad_line = LaunchConfig::parse("not_a_key_value_line\n").unwrap_err();
        assert!(
            bad_line.contains("KEY=VALUE"),
            "unexpected error: {bad_line}"
        );
    }

    #[test]
    fn dispatches_multicall_argv0_entries() {
        let os = |s: &str| OsString::from(s);

        assert_eq!(
            parse_invocation(
                OsStr::new("/run/current-system/sw/bin/darwin-subsystem-linux-bash"),
                &[]
            ),
            Ok(DispatchAction::LaunchHost {
                config_override: None,
                session_override: None,
                target: LaunchTarget::Bash(vec![]),
            })
        );
        assert_eq!(
            parse_invocation(
                OsStr::new("darwin-subsystem-linux-htop"),
                &[os("-d"), os("5")]
            ),
            Ok(DispatchAction::LaunchHost {
                config_override: None,
                session_override: None,
                target: LaunchTarget::Htop(vec![os("-d"), os("5")]),
            })
        );
        assert_eq!(
            parse_invocation(
                OsStr::new("darwin-subsystem-linux-btop"),
                &[os("--utf-force")]
            ),
            Ok(DispatchAction::LaunchHost {
                config_override: None,
                session_override: None,
                target: LaunchTarget::Btop(vec![os("--utf-force")]),
            })
        );
        assert_eq!(
            parse_invocation(
                OsStr::new("darwin-subsystem-linux-desktop"),
                &[os("--cmd"), os("whoami")],
            ),
            Ok(DispatchAction::LaunchHost {
                config_override: None,
                session_override: None,
                target: LaunchTarget::Command(vec![os("whoami")]),
            })
        );
        assert_eq!(
            parse_invocation(
                OsStr::new("darwin-subsystem-linux-desktop"),
                &[os("--log-level=debug")],
            ),
            Ok(DispatchAction::DesktopSession {
                config_override: None,
                args: vec![os("--log-level=debug")],
            })
        );
        assert_eq!(
            parse_invocation(OsStr::new("darwin-subsystem-linux-kwin"), &[]),
            Ok(DispatchAction::DesktopSession {
                config_override: None,
                args: vec![],
            })
        );
        let (code, msg) =
            parse_invocation(OsStr::new("darwin-subsystem-linux-desktop"), &[os("--cmd")])
                .unwrap_err();
        assert_eq!(code, 2);
        assert!(msg.contains("--cmd"));

        assert_eq!(
            parse_invocation(
                OsStr::new("wc-hl-host-runner"),
                &[os("/tmp/sess"), os("uname"), os("-a")],
            ),
            Ok(DispatchAction::LaunchHost {
                config_override: None,
                session_override: Some(PathBuf::from("/tmp/sess")),
                target: LaunchTarget::Command(vec![os("uname"), os("-a")]),
            })
        );
        assert_eq!(
            parse_invocation(
                OsStr::new("wc-dsl-launch"),
                &[
                    os("--config"),
                    os("/etc/hr.conf"),
                    os("--session"),
                    os("/tmp/s"),
                    os("--"),
                    os("echo"),
                    os("hi"),
                ],
            ),
            Ok(DispatchAction::LaunchHost {
                config_override: Some(PathBuf::from("/etc/hr.conf")),
                session_override: Some(PathBuf::from("/tmp/s")),
                target: LaunchTarget::Command(vec![os("echo"), os("hi")]),
            })
        );
    }

    #[test]
    fn generates_and_caches_passwd_group_resolv_and_sys_cpu() {
        let dir = TempDir::new("cache");
        let session = dir.path().join("session");
        let id = UserIdentity {
            // SAFETY: `geteuid` is thread-safe and always succeeds.
            uid: unsafe { libc::geteuid() },
            // SAFETY: `getegid` is thread-safe and always succeeds.
            gid: unsafe { libc::getegid() },
            user: "neo".to_owned(),
            group: "staff".to_owned(),
            home: PathBuf::from("/Users/neo"),
        };

        ensure_session_dirs(&session, id.uid).unwrap();
        assert!(session.join("shm").is_dir());
        assert!(session.join(format!("run/user/{}", id.uid)).is_dir());

        // passwd & group generation + warm cache check.
        ensure_passwd_group(&session, &id).unwrap();
        let passwd = fs::read_to_string(session.join("passwd")).unwrap();
        let group = fs::read_to_string(session.join("group")).unwrap();
        assert!(passwd.contains(&format!(
            "neo:x:{}:{}:neo:/Users/neo:/bin/bash",
            id.uid, id.gid
        )));
        assert!(group.contains(&format!("staff:x:{}:neo", id.gid)));
        let passwd_ino = fs::metadata(session.join("passwd")).unwrap().ino();
        ensure_passwd_group(&session, &id).unwrap();
        assert_eq!(
            fs::metadata(session.join("passwd")).unwrap().ino(),
            passwd_ino,
            "warm cache should not rewrite passwd"
        );

        // resolv.conf parsing + fallback.
        let src_resolv = dir.path().join("host-resolv.conf");
        fs::write(
            &src_resolv,
            "# comment\nsearch lan.local\nnameserver 192.168.1.1\nignored foo\noptions edns0\n",
        )
        .unwrap();
        ensure_resolv_conf(&session, &[src_resolv.as_path()]).unwrap();
        let resolv = fs::read_to_string(session.join("resolv.conf")).unwrap();
        assert_eq!(
            resolv,
            "search lan.local\nnameserver 192.168.1.1\noptions edns0\n"
        );
        assert_eq!(
            filter_resolv_conf("# no nameserver here\nsearch foo\n"),
            DEFAULT_RESOLV_CONF
        );

        // sys-cpu generation for 6-core Apple Silicon + >32-core bitmask formatting.
        let sys_cpu_6 = session.join("sys-cpu");
        ensure_sys_cpu(&sys_cpu_6, 6).unwrap();
        assert_eq!(
            fs::read_to_string(sys_cpu_6.join("present")).unwrap(),
            "0-5\n"
        );
        assert_eq!(
            fs::read_to_string(sys_cpu_6.join("online")).unwrap(),
            "0-5\n"
        );
        assert_eq!(
            fs::read_to_string(sys_cpu_6.join("possible")).unwrap(),
            "0-5\n"
        );
        assert_eq!(fs::read_to_string(sys_cpu_6.join(".ncpu")).unwrap(), "6\n");
        assert_eq!(
            fs::read_to_string(sys_cpu_6.join("cpu0/online")).unwrap(),
            "1\n"
        );
        assert_eq!(
            fs::read_to_string(sys_cpu_6.join("cpu5/topology/core_id")).unwrap(),
            "5\n"
        );
        assert_eq!(
            fs::read_to_string(sys_cpu_6.join("cpu5/topology/thread_siblings")).unwrap(),
            "20\n"
        );
        assert_eq!(
            fs::read_to_string(sys_cpu_6.join("cpu5/regs/identification/midr_el1")).unwrap(),
            "0x00000000610f0000\n"
        );

        let sys_cpu_36 = dir.path().join("sys-cpu-36");
        ensure_sys_cpu(&sys_cpu_36, 36).unwrap();
        assert_eq!(
            fs::read_to_string(sys_cpu_36.join("online")).unwrap(),
            "0-35\n"
        );
        assert_eq!(
            fs::read_to_string(sys_cpu_36.join("cpu33/topology/thread_siblings")).unwrap(),
            "2,00000000\n"
        );
    }

    #[test]
    fn unix_socket_liveness_distinguishes_live_vs_stale_dead_socket() {
        let dir = TempDir::new("sock");
        let live_sock = dir.path().join("wayland-0");
        let stale_sock = dir.path().join("kwin-0");
        let bus_sock = dir.path().join("bus");

        let _live_listener = UnixListener::bind(&live_sock).unwrap();
        let _bus_listener = UnixListener::bind(&bus_sock).unwrap();

        // Bind then drop without removing the socket file -> stale dead socket inode.
        {
            let _dead_listener = UnixListener::bind(&stale_sock).unwrap();
        }
        assert!(fs::metadata(&stale_sock).unwrap().file_type().is_socket());

        assert!(is_live_unix_socket(&live_sock));
        assert!(!is_live_unix_socket(&stale_sock));
        assert!(!is_live_unix_socket(&dir.path().join("missing")));

        // Stale kwin-0 must fall back to live wayland-0 when WAYLAND_DISPLAY is unset OR "kwin-0".
        let updates_unset = probe_session_sockets(dir.path(), 501, |_| None);
        assert!(updates_unset.contains(&("WAYLAND_DISPLAY", OsString::from("wayland-0"))));
        assert!(updates_unset.contains(&(
            "DBUS_SESSION_BUS_ADDRESS",
            OsString::from("unix:path=/run/user/501/bus"),
        )));

        let updates_stale_kwin = probe_session_sockets(dir.path(), 501, |k| {
            (k == "WAYLAND_DISPLAY").then(|| OsString::from("kwin-0"))
        });
        assert!(updates_stale_kwin.contains(&("WAYLAND_DISPLAY", OsString::from("wayland-0"))));

        // Bind remaining session sockets and confirm all 7 probe cleanly, while
        // existing non-empty overrides are preserved.
        let _prime = UnixListener::bind(dir.path().join("wayland-0.prime")).unwrap();
        let _relay = UnixListener::bind(dir.path().join("sv-gpu.relay")).unwrap();
        let _gpu = UnixListener::bind(dir.path().join("sv-gpu")).unwrap();
        let _bell = UnixListener::bind(dir.path().join("sv-gpu.bell")).unwrap();
        let updates_all = probe_session_sockets(dir.path(), 501, |k| {
            (k == "SV_SOCKET").then(|| OsString::from("/custom/gpu"))
        });
        assert!(updates_all.contains(&(
            "WC_HL_PRIME",
            dir.path().join("wayland-0.prime").into_os_string(),
        )));
        assert!(updates_all.contains(&(
            "WC_HL_RELAY",
            dir.path().join("sv-gpu.relay").into_os_string(),
        )));
        assert!(
            !updates_all.iter().any(|(k, _)| *k == "SV_SOCKET"),
            "existing non-empty SV_SOCKET should not be overwritten"
        );
        assert!(updates_all.contains(&("SV_BELL", OsString::from("/run/user/501/sv-gpu.bell"))));
    }

    #[test]
    fn maps_guest_cwd_and_resolves_package_relative_paths() {
        let home = Path::new("/Users/neo");
        let session = Path::new("/Users/neo/Library/Caches/waycompose/session-501");

        assert_eq!(
            map_guest_cwd(Path::new("/private/tmp"), home, session),
            Path::new("/tmp")
        );
        assert_eq!(
            map_guest_cwd(Path::new("/private/tmp/build"), home, session),
            Path::new("/tmp/build")
        );
        assert_eq!(map_guest_cwd(Path::new("/"), home, session), Path::new("/"));
        assert_eq!(
            map_guest_cwd(Path::new("/Users/neo/proj"), home, session),
            Path::new("/Users/neo/proj")
        );
        assert_eq!(
            map_guest_cwd(Path::new("/var/db/something"), home, session),
            Path::new("/Users/neo")
        );

        let exe = Path::new("/nix/store/xyz-darwin-subsystem-linux-desktop/bin/wc-dsl-launch");
        assert_eq!(
            default_config_path(exe),
            Some(PathBuf::from(
                "/nix/store/xyz-darwin-subsystem-linux-desktop/share/darwin-subsystem-linux/host-runner.conf"
            ))
        );
        assert_eq!(
            default_desktop_session_path(exe),
            Some(PathBuf::from(
                "/nix/store/xyz-darwin-subsystem-linux-desktop/libexec/darwin-subsystem-linux-desktop-session"
            ))
        );
    }

    #[test]
    fn resolves_store_path_directly_and_falls_back_to_env() {
        let dir = TempDir::new("resolve");
        let fake_store_bin = dir.path().join("store-cli/bin");
        let non_store_bin = dir.path().join("host-bin");
        fs::create_dir_all(&fake_store_bin).unwrap();
        fs::create_dir_all(&non_store_bin).unwrap();

        let whoami = fake_store_bin.join("whoami");
        fs::write(&whoami, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&whoami, fs::Permissions::from_mode(0o755)).unwrap();

        let host_only = non_store_bin.join("hostonly");
        fs::write(&host_only, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&host_only, fs::Permissions::from_mode(0o755)).unwrap();

        let raw = sample_config_text(
            Path::new("/fake/hl"),
            Path::new("/fake/sysroot"),
            &fake_store_bin,
        );
        let mut cfg = LaunchConfig::parse(&raw).unwrap();
        cfg.guest_path = format!("{}:{}", non_store_bin.display(), fake_store_bin.display());

        let store_prefix = format!("{}/", fake_store_bin.parent().unwrap().display());
        let resolved = resolve_guest_command(
            &LaunchTarget::Command(vec![OsString::from("whoami"), OsString::from("-u")]),
            &cfg,
            dir.path(),
            &store_prefix,
        )
        .unwrap();
        assert_eq!(
            resolved,
            vec![whoami.into_os_string(), OsString::from("-u")]
        );

        // Binary outside the store prefix must NOT be directly executed from host PATH;
        // it must fall back to guest `env --`.
        let fallback = resolve_guest_command(
            &LaunchTarget::Command(vec![OsString::from("hostonly")]),
            &cfg,
            dir.path(),
            &store_prefix,
        )
        .unwrap();
        assert_eq!(
            fallback,
            vec![
                cfg.guest_coreutils_env.as_os_str().to_os_string(),
                OsString::from("--"),
                OsString::from("hostonly"),
            ]
        );

        // Bash with and without ~/.bashrc.
        let bash_no_rc =
            resolve_guest_command(&LaunchTarget::Bash(vec![]), &cfg, dir.path(), &store_prefix)
                .unwrap();
        assert_eq!(
            bash_no_rc,
            vec![
                cfg.linux_bash.as_os_str().to_os_string(),
                OsString::from("-i")
            ]
        );

        let bashrc = dir.path().join(".bashrc");
        fs::write(&bashrc, b"export PS1='dsl$ '\n").unwrap();
        let bash_with_rc =
            resolve_guest_command(&LaunchTarget::Bash(vec![]), &cfg, dir.path(), &store_prefix)
                .unwrap();
        assert_eq!(
            bash_with_rc,
            vec![
                cfg.linux_bash.as_os_str().to_os_string(),
                OsString::from("--rcfile"),
                bashrc.into_os_string(),
                OsString::from("-i"),
            ]
        );
    }

    #[test]
    fn end_to_end_fake_hl_receives_exact_argv_binds_and_env() {
        let dir = TempDir::new("e2e");
        let home = dir.path().join("home");
        let session = dir.path().join("session");
        let sysroot = dir.path().join("sysroot");
        let store_bin = dir.path().join("store/bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&sysroot).unwrap();
        fs::create_dir_all(&store_bin).unwrap();

        let tool = store_bin.join("uname");
        fs::write(&tool, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

        let fake_hl = dir.path().join("fake-hl");
        fs::write(
            &fake_hl,
            "#!/bin/sh\n\
             printf 'HL_HOST_PATH=%s\\n' \"$HL_HOST_PATH\"\n\
             printf 'HL_BINFMT_MIRROR_ROOT=%s\\n' \"$HL_BINFMT_MIRROR_ROOT\"\n\
             printf 'HL_ELF_TRAMPOLINE=%s\\n' \"$HL_ELF_TRAMPOLINE\"\n\
             printf 'PATH=%s\\n' \"$PATH\"\n\
             printf 'WAYLAND_DISPLAY=%s\\n' \"${WAYLAND_DISPLAY:-}\"\n\
             printf 'SV_DRM_NODE=%s\\n' \"$SV_DRM_NODE\"\n\
             printf 'LD_LIBRARY_PATH=%s\\n' \"${LD_LIBRARY_PATH:-UNSET}\"\n\
             printf 'ARGS:'\n\
             for a in \"$@\"; do printf ' [%s]' \"$a\"; done\n\
             printf '\\n'\n",
        )
        .unwrap();
        fs::set_permissions(&fake_hl, fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = LaunchConfig::parse(&sample_config_text(&fake_hl, &sysroot, &store_bin)).unwrap();
        let id = UserIdentity {
            // SAFETY: `geteuid` is thread-safe and always succeeds.
            uid: unsafe { libc::geteuid() },
            // SAFETY: `getegid` is thread-safe and always succeeds.
            gid: unsafe { libc::getegid() },
            user: "tester".to_owned(),
            group: "tester".to_owned(),
            home: home.clone(),
        };
        ensure_session_dirs(&session, id.uid).unwrap();
        let _wayland = UnixListener::bind(session.join("wayland-0")).unwrap();

        let mut env_map = BTreeMap::new();
        env_map.insert("PATH", OsString::from("/opt/mac/bin:/usr/bin"));
        env_map.insert("HL_TIMEOUT", OsString::from("42"));
        env_map.insert("LD_LIBRARY_PATH", OsString::from("/should/be/removed"));

        let target = LaunchTarget::Command(vec![OsString::from("uname"), OsString::from("-a")]);
        let store_prefix = format!("{}/", store_bin.parent().unwrap().display());
        let req = LaunchRequest {
            cfg: &cfg,
            id: &id,
            session: &session,
            cwd: Path::new("/private/tmp/work"),
            target: &target,
            resolv_sources: &[],
            ncpu: 6,
            store_prefix: &store_prefix,
        };
        let mut cmd = prepare_host_command(&req, |k| env_map.get(k).cloned()).unwrap();
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();

        assert!(
            stdout.contains("HL_HOST_PATH=/opt/mac/bin:/usr/bin\n"),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "HL_BINFMT_MIRROR_ROOT={}\n",
                session.join("binfmt").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains("HL_ELF_TRAMPOLINE=/nix/store/aaaa-tools/bin/wc-elf-trampoline\n"),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!("PATH={}\n", cfg.guest_path)),
            "{stdout}"
        );
        assert!(stdout.contains("WAYLAND_DISPLAY=wayland-0\n"), "{stdout}");
        assert!(
            stdout.contains("SV_DRM_NODE=/dev/dri/renderD128\n"),
            "{stdout}"
        );
        assert!(stdout.contains("LD_LIBRARY_PATH=UNSET\n"), "{stdout}");
        assert!(stdout.contains("[--timeout] [42]"), "{stdout}");
        assert!(stdout.contains("[--guest-cwd] [/tmp/work]"), "{stdout}");
        assert!(
            stdout.contains(&format!(
                "[--bind] [{}:/sys/devices/system/cpu:ro]",
                session.join("sys-cpu").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!("[{}] [-a]", tool.display())),
            "{stdout}"
        );

        // Also test desktop session handoff without --cmd.
        let fake_session = dir
            .path()
            .join("libexec/darwin-subsystem-linux-desktop-session");
        fs::create_dir_all(fake_session.parent().unwrap()).unwrap();
        fs::write(&fake_session, "#!/bin/sh\nprintf 'SESSION:%s\\n' \"$*\"\n").unwrap();
        fs::set_permissions(&fake_session, fs::Permissions::from_mode(0o755)).unwrap();
        let fake_exe = dir.path().join("bin/wc-dsl-launch");
        fs::create_dir_all(fake_exe.parent().unwrap()).unwrap();
        let mut sess_cmd = prepare_desktop_session_command(
            &fake_exe,
            None,
            &[OsString::from("--flag"), OsString::from("val")],
        )
        .unwrap();
        let sess_out = sess_cmd.output().unwrap();
        assert!(sess_out.status.success(), "{sess_out:?}");
        assert_eq!(
            String::from_utf8(sess_out.stdout).unwrap(),
            "SESSION:--flag val\n"
        );
    }
}
