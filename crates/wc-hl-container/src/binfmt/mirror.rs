//! One private root per container session. Writers serialize on the root directory.
use super::policy::*;
use crate::host_exec::HostBindMount;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::{fs, io, process::Command};

#[derive(Clone, Debug)]
pub struct HlSpec {
    pub bin: String,
    /// Container flags only, without argv[0], the separator or payload.
    pub args: Vec<String>,
}
impl HlSpec {
    fn option(&self, key: &str) -> Option<&str> {
        self.args.iter().enumerate().rev().find_map(|(i, a)| {
            if a == key {
                self.args.get(i + 1).map(String::as_str)
            } else {
                a.strip_prefix(key)?.strip_prefix('=')
            }
        })
    }
}
fn private(path: &Path, create: bool) -> io::Result<()> {
    if create
        && let Err(e) = fs::DirBuilder::new().mode(0o700).create(path)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e);
    }
    let md = path.symlink_metadata()?;
    // SAFETY: geteuid has no arguments or preconditions.
    if !md.is_dir() || md.mode() & 0o7777 != 0o700 || md.uid() != unsafe { libc::geteuid() } {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}
fn check_root(root: &Path, create: bool) -> io::Result<()> {
    let s = root.to_str().ok_or_else(invalid)?;
    if !root.is_absolute()
        || clean(s)?.contains(':')
        || s.ends_with('/')
        || s.contains("//")
        || s.split('/').any(|p| matches!(p, "." | ".."))
    {
        return Err(invalid());
    }
    private(root, create)?;
    private(&root.join(".manifest"), create)
}
fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut f = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let md = f.metadata()?;
    // SAFETY: geteuid has no arguments or preconditions.
    if !md.is_file() || md.uid() != unsafe { libc::geteuid() } || md.mode() & 0o7777 != 0o600 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    Ok(data)
}
// Called under the directory lock. A crash may leave this temporary name behind.
fn atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let tmp = path.with_file_name(".pending");
    unlink(&tmp)?;
    let mut f = fs::File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.set_permissions(fs::Permissions::from_mode(mode))?;
    fs::rename(tmp, path)
}
fn unlink(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}
fn lock(root: &Path) -> io::Result<fs::File> {
    let f = fs::File::open(root)?;
    f.lock()?;
    Ok(f)
}
#[derive(Clone)]
pub struct Mirror {
    root: PathBuf,
    script: Vec<u8>,
    spec: HlSpec,
    pub(crate) registry: Registry,
}
impl Mirror {
    pub fn new(
        root: &Path,
        trampoline: &str,
        spec: HlSpec,
        binds: Option<Vec<HostBindMount>>,
    ) -> io::Result<Self> {
        let script = script(trampoline)?;
        if !clean(&spec.bin)?.starts_with('/') {
            return Err(invalid());
        }
        for a in &spec.args {
            clean(a)?;
        }
        check_root(root, true)?;
        let _lock = lock(root)?;
        let salt_path = root.join(".salt");
        let salt = match read(&salt_path) {
            Ok(bytes) => bytes.try_into().map_err(|_| invalid())?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut salt = [0; 16];
                fs::File::open("/dev/urandom")?.read_exact(&mut salt)?;
                atomic(&salt_path, &salt, 0o600)?;
                salt
            }
            Err(e) => return Err(e),
        };
        let registry = Registry::new(salt, binds, spec.option("--sysroot").map(PathBuf::from));
        let m = Self {
            root: root.into(),
            script,
            spec,
            registry,
        };
        m.template(0)?;
        Ok(m)
    }
    fn template(&self, n: usize) -> io::Result<PathBuf> {
        let path = self.root.join(format!(".trampoline.{n}"));
        if !path.symlink_metadata().is_ok_and(|m| {
            m.is_file() && m.mode() & 0o7777 == 0o755 && m.len() == self.script.len() as u64
        }) || fs::read(&path)? != self.script
        {
            atomic(&path, &self.script, 0o755)?;
        }
        Ok(path)
    }
    /// Snapshot the registered slots for a VFS adapter.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Preserve unresolved entries (including empty components) verbatim.
    pub fn translate_path(&mut self, dirs: &[(&str, Option<&Path>)]) -> io::Result<String> {
        let mut out = Vec::new();
        for &(guest, host) in dirs {
            if guest.is_empty() || Path::new(guest).starts_with(&self.root) {
                out.push(guest.to_owned());
                continue;
            }
            let Some(host) = host else {
                out.push(guest.to_owned());
                continue;
            };
            if !host.is_dir() {
                out.push(guest.to_owned());
                continue;
            }
            let id = self.registry.register(guest, host)?;
            self.sync_slot(&id, false)?;
            out.push(self.root.join(id).to_str().ok_or_else(invalid)?.to_owned());
        }
        Ok(out.join(":"))
    }
    pub fn sync_slot(&self, id: &str, force: bool) -> io::Result<()> {
        check_root(&self.root, false)?;
        let _lock = lock(&self.root)?;
        let slot = self.registry.slot(id)?;
        let dest = self.root.join(id);
        private(&dest, true)?;
        let manifest = self.root.join(".manifest");
        let map = manifest.join(format!("{id}.map"));
        let stamp = manifest.join(format!("{id}.stamp"));
        let host = clean(slot.host.to_str().ok_or_else(invalid)?)?;
        let mut contents = format!(
            "guest_dir={}\nhost_dir={host}\nhl_bin={}\n",
            slot.guest, self.spec.bin
        );
        for a in &self.spec.args {
            contents.push_str(&format!("hl_arg={a}\n"))
        }
        // Unrestricted callers may only have argv. Bind modes (e.g. :ro)
        // are retained verbatim in hl_arg, but are not part of a cwd path.
        if self.registry.binds.is_none() {
            for (i, arg) in self.spec.args.iter().enumerate() {
                let value = if arg == "--bind" {
                    self.spec.args.get(i + 1).map(String::as_str)
                } else {
                    arg.strip_prefix("--bind=")
                };
                if let Some(value) = value {
                    let mut fields = value.split(':');
                    if let (Some(host), Some(guest)) = (fields.next(), fields.next())
                        && host.starts_with('/')
                        && guest.starts_with('/')
                    {
                        contents.push_str(&format!("bind={host}:{guest}\n"));
                    }
                }
            }
        }
        for b in self.registry.binds.iter().flatten() {
            if b.host_path.contains(':')
                || !b.host_path.starts_with('/')
                || !b.container_path.starts_with('/')
            {
                return Err(invalid());
            }
            contents.push_str(&format!(
                "bind={}:{}\n",
                clean(&b.host_path)?,
                clean(&b.container_path)?
            ));
        }
        let md = slot.host.metadata()?;
        let signature = format!(
            "{} {} {} {} {:?} {:?} {:?} {host}",
            md.dev(),
            md.ino(),
            md.mtime(),
            md.mtime_nsec(),
            self.script,
            self.registry.binds,
            self.registry.sysroot
        );
        if !read(&map).is_ok_and(|v| v == contents.as_bytes()) {
            atomic(&map, contents.as_bytes(), 0o600)?;
        }
        if !force && read(&stamp).is_ok_and(|v| v == signature.as_bytes()) {
            return Ok(());
        }
        unlink(&stamp)?;
        let mut stale = fs::read_dir(&dest)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<io::Result<HashSet<_>>>()?;
        let mut index = 0;
        let mut template = self.template(index)?;
        let cross_device = dest.metadata()?.dev() != manifest.metadata()?.dev();
        for entry in fs::read_dir(&slot.host)? {
            let entry = entry?;
            let Ok((kind, real)) = self.registry.entry(&entry.path()) else {
                continue;
            };
            if kind == EntryKind::Other {
                continue;
            }
            let name = entry.file_name();
            stale.remove(&name);
            let target = dest.join(&name);
            // Stage outside the command namespace, then atomically replace the entry.
            let tmp = if cross_device {
                // Use a fresh name, never clobber an actual executable in the slot.
                let mut i = 0u64;
                loop {
                    let p = dest.join(format!(".wc-link-{i}"));
                    if p != target
                        && let Err(e) = p.symlink_metadata()
                    {
                        if e.kind() == io::ErrorKind::NotFound {
                            break p;
                        }
                        return Err(e);
                    }
                    i += 1;
                }
            } else {
                manifest.join(".link")
            };
            unlink(&tmp)?;
            match kind {
                EntryKind::LinuxElf => loop {
                    if template.metadata()?.nlink() < 1000 {
                        match fs::hard_link(&template, &tmp) {
                            Ok(()) => break,
                            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                                // The slot itself may be on another filesystem.
                                let mut f = fs::File::options()
                                    .create_new(true)
                                    .write(true)
                                    .mode(0o600)
                                    .open(&tmp)?;
                                f.write_all(&self.script)?;
                                f.set_permissions(fs::Permissions::from_mode(0o755))?;
                                break;
                            }
                            Err(e) if e.raw_os_error() == Some(libc::EMLINK) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    index += 1;
                    template = self.template(index)?;
                },
                EntryKind::HostNative => {
                    if target.read_link().is_ok_and(|p| p == real) {
                        continue;
                    }
                    symlink(real, &tmp)?;
                }
                EntryKind::Other => continue,
            }
            fs::rename(&tmp, target)?;
            // rename is a no-op when both names already share an inode.
            unlink(&tmp)?;
        }
        for name in stale {
            unlink(&dest.join(name))?;
        }
        atomic(&stamp, signature.as_bytes(), 0o600)
    }
}
fn manifest(root: &Path, id: &str) -> io::Result<String> {
    if !valid_slot(id) {
        return Err(invalid());
    }
    String::from_utf8(read(&root.join(".manifest").join(format!("{id}.map")))?)
        .map_err(|_| invalid())
}
fn guest(map: &str) -> io::Result<&str> {
    map.lines()
        .next()
        .and_then(|l| l.strip_prefix("guest_dir="))
        .filter(|g| g.starts_with('/') && !g.contains(':'))
        .ok_or_else(invalid)
}
pub fn reverse_path(root: &Path, path: &str) -> io::Result<String> {
    check_root(root, false)?;
    let prefix = format!("{}/", root.display());
    path.split(':')
        .map(|s| {
            if let Some(id) = s.strip_prefix(&prefix).filter(|id| valid_slot(id)) {
                return Ok(guest(&manifest(root, id)?)?.to_owned());
            }
            Ok(s.to_owned())
        })
        .collect::<io::Result<Vec<_>>>()
        .map(|v| v.join(":"))
}

/// Construct the exec request separately so callers can inspect it without mutating environ.
pub fn invocation(
    invoked: &Path,
    path: &str,
    cwd: &Path,
    trampoline: &OsStr,
) -> io::Result<Command> {
    let name = invoked.file_name().ok_or_else(invalid)?;
    let dir = invoked.parent().ok_or_else(invalid)?;
    let id = dir
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(invalid)?;
    let root = dir.parent().ok_or_else(invalid)?;
    if root.join(id).join(name).as_os_str() != invoked.as_os_str() {
        return Err(invalid());
    }
    check_root(root, false)?;
    private(dir, false)?;
    let map = manifest(root, id)?;
    let exe = Path::new(guest(&map)?).join(name);
    let bin = map
        .lines()
        .find_map(|s| s.strip_prefix("hl_bin="))
        .filter(|s| s.starts_with('/'))
        .ok_or_else(invalid)?;
    let spec = HlSpec {
        bin: bin.into(),
        args: map
            .lines()
            .filter_map(|s| s.strip_prefix("hl_arg=").map(str::to_owned))
            .collect(),
    };
    let guest_cwd = map
        .lines()
        .filter_map(|s| {
            let (host, guest) = s.strip_prefix("bind=")?.split_once(':')?;
            let suffix = cwd.strip_prefix(host).ok()?;
            let mut mapped = PathBuf::from(guest);
            if !suffix.as_os_str().is_empty() {
                mapped.push(suffix)
            }
            Some((host.len(), mapped))
        })
        .max_by_key(|v| v.0)
        .map(|v| v.1)
        .unwrap_or_else(|| PathBuf::from(spec.option("--guest-home").unwrap_or("/")));
    let mut cmd = Command::new(bin);
    cmd.args(spec.args)
        .arg("--guest-cwd")
        .arg(guest_cwd)
        .arg("--")
        .arg(exe)
        .env("PATH", reverse_path(root, path)?)
        .env("HL_BINFMT_MIRROR_ROOT", root)
        .env("HL_ELF_TRAMPOLINE", trampoline);
    Ok(cmd)
}
