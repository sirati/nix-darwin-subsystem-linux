use crate::host_exec::HostBindMount;
use std::collections::{BTreeMap, hash_map::DefaultHasher};
use std::hash::{Hash, Hasher};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::{fs, io, io::Read};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    LinuxElf,
    HostNative,
    Other,
}

pub(crate) fn invalid() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}
pub(crate) fn clean(s: &str) -> io::Result<&str> {
    if s.contains(['\n', '\r', '\0']) {
        return Err(invalid());
    }
    Ok(s)
}
pub(crate) fn script(bin: &str) -> io::Result<Vec<u8>> {
    if !bin.starts_with('/') || bin.len() > 240 || clean(bin)?.chars().any(char::is_whitespace) {
        return Err(invalid());
    }
    Ok(format!("#!{bin}\n").into_bytes())
}
pub fn valid_slot(s: &str) -> bool {
    s.len() == 26
        && s.strip_prefix("d_").is_some_and(|v| {
            v.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
}
pub(crate) fn slot_id(salt: [u8; 16], guest: &str) -> String {
    let hash = |tag: u8| {
        let mut h = DefaultHasher::new();
        (salt, tag, guest).hash(&mut h);
        h.finish()
    };
    format!("d_{:016x}{:08x}", hash(0), hash(1) as u32)
}

pub const MAX_BINFMT_SLOTS: usize = 128;

#[derive(Clone, Debug)]
pub struct Slot {
    pub guest: String,
    pub host: PathBuf,
}
#[derive(Clone, Debug)]
pub struct Registry {
    salt: [u8; 16],
    pub(crate) binds: Option<Vec<HostBindMount>>,
    pub(crate) sysroot: Option<PathBuf>,
    pub(crate) slots: BTreeMap<String, Slot>,
}
impl Registry {
    pub fn new(
        salt: [u8; 16],
        binds: Option<Vec<HostBindMount>>,
        sysroot: Option<PathBuf>,
    ) -> Self {
        Self {
            salt,
            binds,
            sysroot,
            slots: BTreeMap::new(),
        }
    }
    fn allowed(&self, path: &Path) -> bool {
        self.binds.as_ref().is_none_or(|binds| {
            let mut allowed = false;
            for b in binds {
                if path.starts_with(&b.host_path) {
                    if b.no_exec {
                        return false;
                    }
                    allowed = true;
                }
            }
            allowed
        })
    }
    pub fn register(&mut self, guest: &str, host: &Path) -> io::Result<String> {
        if !clean(guest)?.starts_with('/') || guest.contains(':') {
            return Err(invalid());
        }
        let host = host.canonicalize()?;
        if !self.allowed(&host) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if !host.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        let id = slot_id(self.salt, guest);
        if !self.slots.contains_key(&id) && self.slots.len() >= MAX_BINFMT_SLOTS {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        self.slots.insert(
            id.clone(),
            Slot {
                guest: guest.into(),
                host,
            },
        );
        Ok(id)
    }
    pub fn slot(&self, id: &str) -> io::Result<&Slot> {
        let slot = self.slots.get(id).ok_or(io::ErrorKind::NotFound)?;
        if slot.host.canonicalize()? != slot.host || !self.allowed(&slot.host) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(slot)
    }
    pub(crate) fn entry(&self, path: &Path) -> io::Result<(EntryKind, PathBuf)> {
        let real = path.canonicalize()?;
        if !self.allowed(&real) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok((self.inspect(&real, true)?, real))
    }
    fn inspect(&self, path: &Path, shebang: bool) -> io::Result<EntryKind> {
        use EntryKind::*;
        let md = path.metadata()?;
        if !md.is_file() || md.mode() & 0o111 == 0 {
            return Ok(Other);
        }
        let file = fs::File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let opened = file.metadata()?;
        if (opened.dev(), opened.ino()) != (md.dev(), md.ino()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut head = Vec::with_capacity(20);
        let mut reader = file.take(4096);
        reader.by_ref().take(20).read_to_end(&mut head)?;
        if head.starts_with(b"\x7fELF") {
            return Ok(LinuxElf);
        }
        if head.starts_with(b"#!") && shebang {
            reader.read_to_end(&mut head)?;
            let line = head[2..].split(|b| *b == b'\n').next().unwrap_or_default();
            let Some(interp) = std::str::from_utf8(line)
                .ok()
                .and_then(|s| s.split_ascii_whitespace().next())
                .filter(|s| s.starts_with('/'))
            else {
                return Ok(Other);
            };
            let rooted = self
                .sysroot
                .as_ref()
                .map(|root| root.join(interp.trim_start_matches('/')));
            for candidate in rooted
                .iter()
                .map(PathBuf::as_path)
                .chain([Path::new(interp)])
            {
                if let Ok(real) = candidate.canonicalize()
                    && self.allowed(&real)
                    && let Ok(kind) = self.inspect(&real, false)
                {
                    return Ok(if kind == LinuxElf {
                        LinuxElf
                    } else {
                        HostNative
                    });
                }
            }
            return Ok(HostNative);
        }
        Ok(
            match head.first_chunk::<4>().copied().map(u32::from_be_bytes) {
                Some(
                    0xfeedfacf | 0xcffaedfe | 0xfeedface | 0xcefaedfe | 0xcafebabe | 0xbebafeca
                    | 0xcafebabf | 0xbfbafeca,
                ) => HostNative,
                _ => Other,
            },
        )
    }
}
pub fn classify_executable(path: &Path) -> io::Result<EntryKind> {
    Registry::new([0; 16], None, None).entry(path).map(|e| e.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_caps_slots_at_max_binfmt_slots() {
        let dir = std::env::temp_dir().join(format!("wc-binfmt-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut reg = Registry::new([7; 16], None, None);
        for i in 0..MAX_BINFMT_SLOTS {
            reg.register(&format!("/slot/{i}"), &dir).unwrap();
        }
        let err = reg.register("/slot/overflow", &dir).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
        // Updating an existing guest path stays allowed.
        reg.register("/slot/0", &dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
