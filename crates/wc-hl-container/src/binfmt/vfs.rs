//! Paths are relative to the virtual root. Adapters own protocol-specific handles.
use super::policy::*;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsNodeKind {
    Directory,
    File,
    Symlink,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfsAttr {
    pub kind: VfsNodeKind,
    pub mode: u32,
    pub size: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfsEntry {
    pub path: PathBuf,
    pub attr: VfsAttr,
}
#[derive(Debug, Clone, Copy)]
pub struct VfsStat {
    pub block_size: u32,
    pub read_only: bool,
    pub slots: usize,
}
pub trait BinfmtVfsOps: Send + Sync {
    fn lookup(&self, path: &Path) -> io::Result<VfsEntry>;
    fn getattr(&self, path: &Path) -> io::Result<VfsAttr>;
    fn readdir(&self, path: &Path) -> io::Result<Vec<VfsEntry>>;
    fn read(&self, path: &Path, offset: u64, count: usize) -> io::Result<Vec<u8>>;
    fn readlink(&self, path: &Path) -> io::Result<PathBuf>;
    fn statfs(&self) -> io::Result<VfsStat>;
}
pub struct BinfmtVfsCore {
    registry: Registry,
    script: Vec<u8>,
}
impl BinfmtVfsCore {
    pub fn new(registry: Registry, trampoline: &str) -> io::Result<Self> {
        Ok(Self {
            registry,
            script: script(trampoline)?,
        })
    }
    fn resolve(&self, path: &Path) -> io::Result<(VfsAttr, Option<PathBuf>)> {
        use VfsNodeKind::*;
        let dir = VfsAttr {
            kind: Directory,
            mode: 0o555,
            size: 0,
        };
        if path.as_os_str().is_empty() {
            return Ok((dir, None));
        }
        let mut parts = path.iter();
        let id = parts.next().and_then(|v| v.to_str()).ok_or_else(invalid)?;
        let slot = self.registry.slot(id)?;
        let Some(name) = parts.next() else {
            return Ok((dir, None));
        };
        if name == ".."
            || parts.next().is_some()
            || path.as_os_str() != Path::new(id).join(name).as_os_str()
        {
            return Err(invalid());
        }
        match self.registry.entry(&slot.host.join(name))? {
            (EntryKind::LinuxElf, _) => Ok((
                VfsAttr {
                    kind: File,
                    mode: 0o555,
                    size: self.script.len() as u64,
                },
                None,
            )),
            (EntryKind::HostNative, real) => Ok((
                VfsAttr {
                    kind: Symlink,
                    mode: 0o777,
                    size: real.as_os_str().as_bytes().len() as u64,
                },
                Some(real),
            )),
            _ => Err(io::ErrorKind::NotFound.into()),
        }
    }
}
impl BinfmtVfsOps for BinfmtVfsCore {
    fn lookup(&self, path: &Path) -> io::Result<VfsEntry> {
        Ok(VfsEntry {
            path: path.into(),
            attr: self.getattr(path)?,
        })
    }
    fn getattr(&self, path: &Path) -> io::Result<VfsAttr> {
        Ok(self.resolve(path)?.0)
    }
    fn readdir(&self, path: &Path) -> io::Result<Vec<VfsEntry>> {
        if path.as_os_str().is_empty() {
            return self
                .registry
                .slots
                .keys()
                .map(|id| self.lookup(Path::new(id)))
                .collect();
        }
        let slot = self.registry.slot(path.to_str().ok_or_else(invalid)?)?;
        let mut entries = Vec::new();
        for entry in slot.host.read_dir()? {
            if let Ok(e) = self.lookup(&path.join(entry?.file_name())) {
                entries.push(e)
            }
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(entries)
    }
    fn read(&self, path: &Path, offset: u64, count: usize) -> io::Result<Vec<u8>> {
        if self.getattr(path)?.kind != VfsNodeKind::File {
            return Err(invalid());
        }
        let start = offset.min(self.script.len() as u64) as usize;
        Ok(self.script[start..start.saturating_add(count).min(self.script.len())].to_vec())
    }
    fn readlink(&self, path: &Path) -> io::Result<PathBuf> {
        self.resolve(path)?.1.ok_or_else(invalid)
    }
    fn statfs(&self) -> io::Result<VfsStat> {
        Ok(VfsStat {
            block_size: 4096,
            read_only: true,
            slots: self.registry.slots.len(),
        })
    }
}
