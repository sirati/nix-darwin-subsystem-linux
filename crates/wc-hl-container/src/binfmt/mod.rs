//! Shared executable policy for the on-disk PATH mirror and virtual filesystems.
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

pub mod mirror;
pub mod policy;
pub mod vfs;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub mod watch;

pub use policy::{EntryKind, Registry, classify_executable};

#[cfg(test)]
mod tests {
    use super::{mirror::*, vfs::*, watch::*, *};
    use crate::host_exec::HostBindMount;
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt, symlink},
        path::{Path, PathBuf},
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    const ELF: &[u8] = b"\x7fELF\x02";
    const MACH: &[u8] = b"\xfe\xed\xfa\xcf";
    const TRAMP: &str = "/test/wc-elf-trampoline";
    struct Fixture {
        dir: PathBuf,
        bin: PathBuf,
        root: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "wc-binfmt-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            let dir = dir.canonicalize().unwrap();
            let bin = dir.join("bin");
            fs::create_dir(&bin).unwrap();
            Self {
                root: dir.join("mirror"),
                dir,
                bin,
            }
        }
        fn mirror(&self, binds: Option<Vec<HostBindMount>>) -> Mirror {
            Mirror::new(
                &self.root,
                TRAMP,
                HlSpec {
                    bin: "/hl".into(),
                    args: vec![],
                },
                binds,
            )
            .unwrap()
        }
        fn bind(&self) -> HostBindMount {
            HostBindMount {
                host_path: self.bin.to_str().unwrap().into(),
                container_path: "/tools".into(),
                read_only: true,
                no_exec: false,
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.dir).unwrap()
        }
    }
    fn exe(p: &Path, b: &[u8]) {
        fs::write(p, b).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap()
    }
    #[test]
    fn headers_and_interpreters() {
        let f = Fixture::new();
        let p = f.bin.join("test");
        for (magic, kind) in [
            (ELF, EntryKind::LinuxElf),
            (MACH, EntryKind::HostNative),
            (b"\xca\xfe\xba\xbf", EntryKind::HostNative),
        ] {
            exe(&p, magic);
            assert_eq!(classify_executable(&p).unwrap(), kind);
            let script = f.bin.join("script");
            exe(&script, format!("#!{} -x\n", p.display()).as_bytes());
            assert_eq!(classify_executable(&script).unwrap(), kind);
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(classify_executable(&p).unwrap(), EntryKind::Other);
        assert_eq!(classify_executable(&f.bin).unwrap(), EntryKind::Other);
        exe(&f.bin.join("sh"), ELF);
        exe(&p, b"#!/bin/sh\n");
        let r = Registry::new([1; 16], None, Some(f.dir.clone()));
        assert_eq!(r.entry(&p).unwrap().0, EntryKind::LinuxElf);
    }
    #[test]
    fn opaque_roundtrip_and_path_edits() {
        let f = Fixture::new();
        let mut m = f.mirror(None);
        let dirs = [
            ("/secret/tools", Some(f.bin.as_path())),
            ("", None),
            ("/usr/bin", Some(&f.bin)),
            ("/drop", Some(&f.bin)),
        ];
        let translated = m.translate_path(&dirs).unwrap();
        let parts: Vec<_> = translated.split(':').collect();
        assert!(!translated.contains("secret"));
        assert!(policy::valid_slot(
            Path::new(parts[0]).file_name().unwrap().to_str().unwrap()
        ));
        assert_eq!(
            reverse_path(&f.root, &translated).unwrap(),
            "/secret/tools::/usr/bin:/drop"
        );
        let edited = format!("/opt/homebrew/bin:{}::{}", parts[2], parts[0]);
        let back = reverse_path(&f.root, &edited).unwrap();
        assert_eq!(back, "/opt/homebrew/bin:/usr/bin::/secret/tools");
        let pairs: Vec<_> = back
            .split(':')
            .map(|s| {
                (
                    s,
                    if s == "/opt/homebrew/bin" {
                        None
                    } else {
                        Some(f.bin.as_path())
                    },
                )
            })
            .collect();
        assert_eq!(f.mirror(None).translate_path(&pairs).unwrap(), edited);
        for bad in [
            format!("{}/..", parts[0]),
            format!("{}/", parts[0]),
            parts[0].replace("/d_", "//d_"),
        ] {
            assert_eq!(reverse_path(&f.root, &bad).unwrap(), bad)
        }
        assert_eq!(
            f.root.join(".salt").metadata().unwrap().mode() & 0o777,
            0o600
        );
    }
    #[test]
    fn rollover_and_fast_path() {
        let f = Fixture::new();
        for n in 0..1001 {
            exe(&f.bin.join(n.to_string()), ELF)
        }
        let mut m = f.mirror(None);
        let dirs = [("/bin", Some(f.bin.as_path()))];
        let slot = PathBuf::from(m.translate_path(&dirs).unwrap());
        let first = f.root.join(".trampoline.0").metadata().unwrap();
        assert_eq!(first.nlink(), 1000);
        let second = f.root.join(".trampoline.1").metadata().unwrap();
        assert_eq!(second.nlink(), 3);
        assert_ne!(first.ino(), second.ino());
        assert!([first.ino(), second.ino()].contains(&slot.join("1").metadata().unwrap().ino()));
        fs::remove_file(slot.join("1")).unwrap();
        m.translate_path(&dirs).unwrap();
        assert!(!slot.join("1").exists());
        exe(&f.bin.join("extra"), ELF);
        m.translate_path(&dirs).unwrap();
        assert!(slot.join("extra").exists() && slot.join("1").exists());
    }
    #[test]
    fn mirror_and_vfs_enforce_binds() {
        let f = Fixture::new();
        let outside = f.dir.join("native");
        exe(&outside, MACH);
        symlink(&outside, f.bin.join("escape")).unwrap();
        let mut denied = f.bind();
        denied.no_exec = true;
        let dirs = [("/tools", Some(f.bin.as_path()))];
        let mut blocked = f.mirror(Some(vec![denied]));
        assert!(blocked.translate_path(&dirs).is_err());
        assert!(blocked.registry.register("/tools", &f.bin).is_err());
        let mut m = f.mirror(Some(vec![f.bind()]));
        let slot = PathBuf::from(m.translate_path(&dirs).unwrap());
        assert!(slot.join("escape").symlink_metadata().is_err());
        let v = BinfmtVfsCore::new(m.registry, TRAMP).unwrap();
        let id = Path::new(slot.file_name().unwrap());
        assert!(v.lookup(&id.join("escape")).is_err());
        assert!(v.readdir(id).unwrap().is_empty());
        assert!(v.lookup(&id.join("..")).is_err());
    }
    #[test]
    fn vfs_is_live() {
        let f = Fixture::new();
        let mut r = Registry::new([2; 16], None, None);
        let dir = PathBuf::from(r.register("/bin", &f.bin).unwrap());
        let v = BinfmtVfsCore::new(r, TRAMP).unwrap();
        assert_eq!(v.statfs().unwrap().slots, 1);
        assert_eq!(v.readdir(Path::new("")).unwrap().len(), 1);
        assert!(v.readdir(&dir).unwrap().is_empty());
        exe(&f.bin.join("a"), ELF);
        exe(&f.bin.join("b"), MACH);
        assert_eq!(v.readdir(&dir).unwrap().len(), 2);
        let a = dir.join("a");
        assert_eq!(v.lookup(&a).unwrap().attr, v.getattr(&a).unwrap());
        assert_eq!(
            v.read(&a, 0, usize::MAX).unwrap(),
            format!("#!{TRAMP}\n").as_bytes()
        );
        assert_eq!(v.read(&a, 2, 5).unwrap(), b"/test");
        assert_eq!(v.readlink(&dir.join("b")).unwrap(), f.bin.join("b"));
        fs::remove_file(f.bin.join("a")).unwrap();
        assert!(v.lookup(&a).is_err());
    }
    #[test]
    fn watch_create_delete() {
        let f = Fixture::new();
        exe(&f.bin.join("old"), ELF);
        let mut m = f.mirror(None);
        let dir = PathBuf::from(m.translate_path(&[("/bin", Some(&f.bin))]).unwrap());
        let mut w = BinfmtDirWatcher::new(m).unwrap();
        assert_eq!(w.wait_and_sync(Some(Duration::ZERO)).unwrap(), 0);
        exe(&f.bin.join("new"), ELF);
        fs::remove_file(f.bin.join("old")).unwrap();
        assert_eq!(w.wait_and_sync(Some(Duration::from_secs(2))).unwrap(), 1);
        assert!(dir.join("new").exists() && !dir.join("old").exists());
    }
    #[test]
    fn unchanged_directory_rechecks_changed_policy_and_trampoline() {
        let f = Fixture::new();
        let outside = f.dir.join("outside");
        exe(&outside, MACH);
        symlink(&outside, f.bin.join("native")).unwrap();
        exe(&f.bin.join("linux"), ELF);
        let dirs = [("/bin", Some(f.bin.as_path()))];
        let slot = PathBuf::from(f.mirror(None).translate_path(&dirs).unwrap());
        assert_eq!(slot.join("native").read_link().unwrap(), outside);
        let mut restricted = Mirror::new(
            &f.root,
            "/new",
            HlSpec {
                bin: "/hl".into(),
                args: vec![],
            },
            Some(vec![f.bind()]),
        )
        .unwrap();
        restricted.translate_path(&dirs).unwrap();
        assert!(slot.join("native").symlink_metadata().is_err());
        assert_eq!(fs::read(slot.join("linux")).unwrap(), b"#!/new\n");
    }
    #[test]
    fn missing_path_entries_are_preserved() {
        let f = Fixture::new();
        exe(&f.bin.join("tool"), ELF);
        let missing = f.dir.join("does-not-exist");
        let mut m = f.mirror(None);
        let translated = m
            .translate_path(&[
                ("/bin", Some(f.bin.as_path())),
                ("/missing/bin", Some(missing.as_path())),
            ])
            .unwrap();
        let parts: Vec<&str> = translated.split(':').collect();
        assert_eq!(parts.len(), 2);
        assert!(parts[0].starts_with(f.root.to_str().unwrap()));
        assert_eq!(parts[1], "/missing/bin");
        assert_eq!(
            reverse_path(&f.root, &translated).unwrap(),
            "/bin:/missing/bin"
        );
    }
    #[test]
    fn unsafe_roots_and_scripts_rejected() {
        let f = Fixture::new();
        symlink(&f.bin, &f.root).unwrap();
        let spec = HlSpec {
            bin: "/hl".into(),
            args: vec![],
        };
        assert!(Mirror::new(&f.root, TRAMP, spec.clone(), None).is_err());
        fs::set_permissions(&f.bin, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Mirror::new(&f.bin, TRAMP, spec, None).is_err());
        for s in ["/bad path", "/bad\npath", &format!("/{}", "a".repeat(240))] {
            assert!(policy::script(s).is_err())
        }
    }
}
