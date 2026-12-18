#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]
use std::os::unix::process::CommandExt;
use std::{env, io, path::Path, process::ExitCode};
use wc_hl_container::binfmt::mirror::invocation;

fn run() -> io::Result<()> {
    let mut args = env::args_os();
    let trampoline = args.next().ok_or(io::ErrorKind::InvalidInput)?;
    let invoked = args.next().ok_or(io::ErrorKind::InvalidInput)?;
    let path = env::var("PATH").unwrap_or_default();
    Err(invocation(
        Path::new(&invoked),
        &path,
        &env::current_dir()?,
        &trampoline,
    )?
    .args(args)
    .exec())
}
fn main() -> ExitCode {
    #[cfg(test)]
    if env::var_os("WC_TRAMPOLINE_CHILD").is_none() {
        end_to_end();
        return ExitCode::SUCCESS;
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wc-elf-trampoline: {e}");
            ExitCode::from(if e.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            })
        }
    }
}

#[cfg(test)]
fn end_to_end() {
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};
    use wc_hl_container::{
        binfmt::mirror::{HlSpec, Mirror},
        host_exec::HostBindMount,
    };
    let temp = env::temp_dir().join(format!("wc-trampoline-{}", std::process::id()));
    fs::create_dir(&temp).unwrap();
    let temp = temp.canonicalize().unwrap();
    let bin = temp.join("bin");
    fs::create_dir(&bin).unwrap();
    let fake = temp.join("hl");
    fs::write(&fake,b"#!/bin/sh\nprintf '%s\\n' \"$PATH\" \"$HL_BINFMT_MIRROR_ROOT\" \"$HL_ELF_TRAMPOLINE\" \"$@\"\n").unwrap();
    fs::write(bin.join("tool"), b"\x7fELF").unwrap();
    for p in [fake.clone(), bin.join("tool")] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap()
    }
    let root = temp.join("root");
    let trampoline = env::current_exe().unwrap();
    let spec = HlSpec {
        bin: fake.to_str().unwrap().into(),
        args: vec![
            "--isolated".into(),
            "--bind".into(),
            format!("{}:/work", bin.display()),
            "--guest-home=/home/test".into(),
        ],
    };
    let bind = HostBindMount {
        host_path: bin.to_str().unwrap().into(),
        container_path: "/work".into(),
        no_exec: false,
        read_only: false,
    };
    let mut m = Mirror::new(
        &root,
        trampoline.to_str().unwrap(),
        spec.clone(),
        Some(vec![bind]),
    )
    .unwrap();
    let slot = m.translate_path(&[("/tools", Some(&bin))]).unwrap();
    for (cwd, expected) in [(&bin, "/work"), (&temp, "/home/test")] {
        let out = Command::new(Path::new(&slot).join("tool"))
            .current_dir(cwd)
            .env("WC_TRAMPOLINE_CHILD", "1")
            .env("PATH", format!("/mac:{slot}"))
            .args(["one two", "--other"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out);
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!(
                "/mac:/tools\n{}\n{}\n{}\n--guest-cwd\n{expected}\n--\n/tools/tool\none two\n--other\n",
                root.display(),
                trampoline.display(),
                spec.args.join("\n")
            )
        );
    }
    fs::remove_dir_all(temp).unwrap();
    println!("wc-elf-trampoline end-to-end passed");
}
