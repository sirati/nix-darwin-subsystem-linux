#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

//! Native multi-call launcher for Darwin Subsystem for Linux CLI and container entry points.
//!
//! Replaces the multi-hop Bash + Perl wrapper chain for:
//! - `darwin-subsystem-linux-bash`
//! - `darwin-subsystem-linux-htop`
//! - `darwin-subsystem-linux-btop`
//! - `darwin-subsystem-linux-desktop --cmd <program> [args...]`
//! - `darwin-subsystem-linux-kwin --cmd <program> [args...]`
//! - `wc-hl-host-runner <session> <program> [args...]`
//! - `wc-hl-container-runner <session> <cmd> [args...]`
//! - `wc-hl-gnome-runner <session> <cmd> [args...]`
//! - `wc-hl-cosmic-runner <session> <cmd> [args...]`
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
const DEFAULT_LOCALTIME_PATH: &str = "/etc/localtime";
const RESOLV_SOURCES: &[&str] = &["/private/var/run/resolv.conf", "/etc/resolv.conf"];
const SCUTIL_BIN: &str = "/usr/sbin/scutil";
const STORE_PREFIX: &str = "/nix/store/";

const KDE_HOST_ENDPOINTS: &[&str] = &[
    "wayland-0",
    "wayland-0.prime",
    "sv-gpu",
    "sv-gpu.bell",
    "sv-gpu.relay",
    "wayland-fx",
    "wayland-fx.prime",
    "gpu",
    "gpu.bell",
    "gpu.relay",
];

const GNOME_HOST_ENDPOINTS: &[&str] = &[
    "wayland-0",
    "wayland-0.prime",
    "sv-gpu",
    "sv-gpu.bell",
    "sv-gpu.relay",
];

const SEAT_UDEV_DATA_FILES: &[(&str, &str)] = &[
    (
        "c226:0",
        "S:dri/by-path/pci-0000:00:02.0-card\n\
         I:1000000\n\
         E:ID_PATH=pci-0000:00:02.0\n\
         E:ID_PATH_TAG=pci-0000_00_02_0\n\
         E:ID_FOR_SEAT=drm-pci-0000_00_02_0\n\
         E:ID_SEAT=seat0\n\
         E:TAGS=:seat:master-of-seat:uaccess:\n\
         E:CURRENT_TAGS=:seat:master-of-seat:uaccess:\n\
         G:seat\n\
         G:master-of-seat\n\
         G:uaccess\n\
         Q:seat\n\
         Q:master-of-seat\n\
         Q:uaccess\n",
    ),
    (
        "c226:128",
        "S:dri/by-path/pci-0000:00:02.0-render\n\
         I:1000001\n\
         E:ID_PATH=pci-0000:00:02.0\n\
         E:ID_PATH_TAG=pci-0000_00_02_0\n\
         E:ID_SEAT=seat0\n\
         E:TAGS=:uaccess:\n\
         E:CURRENT_TAGS=:uaccess:\n\
         G:uaccess\n\
         Q:uaccess\n",
    ),
    (
        "c13:64",
        "S:input/by-path/platform-waycompose-event-kbd\n\
         I:1000002\n\
         E:ID_INPUT=1\n\
         E:ID_INPUT_KEYBOARD=1\n\
         E:ID_PATH=platform-waycompose-input\n\
         E:ID_PATH_TAG=platform-waycompose-input\n\
         E:ID_FOR_SEAT=input-platform-waycompose-input\n\
         E:ID_SEAT=seat0\n\
         E:LIBINPUT_DEVICE_GROUP=6/1af4/1:waycompose/input0\n\
         E:TAGS=:seat:uaccess:\n\
         E:CURRENT_TAGS=:seat:uaccess:\n\
         G:seat\n\
         G:uaccess\n\
         Q:seat\n\
         Q:uaccess\n",
    ),
    (
        "c13:65",
        "S:input/by-path/platform-waycompose-event-mouse\n\
         I:1000003\n\
         E:ID_INPUT=1\n\
         E:ID_INPUT_MOUSE=1\n\
         E:ID_PATH=platform-waycompose-input\n\
         E:ID_PATH_TAG=platform-waycompose-input\n\
         E:ID_FOR_SEAT=input-platform-waycompose-input\n\
         E:ID_SEAT=seat0\n\
         E:LIBINPUT_DEVICE_GROUP=6/1af4/2:waycompose/input1\n\
         E:TAGS=:seat:uaccess:\n\
         E:CURRENT_TAGS=:seat:uaccess:\n\
         G:seat\n\
         G:uaccess\n\
         Q:seat\n\
         Q:uaccess\n",
    ),
    (
        "+input:input0",
        "I:1000004\n\
         E:ID_INPUT=1\n\
         E:ID_INPUT_KEYBOARD=1\n\
         E:ID_PATH=platform-waycompose-input\n\
         E:ID_PATH_TAG=platform-waycompose-input\n\
         E:ID_FOR_SEAT=input-platform-waycompose-input\n\
         E:ID_SEAT=seat0\n\
         E:TAGS=:seat:\n\
         E:CURRENT_TAGS=:seat:\n\
         G:seat\n\
         Q:seat\n",
    ),
    (
        "+input:input1",
        "I:1000005\n\
         E:ID_INPUT=1\n\
         E:ID_INPUT_MOUSE=1\n\
         E:ID_PATH=platform-waycompose-input\n\
         E:ID_PATH_TAG=platform-waycompose-input\n\
         E:ID_FOR_SEAT=input-platform-waycompose-input\n\
         E:ID_SEAT=seat0\n\
         E:TAGS=:seat:\n\
         E:CURRENT_TAGS=:seat:\n\
         G:seat\n\
         Q:seat\n",
    ),
    (
        "+backlight:apple-panel-bl",
        "I:1000006\n\
         E:ID_PATH=platform-apple-panel-bl\n\
         E:ID_PATH_TAG=platform-apple-panel-bl\n\
         E:ID_FOR_SEAT=backlight-platform-apple-panel-bl\n\
         E:ID_SEAT=seat0\n\
         E:TAGS=:seat:\n\
         E:CURRENT_TAGS=:seat:\n\
         G:seat\n\
         Q:seat\n",
    ),
];

const SEAT_UDEV_TOUCH_FILES: &[&str] = &[
    "run/udev/control",
    "run/udev/tags/seat/c226:0",
    "run/udev/tags/seat/c13:64",
    "run/udev/tags/seat/c13:65",
    "run/udev/tags/seat/+input:input0",
    "run/udev/tags/seat/+input:input1",
    "run/udev/tags/seat/+backlight:apple-panel-bl",
    "run/udev/tags/master-of-seat/c226:0",
    "run/udev/tags/uaccess/c226:0",
    "run/udev/tags/uaccess/c226:128",
    "run/udev/tags/uaccess/c13:64",
    "run/udev/tags/uaccess/c13:65",
];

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
struct KdeContainerConfig {
    hl_bin: PathBuf,
    sysroot: PathBuf,
    trampoline_bin: PathBuf,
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
}

impl KdeContainerConfig {
    fn parse(content: &str) -> Result<Self, String> {
        let mut hl_bin = None;
        let mut sysroot = None;
        let mut trampoline_bin = None;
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

        for (line_idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                return Err(format!(
                    "kde-container.conf:{}: expected KEY=VALUE",
                    line_idx + 1
                ));
            };
            let key = key.trim();
            let val = val.trim();
            match key {
                "hl_bin" => hl_bin = Some(PathBuf::from(val)),
                "sysroot" => sysroot = Some(PathBuf::from(val)),
                "trampoline_bin" => trampoline_bin = Some(PathBuf::from(val)),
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
                _ => {}
            }
        }

        let req_path = |opt: Option<PathBuf>, name: &str| -> Result<PathBuf, String> {
            match opt {
                Some(p) if !p.as_os_str().is_empty() => Ok(p),
                _ => Err(format!("kde-container.conf: missing required key '{name}'")),
            }
        };
        let req_str = |opt: Option<String>, name: &str| -> Result<String, String> {
            match opt {
                Some(s) if !s.is_empty() => Ok(s),
                _ => Err(format!("kde-container.conf: missing required key '{name}'")),
            }
        };

        Ok(Self {
            hl_bin: req_path(hl_bin, "hl_bin")?,
            sysroot: req_path(sysroot, "sysroot")?,
            trampoline_bin: req_path(trampoline_bin, "trampoline_bin")?,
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
        })
    }

    fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
        Self::parse(&raw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GnomeContainerConfig {
    hl_bin: PathBuf,
    sysroot: PathBuf,
    trampoline_bin: PathBuf,
    ca_bundle: PathBuf,
    guest_path: String,
    gnome_data_dirs: String,
    gnome_config_dirs: String,
    gnome_icon_dirs: String,
    gio_extra_modules: String,
    gi_typelib_path: String,
    gst_plugin_system_path: String,
    gsettings_overrides_dir: String,
    xkb_config_root: String,
    spa_plugin_dir: String,
    pipewire_module_dir: String,
    wireplumber_module_dir: String,
    wireplumber_data_dir: String,
    wireplumber_config_dir: String,
    native_terminfo_dir: String,
}

impl GnomeContainerConfig {
    fn parse(content: &str) -> Result<Self, String> {
        let mut hl_bin = None;
        let mut sysroot = None;
        let mut trampoline_bin = None;
        let mut ca_bundle = None;
        let mut guest_path = None;
        let mut gnome_data_dirs = String::new();
        let mut gnome_config_dirs = String::new();
        let mut gnome_icon_dirs = String::new();
        let mut gio_extra_modules = String::new();
        let mut gi_typelib_path = String::new();
        let mut gst_plugin_system_path = String::new();
        let mut gsettings_overrides_dir = String::new();
        let mut xkb_config_root = String::new();
        let mut spa_plugin_dir = String::new();
        let mut pipewire_module_dir = String::new();
        let mut wireplumber_module_dir = String::new();
        let mut wireplumber_data_dir = String::new();
        let mut wireplumber_config_dir = String::new();
        let mut native_terminfo_dir = String::new();

        for (line_idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                return Err(format!(
                    "gnome-container.conf:{}: expected KEY=VALUE",
                    line_idx + 1
                ));
            };
            let key = key.trim();
            let val = val.trim();
            match key {
                "hl_bin" => hl_bin = Some(PathBuf::from(val)),
                "sysroot" => sysroot = Some(PathBuf::from(val)),
                "trampoline_bin" => trampoline_bin = Some(PathBuf::from(val)),
                "ca_bundle" => ca_bundle = Some(PathBuf::from(val)),
                "guest_path" => guest_path = Some(val.to_owned()),
                "gnome_data_dirs" => gnome_data_dirs = val.to_owned(),
                "gnome_config_dirs" => gnome_config_dirs = val.to_owned(),
                "gnome_icon_dirs" => gnome_icon_dirs = val.to_owned(),
                "gio_extra_modules" => gio_extra_modules = val.to_owned(),
                "gi_typelib_path" => gi_typelib_path = val.to_owned(),
                "gst_plugin_system_path" => gst_plugin_system_path = val.to_owned(),
                "gsettings_overrides_dir" => gsettings_overrides_dir = val.to_owned(),
                "xkb_config_root" => xkb_config_root = val.to_owned(),
                "spa_plugin_dir" => spa_plugin_dir = val.to_owned(),
                "pipewire_module_dir" => pipewire_module_dir = val.to_owned(),
                "wireplumber_module_dir" => wireplumber_module_dir = val.to_owned(),
                "wireplumber_data_dir" => wireplumber_data_dir = val.to_owned(),
                "wireplumber_config_dir" => wireplumber_config_dir = val.to_owned(),
                "native_terminfo_dir" => native_terminfo_dir = val.to_owned(),
                _ => {}
            }
        }

        let req_path = |opt: Option<PathBuf>, name: &str| -> Result<PathBuf, String> {
            match opt {
                Some(p) if !p.as_os_str().is_empty() => Ok(p),
                _ => Err(format!(
                    "gnome-container.conf: missing required key '{name}'"
                )),
            }
        };
        let req_str = |opt: Option<String>, name: &str| -> Result<String, String> {
            match opt {
                Some(s) if !s.is_empty() => Ok(s),
                _ => Err(format!(
                    "gnome-container.conf: missing required key '{name}'"
                )),
            }
        };

        Ok(Self {
            hl_bin: req_path(hl_bin, "hl_bin")?,
            sysroot: req_path(sysroot, "sysroot")?,
            trampoline_bin: req_path(trampoline_bin, "trampoline_bin")?,
            ca_bundle: req_path(ca_bundle, "ca_bundle")?,
            guest_path: req_str(guest_path, "guest_path")?,
            gnome_data_dirs,
            gnome_config_dirs,
            gnome_icon_dirs,
            gio_extra_modules,
            gi_typelib_path,
            gst_plugin_system_path,
            gsettings_overrides_dir,
            xkb_config_root,
            spa_plugin_dir,
            pipewire_module_dir,
            wireplumber_module_dir,
            wireplumber_data_dir,
            wireplumber_config_dir,
            native_terminfo_dir,
        })
    }

    fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
        Self::parse(&raw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CosmicContainerConfig {
    hl_bin: PathBuf,
    sysroot: PathBuf,
    trampoline_bin: PathBuf,
    ca_bundle: PathBuf,
    guest_path: String,
    cosmic_data_dirs: String,
    cosmic_config_dirs: String,
    cosmic_icon_dirs: String,
    dconf_profile: String,
    x11_base_rules_xml: String,
    x11_extra_rules_xml: String,
    xcursor_theme: String,
    xcursor_size: String,
    gio_extra_modules: String,
    gi_typelib_path: String,
    gst_plugin_system_path: String,
    gsettings_overrides_dir: String,
    xkb_config_root: String,
    spa_plugin_dir: String,
    pipewire_module_dir: String,
    wireplumber_module_dir: String,
    wireplumber_data_dir: String,
    wireplumber_config_dir: String,
    native_terminfo_dir: String,
}

impl CosmicContainerConfig {
    fn parse(content: &str) -> Result<Self, String> {
        let mut hl_bin = None;
        let mut sysroot = None;
        let mut trampoline_bin = None;
        let mut ca_bundle = None;
        let mut guest_path = None;
        let mut cosmic_data_dirs = String::new();
        let mut cosmic_config_dirs = String::new();
        let mut cosmic_icon_dirs = String::new();
        let mut dconf_profile = String::new();
        let mut x11_base_rules_xml = String::new();
        let mut x11_extra_rules_xml = String::new();
        let mut xcursor_theme = String::from("Cosmic");
        let mut xcursor_size = String::from("24");
        let mut gio_extra_modules = String::new();
        let mut gi_typelib_path = String::new();
        let mut gst_plugin_system_path = String::new();
        let mut gsettings_overrides_dir = String::new();
        let mut xkb_config_root = String::new();
        let mut spa_plugin_dir = String::new();
        let mut pipewire_module_dir = String::new();
        let mut wireplumber_module_dir = String::new();
        let mut wireplumber_data_dir = String::new();
        let mut wireplumber_config_dir = String::new();
        let mut native_terminfo_dir = String::new();

        for (line_idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                return Err(format!(
                    "cosmic-container.conf:{}: expected KEY=VALUE",
                    line_idx + 1
                ));
            };
            let key = key.trim();
            let val = val.trim();
            match key {
                "hl_bin" => hl_bin = Some(PathBuf::from(val)),
                "sysroot" => sysroot = Some(PathBuf::from(val)),
                "trampoline_bin" => trampoline_bin = Some(PathBuf::from(val)),
                "ca_bundle" => ca_bundle = Some(PathBuf::from(val)),
                "guest_path" => guest_path = Some(val.to_owned()),
                "cosmic_data_dirs" => cosmic_data_dirs = val.to_owned(),
                "cosmic_config_dirs" => cosmic_config_dirs = val.to_owned(),
                "cosmic_icon_dirs" => cosmic_icon_dirs = val.to_owned(),
                "dconf_profile" => dconf_profile = val.to_owned(),
                "x11_base_rules_xml" => x11_base_rules_xml = val.to_owned(),
                "x11_extra_rules_xml" => x11_extra_rules_xml = val.to_owned(),
                "xcursor_theme" if !val.is_empty() => xcursor_theme = val.to_owned(),
                "xcursor_size" if !val.is_empty() => xcursor_size = val.to_owned(),
                "gio_extra_modules" => gio_extra_modules = val.to_owned(),
                "gi_typelib_path" => gi_typelib_path = val.to_owned(),
                "gst_plugin_system_path" => gst_plugin_system_path = val.to_owned(),
                "gsettings_overrides_dir" => gsettings_overrides_dir = val.to_owned(),
                "xkb_config_root" => xkb_config_root = val.to_owned(),
                "spa_plugin_dir" => spa_plugin_dir = val.to_owned(),
                "pipewire_module_dir" => pipewire_module_dir = val.to_owned(),
                "wireplumber_module_dir" => wireplumber_module_dir = val.to_owned(),
                "wireplumber_data_dir" => wireplumber_data_dir = val.to_owned(),
                "wireplumber_config_dir" => wireplumber_config_dir = val.to_owned(),
                "native_terminfo_dir" => native_terminfo_dir = val.to_owned(),
                _ => {}
            }
        }

        let req_path = |opt: Option<PathBuf>, name: &str| -> Result<PathBuf, String> {
            match opt {
                Some(p) if !p.as_os_str().is_empty() => Ok(p),
                _ => Err(format!(
                    "cosmic-container.conf: missing required key '{name}'"
                )),
            }
        };
        let req_str = |opt: Option<String>, name: &str| -> Result<String, String> {
            match opt {
                Some(s) if !s.is_empty() => Ok(s),
                _ => Err(format!(
                    "cosmic-container.conf: missing required key '{name}'"
                )),
            }
        };

        Ok(Self {
            hl_bin: req_path(hl_bin, "hl_bin")?,
            sysroot: req_path(sysroot, "sysroot")?,
            trampoline_bin: req_path(trampoline_bin, "trampoline_bin")?,
            ca_bundle: req_path(ca_bundle, "ca_bundle")?,
            guest_path: req_str(guest_path, "guest_path")?,
            cosmic_data_dirs,
            cosmic_config_dirs,
            cosmic_icon_dirs,
            dconf_profile,
            x11_base_rules_xml,
            x11_extra_rules_xml,
            xcursor_theme,
            xcursor_size,
            gio_extra_modules,
            gi_typelib_path,
            gst_plugin_system_path,
            gsettings_overrides_dir,
            xkb_config_root,
            spa_plugin_dir,
            pipewire_module_dir,
            wireplumber_module_dir,
            wireplumber_data_dir,
            wireplumber_config_dir,
            native_terminfo_dir,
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
    LaunchKdeContainer {
        config_override: Option<PathBuf>,
        session: PathBuf,
        command: Vec<OsString>,
    },
    LaunchGnomeContainer {
        config_override: Option<PathBuf>,
        session: PathBuf,
        command: Vec<OsString>,
    },
    LaunchCosmicContainer {
        config_override: Option<PathBuf>,
        session: PathBuf,
        command: Vec<OsString>,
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

fn default_config_path_named(exe: &Path, filename: &str) -> Option<PathBuf> {
    Some(
        exe.parent()?
            .parent()?
            .join("share/darwin-subsystem-linux")
            .join(filename),
    )
}

fn default_config_path(canonical_exe: &Path) -> Option<PathBuf> {
    default_config_path_named(canonical_exe, "host-runner.conf")
}

fn resolve_config_path(
    config_override: Option<PathBuf>,
    env_config: Option<OsString>,
    canonical_exe: &Path,
    raw_exe: Option<&Path>,
    filename: &str,
) -> Option<PathBuf> {
    if let Some(path) = config_override {
        return Some(path);
    }
    if let Some(env_val) = env_config.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(env_val));
    }
    let canonical_candidate = default_config_path_named(canonical_exe, filename);
    if canonical_candidate.as_deref().is_some_and(Path::is_file) {
        return canonical_candidate;
    }
    if let Some(raw_candidate) = raw_exe.and_then(|p| default_config_path_named(p, filename))
        && raw_candidate.is_file()
    {
        return Some(raw_candidate);
    }
    canonical_candidate
}

struct SessionRunnerArgs {
    config_override: Option<PathBuf>,
    session: PathBuf,
    command: Vec<OsString>,
}

fn parse_session_runner_args(
    prog_name: &str,
    args: &[OsString],
) -> Result<SessionRunnerArgs, (u8, String)> {
    let usage = || {
        (
            2,
            format!("Usage: {prog_name} [--config <path>] <session> <program> [args...]"),
        )
    };
    let mut idx = 0usize;
    let mut config_override = None;
    if let Some(arg) = args.get(idx) {
        if arg == "--config" {
            let Some(val) = args.get(idx + 1) else {
                return Err(usage());
            };
            config_override = Some(PathBuf::from(val));
            idx += 2;
        } else if let Some(rest) = arg.as_bytes().strip_prefix(b"--config=") {
            config_override = Some(PathBuf::from(OsStr::from_bytes(rest)));
            idx += 1;
        }
    }
    let Some(session_arg) = args.get(idx) else {
        return Err(usage());
    };
    let cmd_args = &args[idx + 1..];
    if cmd_args.is_empty() {
        return Err(usage());
    }
    Ok(SessionRunnerArgs {
        config_override,
        session: PathBuf::from(session_arg),
        command: cmd_args.to_vec(),
    })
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
            let parsed = parse_session_runner_args("wc-hl-host-runner", args)?;
            Ok(DispatchAction::LaunchHost {
                config_override: parsed.config_override,
                session_override: Some(parsed.session),
                target: LaunchTarget::Command(parsed.command),
            })
        }
        "wc-hl-container-runner" => {
            let parsed = parse_session_runner_args("wc-hl-container-runner", args)?;
            Ok(DispatchAction::LaunchKdeContainer {
                config_override: parsed.config_override,
                session: parsed.session,
                command: parsed.command,
            })
        }
        "wc-hl-gnome-runner" => {
            let parsed = parse_session_runner_args("wc-hl-gnome-runner", args)?;
            Ok(DispatchAction::LaunchGnomeContainer {
                config_override: parsed.config_override,
                session: parsed.session,
                command: parsed.command,
            })
        }
        p if p == "wc-hl-cosmic-runner" || p.ends_with("wc-hl-cosmic-runner") => {
            let parsed = parse_session_runner_args("wc-hl-cosmic-runner", args)?;
            Ok(DispatchAction::LaunchCosmicContainer {
                config_override: parsed.config_override,
                session: parsed.session,
                command: parsed.command,
            })
        }
        _ => {
            let mut idx = 0usize;
            let mut config_override = None;
            let mut session_override = None;
            while let Some(arg) = args.get(idx) {
                if arg == "--cosmic-container" {
                    let parsed = parse_session_runner_args("wc-hl-cosmic-runner", &args[idx + 1..])?;
                    return Ok(DispatchAction::LaunchCosmicContainer {
                        config_override: parsed.config_override.or(config_override),
                        session: parsed.session,
                        command: parsed.command,
                    });
                } else if arg == "--config" {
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

/// Real OS user/group identity matching `id -u`, `id -g`, `id -un`, `id -gn`, and `$HOME`.
/// Prefers `getpwuid_r`/`getgrgid_r` over `USER` for container `/etc/passwd` and `/etc/group`.
fn real_user_identity(env_user: Option<String>, env_home: Option<OsString>) -> UserIdentity {
    // SAFETY: `geteuid` is thread-safe, always succeeds, and takes no pointers.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: `getegid` is thread-safe, always succeeds, and takes no pointers.
    let gid = unsafe { libc::getegid() };
    let pw = lookup_passwd(uid);

    let user = pw
        .as_ref()
        .map(|(name, _)| name.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| env_user.filter(|s| !s.is_empty()))
        .unwrap_or_else(|| uid.to_string());
    let group = lookup_group(gid)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| user.clone());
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

fn validate_existing_session_dir(session: &Path, uid: u32) -> io::Result<()> {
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
    Ok(())
}

fn ensure_mountpoint_file(path: &Path) {
    if fs::symlink_metadata(path).is_ok() {
        return;
    }
    let _ = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path);
}

fn is_unix_socket(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.file_type().is_socket())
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

fn filter_resolv_conf_opt(raw: &str) -> Option<String> {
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
    has_nameserver.then_some(out)
}

#[cfg(test)]
fn filter_resolv_conf(raw: &str) -> String {
    filter_resolv_conf_opt(raw).unwrap_or_else(|| DEFAULT_RESOLV_CONF.to_owned())
}

fn parse_scutil_dns(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut seen: Vec<&str> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("nameserver[") else {
            continue;
        };
        let Some((idx_str, rhs)) = rest.split_once(']') else {
            continue;
        };
        if idx_str.is_empty() || !idx_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Some(after_colon) = rhs.trim_start().strip_prefix(':') else {
            continue;
        };
        if let Some(ns) = after_colon.split_whitespace().last()
            && !ns.is_empty()
            && !seen.contains(&ns)
        {
            seen.push(ns);
            out.push_str("nameserver ");
            out.push_str(ns);
            out.push('\n');
        }
    }
    (!out.is_empty()).then_some(out)
}

fn ensure_resolv_conf_with_scutil(
    dir: &Path,
    sources: &[&Path],
    scutil_bin: Option<&Path>,
) -> io::Result<()> {
    let dest = dir.join("resolv.conf");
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

    let from_file = active_src
        .and_then(|src| fs::read_to_string(src).ok())
        .and_then(|raw| filter_resolv_conf_opt(&raw));

    let content = match from_file {
        Some(c) => c,
        None => scutil_bin
            .filter(|p| p.is_file())
            .and_then(|p| Command::new(p).arg("--dns").output().ok())
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .and_then(|raw| parse_scutil_dns(&raw))
            .unwrap_or_else(|| DEFAULT_RESOLV_CONF.to_owned()),
    };
    atomic_write_file(&dest, content.as_bytes(), 0o644)
}

fn ensure_resolv_conf(session: &Path, sources: &[&Path]) -> io::Result<()> {
    ensure_resolv_conf_with_scutil(session, sources, None)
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

fn extract_iana_timezone(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let (_, after) = raw.rsplit_once("zoneinfo/")?;
    let trimmed = after.trim_start_matches('/');
    let zone = trimmed
        .strip_prefix("posix/")
        .or_else(|| trimmed.strip_prefix("right/"))
        .unwrap_or(trimmed);
    if zone.is_empty()
        || zone.starts_with('/')
        || zone.ends_with('/')
        || zone.contains("..")
        || zone.contains("//")
    {
        return None;
    }
    if !zone
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.'))
    {
        return None;
    }
    Some(zone.to_owned())
}

/// Resolves the host's `/etc/localtime` file and extracts an IANA timezone name
/// (e.g. `"Asia/Taipei"` from `/var/db/timezone/zoneinfo/Asia/Taipei`) when present.
fn detect_host_timezone(localtime_path: &Path) -> Option<(PathBuf, Option<String>)> {
    let resolved = fs::canonicalize(localtime_path).ok()?;
    if !fs::metadata(&resolved).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let iana = fs::read_link(localtime_path)
        .ok()
        .and_then(|target| extract_iana_timezone(&target))
        .or_else(|| extract_iana_timezone(&resolved));
    Some((resolved, iana))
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
    localtime_path: &'a Path,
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
    let mut binds = build_binds(&req.cfg.sysroot, req.session, &req.id.home, req.id.uid);
    let host_tz = detect_host_timezone(req.localtime_path);
    if let Some((ref localtime_src, _)) = host_tz {
        binds.push(join_bind(localtime_src, "/etc/localtime", true));
    }
    let dictation_host_dir = req
        .id
        .home
        .join("Library/Application Support/org.dictationapi.dictation-api");
    let has_host_dictation = dictation_host_dir.is_dir();
    if has_host_dictation {
        let dictation_mount = req.session.join("dictation-api");
        if !dictation_mount.is_dir() {
            fs::create_dir_all(&dictation_mount)
                .map_err(|e| format!("failed to create dictation-api mountpoint: {e}"))?;
        }
        let _ = fs::set_permissions(&dictation_mount, fs::Permissions::from_mode(0o700));
        binds.push(join_bind(
            &dictation_host_dir,
            &format!("{guest_runtime}/dictation-api"),
            true,
        ));
    }
    let has_host_pipewire = is_unix_socket(&req.session.join("pipewire-0"));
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
    let home_icons_dir = format!("{home_str}/.local/share/icons");

    let xdg_data_dirs = join_colon_paths(&[
        "/usr/share/waycompose",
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
    cmd.env_remove("WC_DSL_CONFIG");
    cmd.env_remove("QML_IMPORT_PATH");
    cmd.env_remove("QML2_IMPORT_PATH");
    cmd.env_remove("QT_QML_IMPORT_PATH");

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
        .env("NIXPKGS_QT6_QML_IMPORT_PATH", &req.cfg.plasma_qml_paths)
        .env("QML_FORCE_DISK_CACHE", "1")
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
        .env("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
        .env("NIX_SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
        .env("SSL_CERT_DIR", "/etc/ssl/certs")
        .env("TZDIR", "/usr/share/zoneinfo")
        .env("SV_DRM_NODE", "/dev/dri/renderD128")
        .env("PATH", &req.cfg.guest_path);

    if non_empty("TZ").is_none()
        && let Some((_, Some(iana_tz))) = host_tz
    {
        cmd.env("TZ", iana_tz);
    }

    if has_host_dictation && non_empty("DICTATION_API_HOME").is_none() {
        cmd.env("DICTATION_API_HOME", format!("{guest_runtime}/dictation-api"));
    }

    if has_host_pipewire {
        if non_empty("PIPEWIRE_RUNTIME_DIR").is_none() {
            cmd.env("PIPEWIRE_RUNTIME_DIR", &guest_runtime);
        }
        if non_empty("PIPEWIRE_REMOTE").is_none() {
            cmd.env("PIPEWIRE_REMOTE", "pipewire-0");
        }
    }

    for (key, val) in socket_updates {
        cmd.env(key, val);
    }

    Ok(cmd)
}

fn ensure_home_xdg_dirs(home: &Path) -> io::Result<()> {
    for sub in [".config", ".local/share", ".local/state", ".cache"] {
        let dir = home.join(sub);
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
        }
    }
    Ok(())
}

fn ensure_kde_dirs(kde_root: &Path, kde_runtime: &Path, home: &Path, uid: u32) -> io::Result<()> {
    let user_run = format!("run/user/{uid}");
    for sub in [
        "tmp",
        "shm",
        "runtime",
        "var/lib",
        "var/log",
        "binfmt",
        user_run.as_str(),
        "run/dbus",
        "run/cups",
        "run/log/journal",
        "run/systemd/system",
        "run/opengl-driver",
        "run/current-system",
        "run/wrappers",
        "run/waycompose-host",
    ] {
        let dir = kde_root.join(sub);
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
        }
    }
    ensure_home_xdg_dirs(home)?;
    let _ = fs::set_permissions(kde_runtime, fs::Permissions::from_mode(0o700));
    Ok(())
}

fn ensure_kde_passwd_group(kde_root: &Path, id: &UserIdentity) -> io::Result<()> {
    let sig_path = kde_root.join(".id.sig");
    let passwd_path = kde_root.join("passwd");
    let group_path = kde_root.join("group");
    let expected_sig = format!("{}:{}:{}:{}:/home/user", id.user, id.group, id.uid, id.gid);

    if passwd_path.is_file()
        && group_path.is_file()
        && fs::read_to_string(&sig_path)
            .map(|s| s.trim_end_matches(['\r', '\n']) == expected_sig)
            .unwrap_or(false)
    {
        return Ok(());
    }

    let passwd_content = format!(
        "root:x:0:0:root:/root:/bin/sh\n{user}:x:{uid}:{gid}:{user}:/home/user:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n",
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

struct KdeLaunchRequest<'a> {
    cfg: &'a KdeContainerConfig,
    id: &'a UserIdentity,
    session: &'a Path,
    command: &'a [OsString],
    resolv_sources: &'a [&'a Path],
    localtime_path: &'a Path,
    scutil_bin: Option<&'a Path>,
    ncpu: usize,
}

fn prepare_kde_container_command<F>(req: &KdeLaunchRequest<'_>, env_get: F) -> Result<Command, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    if req.command.is_empty() {
        return Err("missing command to execute".to_owned());
    }
    validate_existing_session_dir(req.session, req.id.uid)
        .map_err(|e| format!("invalid session directory '{}': {e}", req.session.display()))?;

    let kde_root = req.session.join("kde");
    let kde_runtime = kde_root.join("runtime");
    let kde_drm_mode = !matches!(
        env_get("WC_KWIN_BACKEND").as_deref().and_then(OsStr::to_str),
        Some(v) if v.eq_ignore_ascii_case("wayland")
    );

    ensure_kde_dirs(&kde_root, &kde_runtime, &req.id.home, req.id.uid)
        .map_err(|e| format!("failed to prepare KDE container dirs: {e}"))?;
    // Populate DRM/seat udev metadata in BOTH DRM and nested Wayland modes so
    // libudev + drmGetDevices2 discover /dev/dri/renderD128 automatically
    // without KWIN_RENDER_NODES.
    ensure_seat_udev_db(&kde_root)
        .map_err(|e| format!("failed to populate KDE udev database: {e}"))?;
    ensure_kde_passwd_group(&kde_root, req.id)
        .map_err(|e| format!("failed to generate KDE passwd/group: {e}"))?;
    ensure_resolv_conf_with_scutil(&kde_root, req.resolv_sources, req.scutil_bin)
        .map_err(|e| format!("failed to generate KDE resolv.conf: {e}"))?;
    ensure_sys_cpu(&kde_root.join("sys-cpu"), req.ncpu)
        .map_err(|e| format!("failed to generate KDE sys-cpu topology: {e}"))?;

    let non_empty = |key: &str| -> Option<OsString> { env_get(key).filter(|v| !v.is_empty()) };
    let guest_runtime = format!("/run/user/{}", req.id.uid);

    let mut binds = vec![
        join_bind(&req.cfg.sysroot.join("home"), "/home", true),
        join_bind(&req.id.home, "/home/user", false),
        join_bind(&kde_root.join("run"), "/run", false),
        join_bind(&kde_runtime, &guest_runtime, false),
        join_bind(&kde_root.join("shm"), "/dev/shm", false),
        join_bind(&kde_root.join("tmp"), "/tmp", false),
        join_bind(&kde_root.join("tmp"), "/var/tmp", false),
        join_bind(&kde_root.join("var/lib"), "/var/lib", false),
        join_bind(&kde_root.join("var/log"), "/var/log", false),
        join_bind(&req.cfg.sysroot.join("dev/dri"), "/dev/dri", true),
    ];
    if kde_drm_mode {
        binds.push(join_bind(&req.cfg.sysroot.join("dev/input"), "/dev/input", true));
    }
    binds.extend([
        join_bind(&req.cfg.sysroot.join("sys"), "/sys", true),
        join_bind(&kde_root.join("sys-cpu"), "/sys/devices/system/cpu", true),
        join_bind(
            &req.cfg.sysroot.join("run/opengl-driver"),
            "/run/opengl-driver",
            true,
        ),
        join_bind(
            &req.cfg.sysroot.join("run/current-system"),
            "/run/current-system",
            true,
        ),
        join_bind(&req.cfg.sysroot.join("run/wrappers"), "/run/wrappers", true),
        join_bind(&req.cfg.sysroot.join("etc"), "/etc", true),
        join_bind(&kde_root.join("passwd"), "/etc/passwd", true),
        join_bind(&kde_root.join("group"), "/etc/group", true),
        join_bind(&kde_root.join("resolv.conf"), "/etc/resolv.conf", true),
        join_bind(&req.cfg.sysroot.join("usr"), "/usr", true),
        join_bind(&req.cfg.sysroot.join("bin"), "/bin", true),
        OsString::from("/nix/store:/nix/store:ro"),
    ]);

    let host_tz = detect_host_timezone(req.localtime_path);
    if let Some((ref localtime_src, _)) = host_tz {
        binds.push(join_bind(localtime_src, "/etc/localtime", true));
    }

    let waycompose_host_dir = kde_root.join("run/waycompose-host");
    for ep in KDE_HOST_ENDPOINTS {
        let ep_src = req.session.join(ep);
        if fs::metadata(&ep_src).is_ok() {
            ensure_mountpoint_file(&waycompose_host_dir.join(ep));
            binds.push(join_bind(&ep_src, &format!("/run/waycompose-host/{ep}"), false));
        }
    }

    let pulse_src = req.session.join("pulse");
    let has_pulse = pulse_src.is_dir();
    let host_pulse_sentinel = kde_runtime.join(".wc-host-pulse");
    if has_pulse {
        let pulse_dst = kde_runtime.join("pulse");
        if !pulse_dst.is_dir() {
            fs::create_dir_all(&pulse_dst)
                .map_err(|e| format!("failed to create KDE pulse mountpoint: {e}"))?;
        }
        let _ = fs::write(&host_pulse_sentinel, b"1\n");
        binds.push(join_bind(
            &pulse_src,
            &format!("{guest_runtime}/pulse"),
            false,
        ));
    } else {
        let _ = fs::remove_file(&host_pulse_sentinel);
    }

    let host_pipewire = req.session.join("pipewire-0");
    let has_host_pipewire = is_unix_socket(&host_pipewire);
    let host_pw_sentinel = kde_runtime.join(".wc-host-pipewire");
    if has_host_pipewire {
        ensure_mountpoint_file(&kde_runtime.join("pipewire-0"));
        let _ = fs::write(&host_pw_sentinel, b"1\n");
        binds.push(join_bind(
            &host_pipewire,
            &format!("{guest_runtime}/pipewire-0"),
            false,
        ));
    } else {
        let _ = fs::remove_file(&host_pw_sentinel);
    }

    let kde_dictation_dir = kde_runtime.join("dictation-api");
    if !kde_dictation_dir.is_dir() {
        fs::create_dir_all(&kde_dictation_dir)
            .map_err(|e| format!("failed to create KDE dictation-api dir: {e}"))?;
    }
    let _ = fs::set_permissions(&kde_dictation_dir, fs::Permissions::from_mode(0o700));

    let host_path = non_empty("HL_HOST_PATH")
        .or_else(|| env_get("PATH"))
        .unwrap_or_default();
    let xdg_data_dirs = join_colon_paths(&[
        "/usr/share/waycompose",
        req.cfg.plasma_data_dirs.as_str(),
        "/usr/share",
    ]);
    let xdg_config_dirs = join_colon_paths(&[req.cfg.plasma_config_dirs.as_str(), "/etc/xdg"]);
    let xcursor_path = join_colon_paths(&[
        "/home/user/.local/share/icons",
        req.cfg.plasma_icon_dirs.as_str(),
        "/usr/share/icons",
    ]);
    let terminfo_dirs =
        join_colon_paths(&["/usr/share/terminfo", req.cfg.native_terminfo_dir.as_str()]);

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
    .args(["--guest-home", "/home/user", "--guest-cwd", "/home/user"]);

    for bind in binds {
        cmd.arg("--bind").arg(bind);
    }
    cmd.args(req.command);

    for key in UNSET_ENV_VARS {
        cmd.env_remove(key);
    }
    cmd.env_remove("WC_DSL_CONFIG");
    cmd.env_remove("QML_IMPORT_PATH");
    cmd.env_remove("QML2_IMPORT_PATH");
    cmd.env_remove("QT_QML_IMPORT_PATH");

    cmd.env("USER", &req.id.user)
        .env("LOGNAME", &req.id.user)
        .env("SHELL", "/bin/bash")
        .env("HL_BINFMT_MIRROR_ROOT", kde_root.join("binfmt"))
        .env("HL_ELF_TRAMPOLINE", &req.cfg.trampoline_bin)
        .env("HL_HOST_PATH", host_path)
        .env("XDG_RUNTIME_DIR", &guest_runtime)
        .env("TMPDIR", "/tmp")
        .env("XDG_CONFIG_HOME", "/home/user/.config")
        .env("XDG_DATA_HOME", "/home/user/.local/share")
        .env("XDG_STATE_HOME", "/home/user/.local/state")
        .env("XDG_CACHE_HOME", "/home/user/.cache")
        .env("XDG_DATA_DIRS", xdg_data_dirs)
        .env("XDG_CONFIG_DIRS", xdg_config_dirs)
        .env("QT_PLUGIN_PATH", &req.cfg.plasma_plugin_paths)
        .env("NIXPKGS_QT6_QML_IMPORT_PATH", &req.cfg.plasma_qml_paths)
        .env("QML_FORCE_DISK_CACHE", "1")
        .env("XCURSOR_PATH", xcursor_path)
        .env(
            "XCURSOR_THEME",
            non_empty("XCURSOR_THEME").unwrap_or_else(|| OsString::from("breeze_cursors")),
        )
        .env(
            "XCURSOR_SIZE",
            non_empty("XCURSOR_SIZE").unwrap_or_else(|| OsString::from("24")),
        )
        .env(
            "XDG_SEAT",
            non_empty("XDG_SEAT").unwrap_or_else(|| OsString::from("seat0")),
        )
        .env(
            "XDG_VTNR",
            non_empty("XDG_VTNR").unwrap_or_else(|| {
                OsString::from(if kde_drm_mode { "0" } else { "1" })
            }),
        )
        .env(
            "XDG_SESSION_ID",
            if kde_drm_mode {
                resolve_session_id(&kde_root, env_get("XDG_SESSION_ID"))
            } else {
                non_empty("XDG_SESSION_ID").unwrap_or_else(|| OsString::from("1"))
            },
        )
        .env(
            "XDG_SESSION_CLASS",
            non_empty("XDG_SESSION_CLASS").unwrap_or_else(|| OsString::from("user")),
        )
        .env("XDG_SESSION_TYPE", "wayland")
        .env("XDG_SESSION_DESKTOP", "KDE")
        .env("XDG_CURRENT_DESKTOP", "KDE")
        .env("XDG_MENU_PREFIX", "plasma-")
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            non_empty("DBUS_SESSION_BUS_ADDRESS")
                .unwrap_or_else(|| OsString::from(format!("unix:path={guest_runtime}/bus"))),
        )
        .env(
            "CUPS_SERVER",
            non_empty("CUPS_SERVER").unwrap_or_else(|| OsString::from("/run/cups/cups.sock")),
        )
        .env(
            "DICTATION_API_HOME",
            non_empty("DICTATION_API_HOME")
                .unwrap_or_else(|| OsString::from(format!("{guest_runtime}/dictation-api"))),
        )
        .env("KDE_FULL_SESSION", "true")
        .env("KDE_SESSION_VERSION", "6")
        .env("KDE_SESSION_UID", req.id.uid.to_string())
        .env("QT_WAYLAND_RECONNECT", "1")
        .env("XKB_CONFIG_ROOT", &req.cfg.xkb_config_root)
        .env("SPA_PLUGIN_DIR", &req.cfg.spa_plugin_dir)
        .env("PIPEWIRE_MODULE_DIR", &req.cfg.pipewire_module_dir)
        .env("TERMINFO_DIRS", terminfo_dirs)
        .env(
            "TERM",
            non_empty("TERM").unwrap_or_else(|| OsString::from("xterm-256color")),
        )
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .env("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
        .env("NIX_SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
        .env("SSL_CERT_DIR", "/etc/ssl/certs")
        .env("TZDIR", "/usr/share/zoneinfo")
        .env("SV_DRM_NODE", "/dev/dri/renderD128")
        .env("PATH", &req.cfg.guest_path);

    if non_empty("TZ").is_none()
        && let Some((_, Some(iana_tz))) = host_tz
    {
        cmd.env("TZ", iana_tz);
    }

    if has_pulse {
        cmd.env("PULSE_SERVER", format!("unix:{guest_runtime}/pulse/native"))
            .env("PULSE_COOKIE", format!("{guest_runtime}/pulse/cookie"));
    } else {
        cmd.env_remove("PULSE_SERVER").env_remove("PULSE_COOKIE");
    }

    if has_host_pipewire {
        cmd.env("PIPEWIRE_RUNTIME_DIR", &guest_runtime)
            .env("PIPEWIRE_REMOTE", "pipewire-0");
    }

    Ok(cmd)
}

fn ensure_gnome_dirs(
    gnome_root: &Path,
    gnome_runtime: &Path,
    home: &Path,
    uid: u32,
) -> io::Result<()> {
    let user_run = format!("run/user/{uid}");
    for sub in [
        "runtime",
        "tmp",
        "shm",
        "binfmt",
        user_run.as_str(),
        "run/dbus",
        "run/cups",
        "run/log/journal",
        "run/udev/data",
        "run/udev/tags/seat",
        "run/udev/tags/master-of-seat",
        "run/udev/tags/uaccess",
        "run/systemd/system",
        "run/opengl-driver",
        "run/current-system",
        "run/wrappers",
        "run/waycompose-host",
        "var/lib/AccountsService/users",
        "var/lib/AccountsService/icons",
        "var/lib/upower",
        "var/lib/polkit-1",
        "var/log",
    ] {
        let dir = gnome_root.join(sub);
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
        }
    }
    ensure_home_xdg_dirs(home)?;
    let _ = fs::set_permissions(gnome_runtime, fs::Permissions::from_mode(0o700));
    Ok(())
}

fn ensure_seat_udev_db(container_root: &Path) -> io::Result<()> {
    for sub in [
        "run/udev/data",
        "run/udev/tags/seat",
        "run/udev/tags/master-of-seat",
        "run/udev/tags/uaccess",
    ] {
        let dir = container_root.join(sub);
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
        }
    }
    let data_dir = container_root.join("run/udev/data");
    for &(name, body) in SEAT_UDEV_DATA_FILES {
        let dest = data_dir.join(name);
        if !dest.is_file() {
            atomic_write_file(&dest, body.as_bytes(), 0o644)?;
        }
    }
    for rel in SEAT_UDEV_TOUCH_FILES {
        ensure_mountpoint_file(&container_root.join(rel));
    }
    Ok(())
}

fn ensure_gnome_passwd_group_shadow(
    gnome_root: &Path,
    sysroot: &Path,
    id: &UserIdentity,
) -> io::Result<()> {
    let sig_path = gnome_root.join(".id.sig");
    let passwd_path = gnome_root.join("passwd");
    let group_path = gnome_root.join("group");
    let shadow_path = gnome_root.join("shadow");
    let expected_sig = format!(
        "{}:{}:{}:{}:{}",
        sysroot.display(),
        id.user,
        id.group,
        id.uid,
        id.gid
    );

    if passwd_path.is_file()
        && group_path.is_file()
        && shadow_path.is_file()
        && fs::read_to_string(&sig_path)
            .map(|s| s.trim_end_matches(['\r', '\n']) == expected_sig)
            .unwrap_or(false)
    {
        return Ok(());
    }

    let mut passwd_bytes = fs::read(sysroot.join("etc/passwd"))?;
    if id.uid != 0 {
        let line = format!(
            "{user}:x:{uid}:{gid}:{user}:/home/user:/bin/bash\n",
            user = id.user,
            uid = id.uid,
            gid = id.gid,
        );
        passwd_bytes.extend_from_slice(line.as_bytes());
    }

    let mut group_bytes = fs::read(sysroot.join("etc/group"))?;
    if id.gid != 0 {
        let line = format!(
            "{group}:x:{gid}:{user}\n",
            group = id.group,
            gid = id.gid,
            user = id.user,
        );
        group_bytes.extend_from_slice(line.as_bytes());
    }

    let mut shadow_bytes = fs::read(sysroot.join("etc/shadow"))?;
    if id.uid != 0 {
        let line = format!("{user}:!:20000:0:99999:7:::\n", user = id.user);
        shadow_bytes.extend_from_slice(line.as_bytes());
    }

    let sig_content = format!("{expected_sig}\n");
    atomic_write_file(&passwd_path, &passwd_bytes, 0o644)?;
    atomic_write_file(&group_path, &group_bytes, 0o644)?;
    atomic_write_file(&shadow_path, &shadow_bytes, 0o644)?;
    atomic_write_file(&sig_path, sig_content.as_bytes(), 0o644)?;
    Ok(())
}

fn resolve_session_id(container_root: &Path, env_session_id: Option<OsString>) -> OsString {
    if let Some(val) = env_session_id.filter(|v| !v.is_empty()) {
        return val;
    }
    let session_id_file = container_root.join("run/waycompose-session-id");
    if session_id_file.is_file()
        && let Ok(raw) = fs::read_to_string(&session_id_file)
    {
        let stripped: String = raw.chars().filter(|&c| c != '\r' && c != '\n').collect();
        if !stripped.is_empty() {
            return OsString::from(stripped);
        }
    }
    OsString::from("1")
}

struct GnomeLaunchRequest<'a> {
    cfg: &'a GnomeContainerConfig,
    id: &'a UserIdentity,
    session: &'a Path,
    command: &'a [OsString],
    resolv_sources: &'a [&'a Path],
    localtime_path: &'a Path,
    scutil_bin: Option<&'a Path>,
    ncpu: usize,
}

fn prepare_gnome_container_command<F>(
    req: &GnomeLaunchRequest<'_>,
    env_get: F,
) -> Result<Command, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    if req.command.is_empty() {
        return Err("missing command to execute".to_owned());
    }
    validate_existing_session_dir(req.session, req.id.uid)
        .map_err(|e| format!("invalid session directory '{}': {e}", req.session.display()))?;

    let gnome_root = req.session.join("gnome");
    let gnome_runtime = gnome_root.join("runtime");

    ensure_gnome_dirs(&gnome_root, &gnome_runtime, &req.id.home, req.id.uid)
        .map_err(|e| format!("failed to prepare GNOME container dirs: {e}"))?;
    ensure_sys_cpu(&gnome_root.join("sys-cpu"), req.ncpu)
        .map_err(|e| format!("failed to generate GNOME sys-cpu topology: {e}"))?;
    ensure_seat_udev_db(&gnome_root)
        .map_err(|e| format!("failed to populate GNOME udev database: {e}"))?;
    ensure_gnome_passwd_group_shadow(&gnome_root, &req.cfg.sysroot, req.id)
        .map_err(|e| format!("failed to generate GNOME passwd/group/shadow: {e}"))?;
    ensure_resolv_conf_with_scutil(&gnome_root, req.resolv_sources, req.scutil_bin)
        .map_err(|e| format!("failed to generate GNOME resolv.conf: {e}"))?;

    let non_empty = |key: &str| -> Option<OsString> { env_get(key).filter(|v| !v.is_empty()) };
    let guest_runtime = format!("/run/user/{}", req.id.uid);

    let mut binds = vec![
        join_bind(&req.cfg.sysroot.join("home"), "/home", true),
        join_bind(&req.id.home, "/home/user", false),
        join_bind(&gnome_root.join("run"), "/run", false),
        join_bind(&gnome_runtime, &guest_runtime, false),
        join_bind(&gnome_root.join("shm"), "/dev/shm", false),
        join_bind(&gnome_root.join("tmp"), "/tmp", false),
        join_bind(&gnome_root.join("tmp"), "/var/tmp", false),
        join_bind(&gnome_root.join("var/lib"), "/var/lib", false),
        join_bind(&gnome_root.join("var/log"), "/var/log", false),
        join_bind(&req.cfg.sysroot.join("dev/dri"), "/dev/dri", true),
        join_bind(&req.cfg.sysroot.join("dev/input"), "/dev/input", true),
        join_bind(&req.cfg.sysroot.join("sys"), "/sys", true),
        join_bind(&gnome_root.join("sys-cpu"), "/sys/devices/system/cpu", true),
        join_bind(
            &req.cfg.sysroot.join("run/opengl-driver"),
            "/run/opengl-driver",
            true,
        ),
        join_bind(
            &req.cfg.sysroot.join("run/current-system"),
            "/run/current-system",
            true,
        ),
        join_bind(&req.cfg.sysroot.join("run/wrappers"), "/run/wrappers", true),
        join_bind(&req.cfg.sysroot.join("etc"), "/etc", true),
        join_bind(&gnome_root.join("passwd"), "/etc/passwd", true),
        join_bind(&gnome_root.join("group"), "/etc/group", true),
        join_bind(&gnome_root.join("shadow"), "/etc/shadow", true),
        join_bind(&gnome_root.join("resolv.conf"), "/etc/resolv.conf", true),
        join_bind(
            &req.cfg.ca_bundle,
            "/etc/ssl/certs/ca-certificates.crt",
            true,
        ),
        join_bind(&req.cfg.ca_bundle, "/etc/ssl/certs/ca-bundle.crt", true),
        join_bind(&req.cfg.sysroot.join("usr"), "/usr", true),
        join_bind(&req.cfg.sysroot.join("bin"), "/bin", true),
        OsString::from("/nix/store:/nix/store:ro"),
    ];

    let host_tz = detect_host_timezone(req.localtime_path);
    if let Some((ref localtime_src, _)) = host_tz {
        binds.push(join_bind(localtime_src, "/etc/localtime", true));
    }

    let waycompose_host_dir = gnome_root.join("run/waycompose-host");
    for ep in GNOME_HOST_ENDPOINTS {
        let ep_src = req.session.join(ep);
        if fs::metadata(&ep_src).is_ok() {
            ensure_mountpoint_file(&waycompose_host_dir.join(ep));
            binds.push(join_bind(&ep_src, &format!("/run/waycompose-host/{ep}"), false));
        }
    }

    let mgr_sock = gnome_root.join("wc-hl-gnome.mgr.sock");
    let has_mgr_sock = is_unix_socket(&mgr_sock);
    if has_mgr_sock {
        ensure_mountpoint_file(&waycompose_host_dir.join("wc-hl-gnome.mgr.sock"));
        binds.push(join_bind(
            &mgr_sock,
            "/run/waycompose-host/wc-hl-gnome.mgr.sock",
            false,
        ));
    }

    let bridge_sock = gnome_root.join("gnome-window-bridge.sock");
    if is_unix_socket(&bridge_sock) {
        ensure_mountpoint_file(&waycompose_host_dir.join("gnome-window-bridge.sock"));
        binds.push(join_bind(
            &bridge_sock,
            "/run/waycompose-host/gnome-window-bridge.sock",
            false,
        ));
    }

    let pulse_src = req.session.join("pulse");
    let has_pulse = pulse_src.is_dir();
    let host_pulse_sentinel = gnome_runtime.join(".wc-host-pulse");
    if has_pulse {
        let pulse_dst = gnome_runtime.join("pulse");
        if !pulse_dst.is_dir() {
            fs::create_dir_all(&pulse_dst)
                .map_err(|e| format!("failed to create GNOME pulse mountpoint: {e}"))?;
        }
        let _ = fs::write(&host_pulse_sentinel, b"1\n");
        binds.push(join_bind(
            &pulse_src,
            &format!("{guest_runtime}/pulse"),
            false,
        ));
    } else {
        let _ = fs::remove_file(&host_pulse_sentinel);
    }

    let host_pipewire = req.session.join("pipewire-0");
    let has_host_pipewire = is_unix_socket(&host_pipewire);
    let host_pw_sentinel = gnome_runtime.join(".wc-host-pipewire");
    if has_host_pipewire {
        ensure_mountpoint_file(&gnome_runtime.join("pipewire-0"));
        let _ = fs::write(&host_pw_sentinel, b"1\n");
        binds.push(join_bind(
            &host_pipewire,
            &format!("{guest_runtime}/pipewire-0"),
            false,
        ));
    } else {
        let _ = fs::remove_file(&host_pw_sentinel);
    }

    let host_path = non_empty("HL_HOST_PATH")
        .or_else(|| env_get("PATH"))
        .unwrap_or_default();
    let terminfo_dirs =
        join_colon_paths(&["/usr/share/terminfo", req.cfg.native_terminfo_dir.as_str()]);
    let xcursor_path = join_colon_paths(&[
        "/home/user/.local/share/icons",
        req.cfg.gnome_icon_dirs.as_str(),
        "/usr/share/icons",
    ]);
    let xdg_session_id = resolve_session_id(&gnome_root, env_get("XDG_SESSION_ID"));
    let systemd_unit_path = format!("{guest_runtime}/systemd/user:/etc/systemd/user:/usr/lib/systemd/user");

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
    .args(["--guest-home", "/home/user", "--guest-cwd", "/home/user"]);

    for bind in binds {
        cmd.arg("--bind").arg(bind);
    }
    cmd.args(req.command);

    for key in UNSET_ENV_VARS {
        cmd.env_remove(key);
    }
    cmd.env_remove("WC_DSL_CONFIG");

    cmd.env("USER", &req.id.user)
        .env("LOGNAME", &req.id.user)
        .env("SHELL", "/bin/bash")
        .env("XDG_RUNTIME_DIR", &guest_runtime)
        .env("TMPDIR", "/tmp")
        .env("XDG_CONFIG_HOME", "/home/user/.config")
        .env("XDG_DATA_HOME", "/home/user/.local/share")
        .env("XDG_STATE_HOME", "/home/user/.local/state")
        .env("XDG_CACHE_HOME", "/home/user/.cache")
        .env("XDG_DATA_DIRS", &req.cfg.gnome_data_dirs)
        .env("XDG_CONFIG_DIRS", &req.cfg.gnome_config_dirs)
        .env("GIO_EXTRA_MODULES", &req.cfg.gio_extra_modules)
        .env("GI_TYPELIB_PATH", &req.cfg.gi_typelib_path)
        .env(
            "NIX_GSETTINGS_OVERRIDES_DIR",
            &req.cfg.gsettings_overrides_dir,
        )
        .env("XCURSOR_PATH", xcursor_path)
        .env(
            "XCURSOR_THEME",
            non_empty("XCURSOR_THEME").unwrap_or_else(|| OsString::from("Adwaita")),
        )
        .env(
            "XCURSOR_SIZE",
            non_empty("XCURSOR_SIZE").unwrap_or_else(|| OsString::from("24")),
        )
        .env("XKB_CONFIG_ROOT", &req.cfg.xkb_config_root)
        .env(
            "XDG_SEAT",
            non_empty("XDG_SEAT").unwrap_or_else(|| OsString::from("seat0")),
        )
        .env(
            "XDG_VTNR",
            non_empty("XDG_VTNR").unwrap_or_else(|| OsString::from("0")),
        )
        .env("XDG_SESSION_ID", xdg_session_id)
        .env(
            "XDG_SESSION_CLASS",
            non_empty("XDG_SESSION_CLASS").unwrap_or_else(|| OsString::from("user")),
        )
        .env("XDG_SESSION_TYPE", "wayland")
        .env("XDG_SESSION_DESKTOP", "gnome")
        .env("XDG_CURRENT_DESKTOP", "GNOME")
        .env(
            "DBUS_SYSTEM_BUS_ADDRESS",
            "unix:path=/run/dbus/system_bus_socket",
        )
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={guest_runtime}/bus"),
        )
        .env(
            "CUPS_SERVER",
            non_empty("CUPS_SERVER").unwrap_or_else(|| OsString::from("/run/cups/cups.sock")),
        )
        .env("SYSTEMD_UNIT_PATH", systemd_unit_path)
        .env("PIPEWIRE_CONFIG_DIR", "/etc/pipewire")
        .env("SPA_PLUGIN_DIR", &req.cfg.spa_plugin_dir)
        .env("PIPEWIRE_MODULE_DIR", &req.cfg.pipewire_module_dir)
        .env("WIREPLUMBER_MODULE_DIR", &req.cfg.wireplumber_module_dir)
        .env("WIREPLUMBER_DATA_DIR", &req.cfg.wireplumber_data_dir)
        .env("WIREPLUMBER_CONFIG_DIR", &req.cfg.wireplumber_config_dir)
        .env("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
        .env("NIX_SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
        .env("SSL_CERT_DIR", "/etc/ssl/certs")
        .env("TERMINFO_DIRS", terminfo_dirs)
        .env(
            "TERM",
            non_empty("TERM").unwrap_or_else(|| OsString::from("xterm-256color")),
        )
        .env(
            "LANG",
            non_empty("LANG").unwrap_or_else(|| OsString::from("C.UTF-8")),
        )
        .env(
            "LC_ALL",
            non_empty("LC_ALL").unwrap_or_else(|| OsString::from("C.UTF-8")),
        )
        .env("HL_BINFMT_MIRROR_ROOT", gnome_root.join("binfmt"))
        .env("HL_ELF_TRAMPOLINE", &req.cfg.trampoline_bin)
        .env("HL_HOST_PATH", host_path)
        .env("SV_DRM_NODE", "/dev/dri/renderD128")
        .env("PATH", &req.cfg.guest_path);

    if env_get("HL_GNOME_HEADLESS").is_some_and(|v| v == "1") {
        cmd.env(
            "MUTTER_DEBUG_DUMMY_MODE_SPECS",
            non_empty("HL_GNOME_RES").unwrap_or_else(|| OsString::from("1280x800")),
        );
    } else {
        cmd.env_remove("MUTTER_DEBUG_DUMMY_MODE_SPECS");
    }

    if let Some(gst_path) = non_empty("GST_PLUGIN_SYSTEM_PATH_1_0") {
        cmd.env("GST_PLUGIN_SYSTEM_PATH_1_0", gst_path);
    } else if !req.cfg.gst_plugin_system_path.is_empty() {
        cmd.env("GST_PLUGIN_SYSTEM_PATH_1_0", &req.cfg.gst_plugin_system_path);
    }

    let is_virtual_root = env_get("HL_VIRTUAL_ROOT").is_some_and(|v| v == "1");
    if is_virtual_root {
        cmd.env("HL_VIRTUAL_ROOT", "1");
    }
    let existing_wayland = env_get("WAYLAND_DISPLAY");
    let is_host_wayland = existing_wayland
        .as_deref()
        .is_some_and(|v| v.as_bytes().starts_with(b"/run/waycompose-host/"));
    if !is_virtual_root && !is_host_wayland {
        if is_unix_socket(&gnome_runtime.join("wayland-0")) {
            cmd.env("WAYLAND_DISPLAY", "wayland-0");
        } else {
            cmd.env_remove("WAYLAND_DISPLAY");
        }
    } else if let Some(wd) = existing_wayland {
        cmd.env("WAYLAND_DISPLAY", wd);
    } else {
        cmd.env_remove("WAYLAND_DISPLAY");
    }

    if let Some(sock) = non_empty("HL_CONTAINER_SOCKET") {
        cmd.env("HL_CONTAINER_SOCKET", sock);
    } else if has_mgr_sock {
        cmd.env("HL_CONTAINER_SOCKET", &mgr_sock);
    }

    let prime_path = req.session.join("wayland-0.prime");
    if let Some(val) = non_empty("WC_HL_PRIME") {
        cmd.env("WC_HL_PRIME", val);
    } else if is_unix_socket(&prime_path) {
        cmd.env("WC_HL_PRIME", prime_path);
    }

    let relay_path = req.session.join("sv-gpu.relay");
    if let Some(val) = non_empty("WC_HL_RELAY") {
        cmd.env("WC_HL_RELAY", val);
    } else if is_unix_socket(&relay_path) {
        cmd.env("WC_HL_RELAY", relay_path);
    }

    if let Some(val) = non_empty("SV_SOCKET") {
        cmd.env("SV_SOCKET", val);
    } else if is_unix_socket(&req.session.join("sv-gpu")) {
        cmd.env("SV_SOCKET", "/run/waycompose-host/sv-gpu");
    }

    if let Some(val) = non_empty("SV_BELL") {
        cmd.env("SV_BELL", val);
    } else if is_unix_socket(&req.session.join("sv-gpu.bell")) {
        cmd.env("SV_BELL", "/run/waycompose-host/sv-gpu.bell");
    }

    if has_pulse {
        cmd.env("PULSE_SERVER", format!("unix:{guest_runtime}/pulse/native"))
            .env("PULSE_COOKIE", format!("{guest_runtime}/pulse/cookie"));
    } else {
        cmd.env_remove("PULSE_SERVER").env_remove("PULSE_COOKIE");
    }

    if has_host_pipewire {
        cmd.env("PIPEWIRE_RUNTIME_DIR", &guest_runtime)
            .env("PIPEWIRE_REMOTE", "pipewire-0");
    }

    if let Some(val) = non_empty("DICTATION_API_HOME") {
        cmd.env("DICTATION_API_HOME", val);
    } else if gnome_runtime.join("dictation-api").is_dir() {
        cmd.env("DICTATION_API_HOME", format!("{guest_runtime}/dictation-api"));
    }

    cmd.env("TZDIR", "/usr/share/zoneinfo");
    if non_empty("TZ").is_none()
        && let Some((_, Some(iana_tz))) = host_tz
    {
        cmd.env("TZ", iana_tz);
    }

    Ok(cmd)
}

fn ensure_cosmic_dirs(
    cosmic_root: &Path,
    cosmic_runtime: &Path,
    home: &Path,
    uid: u32,
) -> io::Result<()> {
    let user_run = format!("run/user/{uid}");
    for sub in [
        "runtime",
        "tmp",
        "shm",
        "binfmt",
        user_run.as_str(),
        "run/dbus",
        "run/cups",
        "run/log/journal",
        "run/systemd/system",
        "run/opengl-driver",
        "run/current-system",
        "run/wrappers",
        "run/waycompose-host",
        "var/lib/AccountsService/users",
        "var/lib/AccountsService/icons",
        "var/lib/upower",
        "var/lib/polkit-1",
        "var/log",
    ] {
        let dir = cosmic_root.join(sub);
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
        }
    }
    ensure_home_xdg_dirs(home)?;
    let _ = fs::set_permissions(cosmic_runtime, fs::Permissions::from_mode(0o700));
    Ok(())
}

struct CosmicLaunchRequest<'a> {
    cfg: &'a CosmicContainerConfig,
    id: &'a UserIdentity,
    session: &'a Path,
    command: &'a [OsString],
    resolv_sources: &'a [&'a Path],
    localtime_path: &'a Path,
    scutil_bin: Option<&'a Path>,
    ncpu: usize,
}

fn prepare_cosmic_container_command<F>(
    req: &CosmicLaunchRequest<'_>,
    env_get: F,
) -> Result<Command, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    if req.command.is_empty() {
        return Err("missing command to execute".to_owned());
    }
    validate_existing_session_dir(req.session, req.id.uid)
        .map_err(|e| format!("invalid session directory '{}': {e}", req.session.display()))?;

    let cosmic_root = req.session.join("cosmic");
    let cosmic_runtime = cosmic_root.join("runtime");
    let cosmic_drm_mode = env_get("HL_COSMIC_KMS")
        .as_deref()
        .and_then(OsStr::to_str)
        != Some("0");

    ensure_cosmic_dirs(&cosmic_root, &cosmic_runtime, &req.id.home, req.id.uid)
        .map_err(|e| format!("failed to prepare COSMIC container dirs: {e}"))?;
    ensure_sys_cpu(&cosmic_root.join("sys-cpu"), req.ncpu)
        .map_err(|e| format!("failed to generate COSMIC sys-cpu topology: {e}"))?;
    // Populate DRM/seat udev metadata in both DRM and nested Wayland modes so
    // libudev + drmGetDevices2 always discover /dev/dri/renderD128 cleanly.
    ensure_seat_udev_db(&cosmic_root)
        .map_err(|e| format!("failed to populate COSMIC udev database: {e}"))?;
    let has_shadow_sysroot = req.cfg.sysroot.join("etc/passwd").is_file()
        && req.cfg.sysroot.join("etc/group").is_file()
        && req.cfg.sysroot.join("etc/shadow").is_file();
    if has_shadow_sysroot {
        ensure_gnome_passwd_group_shadow(&cosmic_root, &req.cfg.sysroot, req.id)
            .map_err(|e| format!("failed to generate COSMIC passwd/group/shadow: {e}"))?;
    } else {
        ensure_kde_passwd_group(&cosmic_root, req.id)
            .map_err(|e| format!("failed to generate COSMIC passwd/group: {e}"))?;
    }
    ensure_resolv_conf_with_scutil(&cosmic_root, req.resolv_sources, req.scutil_bin)
        .map_err(|e| format!("failed to generate COSMIC resolv.conf: {e}"))?;

    let non_empty = |key: &str| -> Option<OsString> { env_get(key).filter(|v| !v.is_empty()) };
    let guest_runtime = format!("/run/user/{}", req.id.uid);

    let mut binds = vec![
        join_bind(&req.cfg.sysroot.join("home"), "/home", true),
        join_bind(&req.id.home, "/home/user", false),
        join_bind(&cosmic_root.join("run"), "/run", false),
        join_bind(&cosmic_runtime, &guest_runtime, false),
        join_bind(&cosmic_root.join("shm"), "/dev/shm", false),
        join_bind(&cosmic_root.join("tmp"), "/tmp", false),
        join_bind(&cosmic_root.join("tmp"), "/var/tmp", false),
        join_bind(&cosmic_root.join("var/lib"), "/var/lib", false),
        join_bind(&cosmic_root.join("var/log"), "/var/log", false),
        join_bind(&req.cfg.sysroot.join("dev/dri"), "/dev/dri", true),
    ];
    if cosmic_drm_mode {
        binds.push(join_bind(&req.cfg.sysroot.join("dev/input"), "/dev/input", true));
    }
    binds.extend([
        join_bind(&req.cfg.sysroot.join("sys"), "/sys", true),
        join_bind(&cosmic_root.join("sys-cpu"), "/sys/devices/system/cpu", true),
        join_bind(
            &req.cfg.sysroot.join("run/opengl-driver"),
            "/run/opengl-driver",
            true,
        ),
        join_bind(
            &req.cfg.sysroot.join("run/current-system"),
            "/run/current-system",
            true,
        ),
        join_bind(&req.cfg.sysroot.join("run/wrappers"), "/run/wrappers", true),
        join_bind(&req.cfg.sysroot.join("etc"), "/etc", true),
        join_bind(&cosmic_root.join("passwd"), "/etc/passwd", true),
        join_bind(&cosmic_root.join("group"), "/etc/group", true),
    ]);
    if has_shadow_sysroot {
        binds.push(join_bind(&cosmic_root.join("shadow"), "/etc/shadow", true));
    }
    binds.extend([
        join_bind(&cosmic_root.join("resolv.conf"), "/etc/resolv.conf", true),
        join_bind(
            &req.cfg.ca_bundle,
            "/etc/ssl/certs/ca-certificates.crt",
            true,
        ),
        join_bind(&req.cfg.ca_bundle, "/etc/ssl/certs/ca-bundle.crt", true),
        join_bind(&req.cfg.sysroot.join("usr"), "/usr", true),
        join_bind(&req.cfg.sysroot.join("bin"), "/bin", true),
        OsString::from("/nix/store:/nix/store:ro"),
    ]);

    let host_tz = detect_host_timezone(req.localtime_path);
    if let Some((ref localtime_src, _)) = host_tz {
        binds.push(join_bind(localtime_src, "/etc/localtime", true));
    }

    let waycompose_host_dir = cosmic_root.join("run/waycompose-host");
    for ep in GNOME_HOST_ENDPOINTS {
        let ep_src = req.session.join(ep);
        if fs::metadata(&ep_src).is_ok() {
            ensure_mountpoint_file(&waycompose_host_dir.join(ep));
            binds.push(join_bind(&ep_src, &format!("/run/waycompose-host/{ep}"), false));
        }
    }

    let mgr_sock = cosmic_root.join("wc-hl-cosmic.mgr.sock");
    let has_mgr_sock = is_unix_socket(&mgr_sock);
    if has_mgr_sock {
        ensure_mountpoint_file(&waycompose_host_dir.join("wc-hl-cosmic.mgr.sock"));
        binds.push(join_bind(
            &mgr_sock,
            "/run/waycompose-host/wc-hl-cosmic.mgr.sock",
            false,
        ));
    }

    let pulse_src = req.session.join("pulse");
    let has_pulse = pulse_src.is_dir();
    let host_pulse_sentinel = cosmic_runtime.join(".wc-host-pulse");
    if has_pulse {
        let pulse_dst = cosmic_runtime.join("pulse");
        if !pulse_dst.is_dir() {
            fs::create_dir_all(&pulse_dst)
                .map_err(|e| format!("failed to create COSMIC pulse mountpoint: {e}"))?;
        }
        let _ = fs::write(&host_pulse_sentinel, b"1\n");
        binds.push(join_bind(
            &pulse_src,
            &format!("{guest_runtime}/pulse"),
            false,
        ));
    } else {
        let _ = fs::remove_file(&host_pulse_sentinel);
    }

    let host_pipewire = req.session.join("pipewire-0");
    let has_host_pipewire = is_unix_socket(&host_pipewire);
    let host_pw_sentinel = cosmic_runtime.join(".wc-host-pipewire");
    if has_host_pipewire {
        ensure_mountpoint_file(&cosmic_runtime.join("pipewire-0"));
        let _ = fs::write(&host_pw_sentinel, b"1\n");
        binds.push(join_bind(
            &host_pipewire,
            &format!("{guest_runtime}/pipewire-0"),
            false,
        ));
    } else {
        let _ = fs::remove_file(&host_pw_sentinel);
    }

    let host_path = non_empty("HL_HOST_PATH")
        .or_else(|| env_get("PATH"))
        .unwrap_or_default();
    let terminfo_dirs =
        join_colon_paths(&["/usr/share/terminfo", req.cfg.native_terminfo_dir.as_str()]);
    let xcursor_path = join_colon_paths(&[
        "/home/user/.local/share/icons",
        req.cfg.cosmic_icon_dirs.as_str(),
        "/usr/share/icons",
    ]);
    let xdg_session_id = if cosmic_drm_mode {
        resolve_session_id(&cosmic_root, env_get("XDG_SESSION_ID"))
    } else {
        non_empty("XDG_SESSION_ID").unwrap_or_else(|| OsString::from("1"))
    };
    let systemd_unit_path = format!("{guest_runtime}/systemd/user:/etc/systemd/user:/usr/lib/systemd/user");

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
    .args(["--guest-home", "/home/user", "--guest-cwd", "/home/user"]);

    for bind in binds {
        cmd.arg("--bind").arg(bind);
    }
    cmd.args(req.command);

    for key in UNSET_ENV_VARS {
        cmd.env_remove(key);
    }
    cmd.env_remove("WC_DSL_CONFIG");

    cmd.env("USER", &req.id.user)
        .env("LOGNAME", &req.id.user)
        .env("SHELL", "/bin/bash")
        .env("XDG_RUNTIME_DIR", &guest_runtime)
        .env("TMPDIR", "/tmp")
        .env("XDG_CONFIG_HOME", "/home/user/.config")
        .env("XDG_DATA_HOME", "/home/user/.local/share")
        .env("XDG_STATE_HOME", "/home/user/.local/state")
        .env("XDG_CACHE_HOME", "/home/user/.cache")
        .env("XDG_DATA_DIRS", &req.cfg.cosmic_data_dirs)
        .env("XDG_CONFIG_DIRS", &req.cfg.cosmic_config_dirs)
        .env("GIO_EXTRA_MODULES", &req.cfg.gio_extra_modules)
        .env("GI_TYPELIB_PATH", &req.cfg.gi_typelib_path)
        .env(
            "NIX_GSETTINGS_OVERRIDES_DIR",
            &req.cfg.gsettings_overrides_dir,
        )
        .env("XCURSOR_PATH", xcursor_path)
        .env(
            "XCURSOR_THEME",
            non_empty("XCURSOR_THEME").unwrap_or_else(|| OsString::from(&req.cfg.xcursor_theme)),
        )
        .env(
            "XCURSOR_SIZE",
            non_empty("XCURSOR_SIZE").unwrap_or_else(|| OsString::from(&req.cfg.xcursor_size)),
        )
        .env("XKB_CONFIG_ROOT", &req.cfg.xkb_config_root)
        .env(
            "XDG_SEAT",
            non_empty("XDG_SEAT").unwrap_or_else(|| OsString::from("seat0")),
        )
        .env(
            "XDG_VTNR",
            non_empty("XDG_VTNR").unwrap_or_else(|| {
                OsString::from(if cosmic_drm_mode { "0" } else { "1" })
            }),
        )
        .env("XDG_SESSION_ID", xdg_session_id)
        .env(
            "XDG_SESSION_CLASS",
            non_empty("XDG_SESSION_CLASS").unwrap_or_else(|| OsString::from("user")),
        )
        .env("XDG_SESSION_TYPE", "wayland")
        .env("XDG_SESSION_DESKTOP", "COSMIC")
        .env("XDG_CURRENT_DESKTOP", "COSMIC")
        .env("GDK_BACKEND", "wayland,x11")
        .env("MOZ_ENABLE_WAYLAND", "1")
        .env("QT_QPA_PLATFORM", "wayland;xcb")
        .env("_JAVA_AWT_WM_NONREPARENTING", "1")
        .env(
            "DBUS_SYSTEM_BUS_ADDRESS",
            "unix:path=/run/dbus/system_bus_socket",
        )
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={guest_runtime}/bus"),
        )
        .env(
            "CUPS_SERVER",
            non_empty("CUPS_SERVER").unwrap_or_else(|| OsString::from("/run/cups/cups.sock")),
        )
        .env("SYSTEMD_UNIT_PATH", systemd_unit_path)
        .env("PIPEWIRE_CONFIG_DIR", "/etc/pipewire")
        .env("SPA_PLUGIN_DIR", &req.cfg.spa_plugin_dir)
        .env("PIPEWIRE_MODULE_DIR", &req.cfg.pipewire_module_dir)
        .env("WIREPLUMBER_MODULE_DIR", &req.cfg.wireplumber_module_dir)
        .env("WIREPLUMBER_DATA_DIR", &req.cfg.wireplumber_data_dir)
        .env("WIREPLUMBER_CONFIG_DIR", &req.cfg.wireplumber_config_dir)
        .env("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
        .env("NIX_SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
        .env("SSL_CERT_DIR", "/etc/ssl/certs")
        .env("TERMINFO_DIRS", terminfo_dirs)
        .env(
            "TERM",
            non_empty("TERM").unwrap_or_else(|| OsString::from("xterm-256color")),
        )
        .env(
            "LANG",
            non_empty("LANG").unwrap_or_else(|| OsString::from("C.UTF-8")),
        )
        .env(
            "LC_ALL",
            non_empty("LC_ALL").unwrap_or_else(|| OsString::from("C.UTF-8")),
        )
        .env("HL_BINFMT_MIRROR_ROOT", cosmic_root.join("binfmt"))
        .env("HL_ELF_TRAMPOLINE", &req.cfg.trampoline_bin)
        .env("HL_HOST_PATH", host_path)
        .env("SV_DRM_NODE", "/dev/dri/renderD128")
        .env("PATH", &req.cfg.guest_path);

    if let Some(dconf_prof) = non_empty("DCONF_PROFILE") {
        cmd.env("DCONF_PROFILE", dconf_prof);
    } else if !req.cfg.dconf_profile.is_empty() {
        cmd.env("DCONF_PROFILE", &req.cfg.dconf_profile);
    }
    if let Some(base_rules) = non_empty("X11_BASE_RULES_XML") {
        cmd.env("X11_BASE_RULES_XML", base_rules);
    } else if !req.cfg.x11_base_rules_xml.is_empty() {
        cmd.env("X11_BASE_RULES_XML", &req.cfg.x11_base_rules_xml);
    }
    if let Some(extra_rules) = non_empty("X11_EXTRA_RULES_XML") {
        cmd.env("X11_EXTRA_RULES_XML", extra_rules);
    } else if !req.cfg.x11_extra_rules_xml.is_empty() {
        cmd.env("X11_EXTRA_RULES_XML", &req.cfg.x11_extra_rules_xml);
    }
    if env_get("HL_GNOME_HEADLESS").is_some_and(|v| v == "1") {
        cmd.env(
            "MUTTER_DEBUG_DUMMY_MODE_SPECS",
            non_empty("HL_GNOME_RES").unwrap_or_else(|| OsString::from("1280x800")),
        );
    } else {
        cmd.env_remove("MUTTER_DEBUG_DUMMY_MODE_SPECS");
    }

    if let Some(gst_path) = non_empty("GST_PLUGIN_SYSTEM_PATH_1_0") {
        cmd.env("GST_PLUGIN_SYSTEM_PATH_1_0", gst_path);
    } else if !req.cfg.gst_plugin_system_path.is_empty() {
        cmd.env("GST_PLUGIN_SYSTEM_PATH_1_0", &req.cfg.gst_plugin_system_path);
    }

    let is_virtual_root = env_get("HL_VIRTUAL_ROOT").is_some_and(|v| v == "1");
    if is_virtual_root {
        cmd.env("HL_VIRTUAL_ROOT", "1");
    }
    let existing_wayland = env_get("WAYLAND_DISPLAY");
    let is_host_wayland = existing_wayland
        .as_deref()
        .is_some_and(|v| v.as_bytes().starts_with(b"/run/waycompose-host/"));
    if !cosmic_drm_mode {
        cmd.env(
            "COSMIC_BACKEND",
            non_empty("COSMIC_BACKEND").unwrap_or_else(|| OsString::from("winit")),
        );
        if is_virtual_root {
            if let Some(wd) = existing_wayland {
                cmd.env("WAYLAND_DISPLAY", wd);
            } else {
                cmd.env_remove("WAYLAND_DISPLAY");
            }
        } else if is_host_wayland
            && let Some(wd) = existing_wayland
        {
            cmd.env("WAYLAND_DISPLAY", wd);
        } else {
            cmd.env("WAYLAND_DISPLAY", "/run/waycompose-host/wayland-0");
        }
    } else if !is_virtual_root && !is_host_wayland {
        if let Some(wd) = existing_wayland
            && wd.to_str().is_some_and(|s| !s.is_empty() && !s.contains('/'))
            && is_unix_socket(&cosmic_runtime.join(&wd))
        {
            cmd.env("WAYLAND_DISPLAY", wd);
        } else if is_unix_socket(&cosmic_runtime.join("wayland-1")) {
            cmd.env("WAYLAND_DISPLAY", "wayland-1");
        } else if is_unix_socket(&cosmic_runtime.join("wayland-0")) {
            cmd.env("WAYLAND_DISPLAY", "wayland-0");
        } else {
            cmd.env_remove("WAYLAND_DISPLAY");
        }
    } else if let Some(wd) = existing_wayland {
        cmd.env("WAYLAND_DISPLAY", wd);
    } else {
        cmd.env_remove("WAYLAND_DISPLAY");
    }

    if let Some(sock) = non_empty("HL_CONTAINER_SOCKET") {
        cmd.env("HL_CONTAINER_SOCKET", sock);
    } else if has_mgr_sock {
        cmd.env("HL_CONTAINER_SOCKET", &mgr_sock);
    }

    let prime_path = req.session.join("wayland-0.prime");
    if let Some(val) = non_empty("WC_HL_PRIME") {
        cmd.env("WC_HL_PRIME", val);
    } else if is_unix_socket(&prime_path) {
        cmd.env("WC_HL_PRIME", prime_path);
    }

    let relay_path = req.session.join("sv-gpu.relay");
    if let Some(val) = non_empty("WC_HL_RELAY") {
        cmd.env("WC_HL_RELAY", val);
    } else if is_unix_socket(&relay_path) {
        cmd.env("WC_HL_RELAY", relay_path);
    }

    if let Some(val) = non_empty("SV_SOCKET") {
        cmd.env("SV_SOCKET", val);
    } else if is_unix_socket(&req.session.join("sv-gpu")) {
        cmd.env("SV_SOCKET", "/run/waycompose-host/sv-gpu");
    }

    if let Some(val) = non_empty("SV_BELL") {
        cmd.env("SV_BELL", val);
    } else if is_unix_socket(&req.session.join("sv-gpu.bell")) {
        cmd.env("SV_BELL", "/run/waycompose-host/sv-gpu.bell");
    }

    if has_pulse {
        cmd.env("PULSE_SERVER", format!("unix:{guest_runtime}/pulse/native"))
            .env("PULSE_COOKIE", format!("{guest_runtime}/pulse/cookie"));
    } else {
        cmd.env_remove("PULSE_SERVER").env_remove("PULSE_COOKIE");
    }

    if has_host_pipewire {
        cmd.env("PIPEWIRE_RUNTIME_DIR", &guest_runtime)
            .env("PIPEWIRE_REMOTE", "pipewire-0");
    }

    if let Some(val) = non_empty("DICTATION_API_HOME") {
        cmd.env("DICTATION_API_HOME", val);
    } else if cosmic_runtime.join("dictation-api").is_dir() {
        cmd.env("DICTATION_API_HOME", format!("{guest_runtime}/dictation-api"));
    }

    cmd.env("TZDIR", "/usr/share/zoneinfo");
    if non_empty("TZ").is_none()
        && let Some((_, Some(iana_tz))) = host_tz
    {
        cmd.env("TZ", iana_tz);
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
    // Avoid leaking a host-runner `WC_DSL_CONFIG` override into the desktop
    // session script's nested `wc-hl-container-runner` / `wc-hl-host-runner` calls.
    cmd.env_remove("WC_DSL_CONFIG");
    cmd.args(args);
    Ok(cmd)
}

fn exec_or_err(mut cmd: Command, label: &str) -> Result<(), (u8, String)> {
    let err = cmd.exec();
    let code = if err.kind() == io::ErrorKind::NotFound {
        127
    } else {
        126
    };
    Err((code, format!("failed to exec {label}: {err}")))
}

fn run() -> Result<(), (u8, String)> {
    let mut raw_args = std::env::args_os();
    let argv0 = raw_args
        .next()
        .unwrap_or_else(|| OsString::from("wc-dsl-launch"));
    let args: Vec<OsString> = raw_args.collect();

    let action = parse_invocation(&argv0, &args)?;
    let raw_exe = std::env::current_exe()
        .map_err(|e| (1u8, format!("failed to resolve launcher binary path: {e}")))?;
    let exe_path = fs::canonicalize(&raw_exe).unwrap_or_else(|_| raw_exe.clone());
    let env_config = std::env::var_os("WC_DSL_CONFIG");

    match action {
        DispatchAction::DesktopSession {
            config_override,
            args,
        } => {
            let cfg_override = config_override.or_else(|| env_config.filter(|v| !v.is_empty()).map(PathBuf::from));
            let cmd = prepare_desktop_session_command(&exe_path, cfg_override.as_deref(), &args)
                .map_err(|e| (1u8, e))?;
            exec_or_err(cmd, "desktop session")
        }
        DispatchAction::LaunchHost {
            config_override,
            session_override,
            target,
        } => {
            let cfg_path = resolve_config_path(
                config_override,
                env_config,
                &exe_path,
                Some(&raw_exe),
                "host-runner.conf",
            )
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
                localtime_path: Path::new(DEFAULT_LOCALTIME_PATH),
                ncpu: host_cpu_count(),
                store_prefix: STORE_PREFIX,
            };
            let cmd = prepare_host_command(&req, |k| std::env::var_os(k)).map_err(|e| (1u8, e))?;
            exec_or_err(cmd, &format!("'{}'", cfg.hl_bin.display()))
        }
        DispatchAction::LaunchKdeContainer {
            config_override,
            session,
            command,
        } => {
            let cfg_path = resolve_config_path(
                config_override,
                env_config,
                &exe_path,
                Some(&raw_exe),
                "kde-container.conf",
            )
            .ok_or_else(|| (1u8, "unable to locate kde-container.conf".to_owned()))?;
            let cfg = KdeContainerConfig::load(&cfg_path).map_err(|e| (1u8, e))?;

            let env_user = std::env::var("USER").ok();
            let env_home = std::env::var_os("HOME");
            let id = real_user_identity(env_user, env_home);
            let resolv_sources: Vec<&Path> = RESOLV_SOURCES.iter().map(Path::new).collect();

            let req = KdeLaunchRequest {
                cfg: &cfg,
                id: &id,
                session: &session,
                command: &command,
                resolv_sources: &resolv_sources,
                localtime_path: Path::new(DEFAULT_LOCALTIME_PATH),
                scutil_bin: Some(Path::new(SCUTIL_BIN)),
                ncpu: host_cpu_count(),
            };
            let cmd = prepare_kde_container_command(&req, |k| std::env::var_os(k))
                .map_err(|e| (1u8, e))?;
            exec_or_err(cmd, &format!("'{}'", cfg.hl_bin.display()))
        }
        DispatchAction::LaunchGnomeContainer {
            config_override,
            session,
            command,
        } => {
            let cfg_path = resolve_config_path(
                config_override,
                env_config,
                &exe_path,
                Some(&raw_exe),
                "gnome-container.conf",
            )
            .ok_or_else(|| (1u8, "unable to locate gnome-container.conf".to_owned()))?;
            let cfg = GnomeContainerConfig::load(&cfg_path).map_err(|e| (1u8, e))?;

            let env_user = std::env::var("USER").ok();
            let env_home = std::env::var_os("HOME");
            let id = real_user_identity(env_user, env_home);
            let resolv_sources: Vec<&Path> = RESOLV_SOURCES.iter().map(Path::new).collect();

            let req = GnomeLaunchRequest {
                cfg: &cfg,
                id: &id,
                session: &session,
                command: &command,
                resolv_sources: &resolv_sources,
                localtime_path: Path::new(DEFAULT_LOCALTIME_PATH),
                scutil_bin: Some(Path::new(SCUTIL_BIN)),
                ncpu: host_cpu_count(),
            };
            let cmd = prepare_gnome_container_command(&req, |k| std::env::var_os(k))
                .map_err(|e| (1u8, e))?;
            exec_or_err(cmd, &format!("'{}'", cfg.hl_bin.display()))
        }
        DispatchAction::LaunchCosmicContainer {
            config_override,
            session,
            command,
        } => {
            let cfg_path = resolve_config_path(
                config_override,
                env_config,
                &exe_path,
                Some(&raw_exe),
                "cosmic-container.conf",
            )
            .ok_or_else(|| (1u8, "unable to locate cosmic-container.conf".to_owned()))?;
            let cfg = CosmicContainerConfig::load(&cfg_path).map_err(|e| (1u8, e))?;

            let env_user = std::env::var("USER").ok();
            let env_home = std::env::var_os("HOME");
            let id = real_user_identity(env_user, env_home);
            let resolv_sources: Vec<&Path> = RESOLV_SOURCES.iter().map(Path::new).collect();

            let req = CosmicLaunchRequest {
                cfg: &cfg,
                id: &id,
                session: &session,
                command: &command,
                resolv_sources: &resolv_sources,
                localtime_path: Path::new(DEFAULT_LOCALTIME_PATH),
                scutil_bin: Some(Path::new(SCUTIL_BIN)),
                ncpu: host_cpu_count(),
            };
            let cmd = prepare_cosmic_container_command(&req, |k| std::env::var_os(k))
                .map_err(|e| (1u8, e))?;
            exec_or_err(cmd, &format!("'{}'", cfg.hl_bin.display()))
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
        let missing_localtime = dir.path().join("no-localtime");
        let req = LaunchRequest {
            cfg: &cfg,
            id: &id,
            session: &session,
            cwd: Path::new("/private/tmp/work"),
            target: &target,
            resolv_sources: &[],
            localtime_path: &missing_localtime,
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

    fn sample_kde_config_text(hl_bin: &Path, sysroot: &Path) -> String {
        format!(
            "\
# kde-container.conf test fixture
hl_bin={}
sysroot={}
trampoline_bin=/nix/store/aaaa-tools/bin/wc-elf-trampoline
guest_path=/nix/store/kde/bin:/bin:/usr/bin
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
        )
    }

    fn sample_gnome_config_text(hl_bin: &Path, sysroot: &Path, ca_bundle: &Path) -> String {
        format!(
            "\
# gnome-container.conf test fixture
hl_bin={}
sysroot={}
trampoline_bin=/nix/store/aaaa-tools/bin/wc-elf-trampoline
ca_bundle={}
guest_path=/nix/store/gnome/bin:/bin:/usr/bin
gnome_data_dirs=/home/user/.local/share:/usr/share/waycompose:/nix/store/g1/share:/usr/share
gnome_config_dirs=/nix/store/gsd/etc/xdg:/etc/xdg
gio_extra_modules=/nix/store/dconf/lib/gio/modules
gi_typelib_path=/nix/store/mutter/lib/mutter-18:/nix/store/gs/lib/gnome-shell
gst_plugin_system_path=/nix/store/gst/lib/gstreamer-1.0:/nix/store/gst-rs/lib/gstreamer-1.0
gsettings_overrides_dir=/nix/store/ov/share/gsettings-schemas/waycompose-gnome-overrides/glib-2.0/schemas
xkb_config_root=/nix/store/xkb/share/X11/xkb
spa_plugin_dir=/nix/store/pw/lib/spa-0.2
pipewire_module_dir=/nix/store/pw/lib/pipewire-0.3
wireplumber_module_dir=/nix/store/wp/lib/wireplumber-0.5
wireplumber_data_dir=/nix/store/wp/share/wireplumber
wireplumber_config_dir=/nix/store/wp/share/wireplumber
native_terminfo_dir=/nix/store/nc/share/terminfo
",
            hl_bin.display(),
            sysroot.display(),
            ca_bundle.display(),
        )
    }

    #[test]
    fn dispatches_kde_and_gnome_container_runner_argv0_and_configs() {
        let os = |s: &str| OsString::from(s);

        assert_eq!(
            parse_invocation(
                OsStr::new("/nix/store/abc-wc-hl-container-runner/bin/wc-hl-container-runner"),
                &[os("/tmp/sess"), os("/bin/true"), os("--flag")],
            ),
            Ok(DispatchAction::LaunchKdeContainer {
                config_override: None,
                session: PathBuf::from("/tmp/sess"),
                command: vec![os("/bin/true"), os("--flag")],
            })
        );
        assert_eq!(
            parse_invocation(
                OsStr::new("wc-hl-container-runner"),
                &[
                    os("--config=/etc/kde.conf"),
                    os("/tmp/sess"),
                    os("/bin/sh"),
                ],
            ),
            Ok(DispatchAction::LaunchKdeContainer {
                config_override: Some(PathBuf::from("/etc/kde.conf")),
                session: PathBuf::from("/tmp/sess"),
                command: vec![os("/bin/sh")],
            })
        );
        let (code, msg) =
            parse_invocation(OsStr::new("wc-hl-container-runner"), &[os("/tmp/sess")]).unwrap_err();
        assert_eq!(code, 2);
        assert!(msg.contains("wc-hl-container-runner"), "{msg}");

        assert_eq!(
            parse_invocation(
                OsStr::new("/nix/store/xyz-wc-hl-gnome-runner/bin/wc-hl-gnome-runner"),
                &[os("/tmp/sess"), os("/usr/bin/gnome-session"), os("--session=gnome")],
            ),
            Ok(DispatchAction::LaunchGnomeContainer {
                config_override: None,
                session: PathBuf::from("/tmp/sess"),
                command: vec![os("/usr/bin/gnome-session"), os("--session=gnome")],
            })
        );
        assert_eq!(
            parse_invocation(
                OsStr::new("wc-hl-gnome-runner"),
                &[
                    os("--config"),
                    os("/etc/gnome.conf"),
                    os("/tmp/sess"),
                    os("/bin/true"),
                ],
            ),
            Ok(DispatchAction::LaunchGnomeContainer {
                config_override: Some(PathBuf::from("/etc/gnome.conf")),
                session: PathBuf::from("/tmp/sess"),
                command: vec![os("/bin/true")],
            })
        );
        let (code, msg) = parse_invocation(OsStr::new("wc-hl-gnome-runner"), &[]).unwrap_err();
        assert_eq!(code, 2);
        assert!(msg.contains("wc-hl-gnome-runner"), "{msg}");

        // Config parsing + missing-key validation.
        let kde_cfg = KdeContainerConfig::parse(&sample_kde_config_text(
            Path::new("/nix/store/hl/bin/hl"),
            Path::new("/nix/store/kde-sysroot"),
        ))
        .unwrap();
        assert_eq!(kde_cfg.hl_bin, Path::new("/nix/store/hl/bin/hl"));
        assert_eq!(kde_cfg.sysroot, Path::new("/nix/store/kde-sysroot"));
        assert_eq!(kde_cfg.guest_path, "/nix/store/kde/bin:/bin:/usr/bin");
        assert!(
            KdeContainerConfig::parse("hl_bin=/bin/hl\n")
                .unwrap_err()
                .contains("sysroot")
        );

        let gnome_cfg = GnomeContainerConfig::parse(&sample_gnome_config_text(
            Path::new("/nix/store/hl/bin/hl"),
            Path::new("/nix/store/gnome-sysroot"),
            Path::new("/nix/store/ca/ca-bundle.crt"),
        ))
        .unwrap();
        assert_eq!(gnome_cfg.hl_bin, Path::new("/nix/store/hl/bin/hl"));
        assert_eq!(gnome_cfg.sysroot, Path::new("/nix/store/gnome-sysroot"));
        assert_eq!(
            gnome_cfg.ca_bundle,
            Path::new("/nix/store/ca/ca-bundle.crt")
        );
        assert!(
            GnomeContainerConfig::parse("hl_bin=/bin/hl\nsysroot=/s\ntrampoline_bin=/t\nguest_path=/bin\n")
                .unwrap_err()
                .contains("ca_bundle")
        );

        // Config path precedence: --config > WC_DSL_CONFIG > binary-relative path.
        let dir = TempDir::new("cfg-resolve");
        let exe = dir.path().join("bin/wc-dsl-launch");
        let share_cfg = dir
            .path()
            .join("share/darwin-subsystem-linux/kde-container.conf");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::create_dir_all(share_cfg.parent().unwrap()).unwrap();
        fs::write(&share_cfg, b"").unwrap();

        assert_eq!(
            resolve_config_path(
                Some(PathBuf::from("/cli/override.conf")),
                Some(OsString::from("/env/override.conf")),
                &exe,
                None,
                "kde-container.conf",
            ),
            Some(PathBuf::from("/cli/override.conf"))
        );
        assert_eq!(
            resolve_config_path(
                None,
                Some(OsString::from("/env/override.conf")),
                &exe,
                None,
                "kde-container.conf",
            ),
            Some(PathBuf::from("/env/override.conf"))
        );
        assert_eq!(
            resolve_config_path(None, None, &exe, None, "kde-container.conf"),
            Some(share_cfg)
        );

        // scutil --dns fallback parser.
        let scutil_sample = "\
DNS configuration
resolver #1
  nameserver[0] : 10.0.0.1
  nameserver[1] : 10.0.0.2
  nameserver[2] : 10.0.0.1
  flags    : Request A records
";
        assert_eq!(
            parse_scutil_dns(scutil_sample),
            Some("nameserver 10.0.0.1\nnameserver 10.0.0.2\n".to_owned())
        );
        assert_eq!(parse_scutil_dns("no dns here\n"), None);
    }

    #[test]
    fn kde_container_runner_prepares_files_mounts_pulse_and_exec_args() {
        let dir = TempDir::new("kde-e2e");
        let home = dir.path().join("home");
        let session = dir.path().join("session");
        let sysroot = dir.path().join("sysroot");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&session).unwrap();
        fs::create_dir_all(&sysroot).unwrap();

        let fake_hl = dir.path().join("fake-hl");
        fs::write(
            &fake_hl,
            "#!/bin/sh\n\
             printf 'USER=%s\\n' \"$USER\"\n\
             printf 'XDG_RUNTIME_DIR=%s\\n' \"$XDG_RUNTIME_DIR\"\n\
             printf 'XDG_DATA_DIRS=%s\\n' \"$XDG_DATA_DIRS\"\n\
             printf 'XDG_CURRENT_DESKTOP=%s\\n' \"$XDG_CURRENT_DESKTOP\"\n\
             printf 'KDE_SESSION_VERSION=%s\\n' \"$KDE_SESSION_VERSION\"\n\
             printf 'KDE_SESSION_UID=%s\\n' \"$KDE_SESSION_UID\"\n\
             printf 'QT_WAYLAND_RECONNECT=%s\\n' \"$QT_WAYLAND_RECONNECT\"\n\
             printf 'HL_HOST_PATH=%s\\n' \"$HL_HOST_PATH\"\n\
             printf 'HL_BINFMT_MIRROR_ROOT=%s\\n' \"$HL_BINFMT_MIRROR_ROOT\"\n\
             printf 'SV_DRM_NODE=%s\\n' \"$SV_DRM_NODE\"\n\
             printf 'PATH=%s\\n' \"$PATH\"\n\
             printf 'PULSE_SERVER=%s\\n' \"${PULSE_SERVER:-UNSET}\"\n\
             printf 'CUPS_SERVER=%s\\n' \"${CUPS_SERVER:-UNSET}\"\n\
             printf 'PULSE_COOKIE=%s\\n' \"${PULSE_COOKIE:-UNSET}\"\n\
             printf 'DBUS_SESSION_BUS_ADDRESS=%s\\n' \"${DBUS_SESSION_BUS_ADDRESS:-UNSET}\"\n\
             printf 'LD_LIBRARY_PATH=%s\\n' \"${LD_LIBRARY_PATH:-UNSET}\"\n\
             printf 'ARGS:'\n\
             for a in \"$@\"; do printf ' [%s]' \"$a\"; done\n\
             printf '\\n'\n",
        )
        .unwrap();
        fs::set_permissions(&fake_hl, fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = KdeContainerConfig::parse(&sample_kde_config_text(&fake_hl, &sysroot)).unwrap();
        let id = UserIdentity {
            // SAFETY: `geteuid` is thread-safe and always succeeds.
            uid: unsafe { libc::geteuid() },
            // SAFETY: `getegid` is thread-safe and always succeeds.
            gid: unsafe { libc::getegid() },
            user: "kdetest".to_owned(),
            group: "staff".to_owned(),
            home: home.clone(),
        };

        // Create two shared Waycompose endpoints + host session bus + unrelated file
        // that must NOT be bound into KDE's isolated container.
        let _wayland = UnixListener::bind(session.join("wayland-0")).unwrap();
        let _gpu = UnixListener::bind(session.join("sv-gpu")).unwrap();
        let _host_bus = UnixListener::bind(session.join("bus")).unwrap();
        fs::write(session.join("unrelated-secret"), b"nope").unwrap();

        // First run: WITH PulseAudio directory.
        fs::create_dir_all(session.join("pulse")).unwrap();

        let mut env_map = BTreeMap::new();
        env_map.insert("PATH", OsString::from("/opt/mac/bin:/usr/bin"));
        env_map.insert("HL_TIMEOUT", OsString::from("15"));
        env_map.insert("LD_LIBRARY_PATH", OsString::from("/bad/lib"));

        let cmd_args = vec![
            OsString::from("/nix/store/sd/bin/systemctl"),
            OsString::from("--version"),
        ];
        let missing_localtime = dir.path().join("no-localtime");
        let req = KdeLaunchRequest {
            cfg: &cfg,
            id: &id,
            session: &session,
            command: &cmd_args,
            resolv_sources: &[],
            localtime_path: &missing_localtime,
            scutil_bin: None,
            ncpu: 6,
        };
        let mut cmd = prepare_kde_container_command(&req, |k| env_map.get(k).cloned()).unwrap();
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();

        let kde_root = session.join("kde");
        let kde_runtime = kde_root.join("runtime");
        assert!(kde_root.join("tmp").is_dir());
        assert!(kde_root.join("shm").is_dir());
        assert!(kde_root.join("var/lib").is_dir());
        assert!(kde_root.join("binfmt").is_dir());
        assert!(kde_root.join(format!("run/user/{}", id.uid)).is_dir());
        assert!(kde_root.join("run/dbus").is_dir());
        assert!(kde_root.join("run/systemd/system").is_dir());
        assert!(kde_root.join("run/opengl-driver").is_dir());
        assert!(kde_root.join("run/current-system").is_dir());
        assert!(kde_root.join("run/waycompose-host").is_dir());
        assert!(home.join(".config").is_dir());
        assert!(home.join(".local/share").is_dir());
        assert!(home.join(".local/state").is_dir());
        assert!(home.join(".cache").is_dir());
        assert_eq!(
            fs::metadata(&kde_runtime).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(kde_root.join("run/waycompose-host/wayland-0").is_file());
        assert!(kde_root.join("run/waycompose-host/sv-gpu").is_file());
        assert!(!kde_root.join("run/waycompose-host/bus").exists());
        assert!(!kde_root.join("run/waycompose-host/unrelated-secret").exists());
        assert!(kde_runtime.join("pulse").is_dir());

        let passwd = fs::read_to_string(kde_root.join("passwd")).unwrap();
        let group = fs::read_to_string(kde_root.join("group")).unwrap();
        assert!(passwd.contains("root:x:0:0:root:/root:/bin/sh\n"));
        assert!(passwd.contains(&format!(
            "kdetest:x:{}:{}:kdetest:/home/user:/bin/bash\n",
            id.uid, id.gid
        )));
        assert!(group.contains(&format!("staff:x:{}:kdetest\n", id.gid)));
        assert_eq!(
            fs::read_to_string(kde_root.join("resolv.conf")).unwrap(),
            DEFAULT_RESOLV_CONF
        );
        assert_eq!(
            fs::read_to_string(kde_root.join("sys-cpu/online")).unwrap(),
            "0-5\n"
        );

        let guest_runtime = format!("/run/user/{}", id.uid);
        assert!(stdout.contains("USER=kdetest\n"), "{stdout}");
        assert!(
            stdout.contains(&format!("XDG_RUNTIME_DIR={guest_runtime}\n")),
            "{stdout}"
        );
        assert!(
            stdout.contains(
                "XDG_DATA_DIRS=/usr/share/waycompose:/nix/store/p1/share:/nix/store/p2/share:/usr/share\n"
            ),
            "{stdout}"
        );
        assert!(stdout.contains("XDG_CURRENT_DESKTOP=KDE\n"), "{stdout}");
        assert!(stdout.contains("KDE_SESSION_VERSION=6\n"), "{stdout}");
        assert!(
            stdout.contains(&format!("KDE_SESSION_UID={}\n", id.uid)),
            "{stdout}"
        );
        assert!(stdout.contains("QT_WAYLAND_RECONNECT=1\n"), "{stdout}");
        assert!(
            stdout.contains("HL_HOST_PATH=/opt/mac/bin:/usr/bin\n"),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "HL_BINFMT_MIRROR_ROOT={}\n",
                kde_root.join("binfmt").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains("SV_DRM_NODE=/dev/dri/renderD128\n"),
            "{stdout}"
        );
        assert!(
            stdout.contains("PATH=/nix/store/kde/bin:/bin:/usr/bin\n"),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!("PULSE_SERVER=unix:{guest_runtime}/pulse/native\n")),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!("PULSE_COOKIE={guest_runtime}/pulse/cookie\n")),
            "{stdout}"
        );
        assert!(stdout.contains("LD_LIBRARY_PATH=UNSET\n"), "{stdout}");
        assert!(stdout.contains("[--timeout] [15]"), "{stdout}");
        assert!(
            stdout.contains("[--guest-home] [/home/user] [--guest-cwd] [/home/user]"),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "[--bind] [{}:/run/waycompose-host/wayland-0]",
                session.join("wayland-0").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "[--bind] [{}:/run/waycompose-host/sv-gpu]",
                session.join("sv-gpu").display()
            )),
            "{stdout}"
        );
        assert!(!stdout.contains("unrelated-secret"), "{stdout}");
        assert!(
            !stdout.contains(&format!(
                "[--bind] [{}:",
                session.join("bus").display()
            )),
            "host session bus must not be bound into isolated KDE container:\n{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "DBUS_SESSION_BUS_ADDRESS=unix:path={guest_runtime}/bus\n"
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "[--bind] [{}:{guest_runtime}/pulse]",
                session.join("pulse").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains("[/nix/store/sd/bin/systemctl] [--version]"),
            "{stdout}"
        );

        // Second run: WITHOUT PulseAudio directory -> PULSE_SERVER / PULSE_COOKIE unset.
        fs::remove_dir_all(session.join("pulse")).unwrap();
        env_map.insert("PULSE_SERVER", OsString::from("unix:/stale"));
        env_map.insert("PULSE_COOKIE", OsString::from("/stale/cookie"));
        let mut cmd2 = prepare_kde_container_command(&req, |k| env_map.get(k).cloned()).unwrap();
        let out2 = cmd2.output().unwrap();
        assert!(out2.status.success(), "{out2:?}");
        let stdout2 = String::from_utf8(out2.stdout).unwrap();
        assert!(stdout2.contains("PULSE_SERVER=UNSET\n"), "{stdout2}");
        assert!(stdout2.contains("PULSE_COOKIE=UNSET\n"), "{stdout2}");
    }

    #[test]
    fn kde_container_runner_exact_parity_for_plasma_kwin_wayland() {
        let dir = TempDir::new("kde-kwin-parity");
        let home = dir.path().join("home");
        let session = dir.path().join("session");
        let sysroot = dir.path().join("sysroot");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&session).unwrap();
        fs::create_dir_all(&sysroot).unwrap();

        let fake_hl = dir.path().join("fake-hl");
        fs::write(
            &fake_hl,
            "#!/bin/sh\n\
             for k in \
               USER LOGNAME SHELL HL_BINFMT_MIRROR_ROOT HL_ELF_TRAMPOLINE HL_HOST_PATH \
               XDG_RUNTIME_DIR TMPDIR XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME \
               XDG_DATA_DIRS XDG_CONFIG_DIRS QT_PLUGIN_PATH QML_IMPORT_PATH QML2_IMPORT_PATH \
               NIXPKGS_QT6_QML_IMPORT_PATH QML_FORCE_DISK_CACHE XCURSOR_PATH XCURSOR_THEME XCURSOR_SIZE \
               XDG_SEAT XDG_VTNR XDG_SESSION_ID XDG_SESSION_CLASS XDG_SESSION_TYPE \
               XDG_SESSION_DESKTOP XDG_CURRENT_DESKTOP XDG_MENU_PREFIX \
               KDE_FULL_SESSION KDE_SESSION_VERSION KDE_SESSION_UID QT_WAYLAND_RECONNECT \
               XKB_CONFIG_ROOT SPA_PLUGIN_DIR PIPEWIRE_MODULE_DIR TERMINFO_DIRS TERM LANG LC_ALL \
               SV_DRM_NODE PATH PULSE_SERVER PULSE_COOKIE \
               WAYLAND_DISPLAY SV_SOCKET SV_BELL WC_HL_PRIME WC_HL_RELAY HL_CONTAINER_SOCKET \
               DBUS_SESSION_BUS_ADDRESS DBUS_SYSTEM_BUS_ADDRESS CUPS_SERVER SYSTEMD_UNIT_PATH \
               WC_HL_COMPOSITOR_MODE KWIN_RENDER_NODES KWIN_DISABLE_VULKAN KWIN_NO_TIMER_QUERY \
               DYLD_LIBRARY_PATH DYLD_INSERT_LIBRARIES VK_DRIVER_FILES VK_ICD_FILENAMES \
               MESA_LOADER_DRIVER_OVERRIDE GALLIUM_DRIVER LIBGL_DRIVERS_PATH \
               __EGL_VENDOR_LIBRARY_FILENAMES LIBVA_DRIVER_NAME LIBVA_DRIVERS_PATH LD_LIBRARY_PATH; \
             do\n\
               eval \"v=\\${$k-__UNSET__}\"\n\
               printf 'ENV:%s=%s\\n' \"$k\" \"$v\"\n\
             done\n\
             for a in \"$@\"; do printf 'ARG:%s\\n' \"$a\"; done\n",
        )
        .unwrap();
        fs::set_permissions(&fake_hl, fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = KdeContainerConfig::parse(&sample_kde_config_text(&fake_hl, &sysroot)).unwrap();
        let id = UserIdentity {
            // SAFETY: `geteuid` is thread-safe and always succeeds.
            uid: unsafe { libc::geteuid() },
            // SAFETY: `getegid` is thread-safe and always succeeds.
            gid: unsafe { libc::getegid() },
            user: "kdetest".to_owned(),
            group: "staff".to_owned(),
            home: home.clone(),
        };

        let _wl = UnixListener::bind(session.join("wayland-0")).unwrap();
        let _prime = UnixListener::bind(session.join("wayland-0.prime")).unwrap();
        let _gpu = UnixListener::bind(session.join("sv-gpu")).unwrap();
        let _bell = UnixListener::bind(session.join("sv-gpu.bell")).unwrap();
        let _relay = UnixListener::bind(session.join("sv-gpu.relay")).unwrap();
        fs::create_dir_all(session.join("pulse")).unwrap();

        let kde_root = session.join("kde");
        let kde_runtime = kde_root.join("runtime");
        let guest_runtime = format!("/run/user/{}", id.uid);
        let host_mgr = kde_runtime.join("wc-hl-desktop.mgr.sock");
        let host_prime = session.join("wayland-0.prime");
        let host_relay = session.join("sv-gpu.relay");

        let mut env_map = BTreeMap::new();
        env_map.insert("PATH", OsString::from("/opt/mac/bin:/usr/bin"));
        env_map.insert("WC_KWIN_BACKEND", OsString::from("wayland"));
        env_map.insert("WAYLAND_DISPLAY", OsString::from("/run/waycompose-host/wayland-0"));
        env_map.insert("SV_SOCKET", OsString::from("/run/waycompose-host/sv-gpu"));
        env_map.insert("SV_BELL", OsString::from("/run/waycompose-host/sv-gpu.bell"));
        env_map.insert("WC_HL_PRIME", host_prime.clone().into_os_string());
        env_map.insert("WC_HL_RELAY", host_relay.clone().into_os_string());
        env_map.insert("HL_CONTAINER_SOCKET", host_mgr.clone().into_os_string());
        env_map.insert(
            "DBUS_SESSION_BUS_ADDRESS",
            OsString::from(format!("unix:path={guest_runtime}/bus")),
        );
        env_map.insert(
            "DBUS_SYSTEM_BUS_ADDRESS",
            OsString::from("unix:path=/run/dbus/system_bus_socket"),
        );
        env_map.insert("SYSTEMD_UNIT_PATH", OsString::from("/etc/systemd/user"));
        env_map.insert("WC_HL_COMPOSITOR_MODE", OsString::from("kwin"));
        env_map.insert("KWIN_DISABLE_VULKAN", OsString::from("1"));
        env_map.insert("KWIN_NO_TIMER_QUERY", OsString::from("1"));

        let cmd_args = vec![
            OsString::from("/nix/store/cu/bin/env"),
            OsString::from(format!("HL_CONTAINER_SOCKET={guest_runtime}/wc-hl-desktop.mgr.sock")),
            OsString::from("/nix/store/sd/lib/systemd/systemd"),
            OsString::from("--user"),
            OsString::from("--unit=plasma-workspace-wayland.target"),
        ];
        let missing_localtime = dir.path().join("no-localtime");
        let req = KdeLaunchRequest {
            cfg: &cfg,
            id: &id,
            session: &session,
            command: &cmd_args,
            resolv_sources: &[],
            localtime_path: &missing_localtime,
            scutil_bin: None,
            ncpu: 6,
        };
        let mut cmd = prepare_kde_container_command(&req, |k| env_map.get(k).cloned()).unwrap();
        // Inject caller-exported env (matching `desktopLauncherScript`) and host pollution
        // that `UNSET_ENV_VARS` must clear before execing `hl`.
        for (k, v) in &env_map {
            if *k != "PATH" {
                cmd.env(k, v);
            }
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();

        let mut env_out = BTreeMap::new();
        let mut args_out = Vec::new();
        for line in stdout.lines() {
            if let Some(rest) = line.strip_prefix("ENV:") {
                let (k, v) = rest.split_once('=').unwrap();
                env_out.insert(k.to_owned(), v.to_owned());
            } else if let Some(arg) = line.strip_prefix("ARG:") {
                args_out.push(arg.to_owned());
            }
        }

        // Exact argument order and all 21 static + 5 endpoint + 1 pulse binds.
        let expected_args = vec![
            "--audio-backend".to_owned(),
            "null".to_owned(),
            "--fs-mode=rooted".to_owned(),
            "--isolated".to_owned(),
            "--sysroot".to_owned(),
            sysroot.display().to_string(),
            "--guest-home".to_owned(),
            "/home/user".to_owned(),
            "--guest-cwd".to_owned(),
            "/home/user".to_owned(),
            "--bind".to_owned(),
            format!("{}:/home:ro", sysroot.join("home").display()),
            "--bind".to_owned(),
            format!("{}:/home/user", home.display()),
            "--bind".to_owned(),
            format!("{}:/run", kde_root.join("run").display()),
            "--bind".to_owned(),
            format!("{}:{guest_runtime}", kde_runtime.display()),
            "--bind".to_owned(),
            format!("{}:/dev/shm", kde_root.join("shm").display()),
            "--bind".to_owned(),
            format!("{}:/tmp", kde_root.join("tmp").display()),
            "--bind".to_owned(),
            format!("{}:/var/tmp", kde_root.join("tmp").display()),
            "--bind".to_owned(),
            format!("{}:/var/lib", kde_root.join("var/lib").display()),
            "--bind".to_owned(),
            format!("{}:/var/log", kde_root.join("var/log").display()),
            "--bind".to_owned(),
            format!("{}:/dev/dri:ro", sysroot.join("dev/dri").display()),
            "--bind".to_owned(),
            format!("{}:/sys:ro", sysroot.join("sys").display()),
            "--bind".to_owned(),
            format!("{}:/sys/devices/system/cpu:ro", kde_root.join("sys-cpu").display()),
            "--bind".to_owned(),
            format!("{}:/run/opengl-driver:ro", sysroot.join("run/opengl-driver").display()),
            "--bind".to_owned(),
            format!("{}:/run/current-system:ro", sysroot.join("run/current-system").display()),
            "--bind".to_owned(),
            format!("{}:/run/wrappers:ro", sysroot.join("run/wrappers").display()),
            "--bind".to_owned(),
            format!("{}:/etc:ro", sysroot.join("etc").display()),
            "--bind".to_owned(),
            format!("{}:/etc/passwd:ro", kde_root.join("passwd").display()),
            "--bind".to_owned(),
            format!("{}:/etc/group:ro", kde_root.join("group").display()),
            "--bind".to_owned(),
            format!("{}:/etc/resolv.conf:ro", kde_root.join("resolv.conf").display()),
            "--bind".to_owned(),
            format!("{}:/usr:ro", sysroot.join("usr").display()),
            "--bind".to_owned(),
            format!("{}:/bin:ro", sysroot.join("bin").display()),
            "--bind".to_owned(),
            "/nix/store:/nix/store:ro".to_owned(),
            "--bind".to_owned(),
            format!("{}:/run/waycompose-host/wayland-0", session.join("wayland-0").display()),
            "--bind".to_owned(),
            format!("{}:/run/waycompose-host/wayland-0.prime", session.join("wayland-0.prime").display()),
            "--bind".to_owned(),
            format!("{}:/run/waycompose-host/sv-gpu", session.join("sv-gpu").display()),
            "--bind".to_owned(),
            format!("{}:/run/waycompose-host/sv-gpu.bell", session.join("sv-gpu.bell").display()),
            "--bind".to_owned(),
            format!("{}:/run/waycompose-host/sv-gpu.relay", session.join("sv-gpu.relay").display()),
            "--bind".to_owned(),
            format!("{}:{guest_runtime}/pulse", session.join("pulse").display()),
            "/nix/store/cu/bin/env".to_owned(),
            format!("HL_CONTAINER_SOCKET={guest_runtime}/wc-hl-desktop.mgr.sock"),
            "/nix/store/sd/lib/systemd/systemd".to_owned(),
            "--user".to_owned(),
            "--unit=plasma-workspace-wayland.target".to_owned(),
        ];
        assert_eq!(args_out, expected_args);

        // Exact env parity with `60314d53` Bash `containerRunner` and `plasma-kwin_wayland.service`.
        assert_eq!(env_out["USER"], "kdetest");
        assert_eq!(env_out["LOGNAME"], "kdetest");
        assert_eq!(env_out["SHELL"], "/bin/bash");
        assert_eq!(env_out["HL_BINFMT_MIRROR_ROOT"], kde_root.join("binfmt").display().to_string());
        assert_eq!(env_out["HL_ELF_TRAMPOLINE"], "/nix/store/aaaa-tools/bin/wc-elf-trampoline");
        assert_eq!(env_out["HL_HOST_PATH"], "/opt/mac/bin:/usr/bin");
        assert_eq!(env_out["XDG_RUNTIME_DIR"], guest_runtime);
        assert_eq!(env_out["TMPDIR"], "/tmp");
        assert_eq!(env_out["XDG_CONFIG_HOME"], "/home/user/.config");
        assert_eq!(env_out["XDG_DATA_HOME"], "/home/user/.local/share");
        assert_eq!(env_out["XDG_STATE_HOME"], "/home/user/.local/state");
        assert_eq!(env_out["XDG_CACHE_HOME"], "/home/user/.cache");
        assert_eq!(
            env_out["XDG_DATA_DIRS"],
            "/usr/share/waycompose:/nix/store/p1/share:/nix/store/p2/share:/usr/share"
        );
        assert_eq!(env_out["XDG_CONFIG_DIRS"], "/nix/store/p1/etc/xdg:/etc/xdg");
        assert_eq!(env_out["QT_PLUGIN_PATH"], "/nix/store/p1/lib/qt-6/plugins");
        assert_eq!(env_out["QML_IMPORT_PATH"], "__UNSET__");
        assert_eq!(env_out["QML2_IMPORT_PATH"], "__UNSET__");
        assert_eq!(env_out["NIXPKGS_QT6_QML_IMPORT_PATH"], "/nix/store/p1/lib/qt-6/qml");
        assert_eq!(env_out["QML_FORCE_DISK_CACHE"], "1");
        assert_eq!(
            env_out["XCURSOR_PATH"],
            "/home/user/.local/share/icons:/nix/store/p1/share/icons:/usr/share/icons"
        );
        assert_eq!(env_out["XCURSOR_THEME"], "breeze_cursors");
        assert_eq!(env_out["XCURSOR_SIZE"], "24");
        assert_eq!(env_out["XDG_SEAT"], "seat0");
        assert_eq!(env_out["XDG_VTNR"], "1");
        assert_eq!(env_out["XDG_SESSION_ID"], "1");
        assert_eq!(env_out["XDG_SESSION_CLASS"], "user");
        assert_eq!(env_out["XDG_SESSION_TYPE"], "wayland");
        assert_eq!(env_out["XDG_SESSION_DESKTOP"], "KDE");
        assert_eq!(env_out["XDG_CURRENT_DESKTOP"], "KDE");
        assert_eq!(env_out["XDG_MENU_PREFIX"], "plasma-");
        assert_eq!(env_out["KDE_FULL_SESSION"], "true");
        assert_eq!(env_out["KDE_SESSION_VERSION"], "6");
        assert_eq!(env_out["KDE_SESSION_UID"], id.uid.to_string());
        assert_eq!(env_out["QT_WAYLAND_RECONNECT"], "1");
        assert_eq!(env_out["XKB_CONFIG_ROOT"], "/nix/store/xkb/share/X11/xkb");
        assert_eq!(env_out["SPA_PLUGIN_DIR"], "/nix/store/pw/lib/spa-0.2");
        assert_eq!(env_out["PIPEWIRE_MODULE_DIR"], "/nix/store/pw/lib/pipewire-0.3");
        assert_eq!(env_out["TERMINFO_DIRS"], "/usr/share/terminfo:/nix/store/nc/share/terminfo");
        assert_eq!(env_out["TERM"], "xterm-256color");
        assert_eq!(env_out["LANG"], "C.UTF-8");
        assert_eq!(env_out["LC_ALL"], "C.UTF-8");
        assert_eq!(env_out["SV_DRM_NODE"], "/dev/dri/renderD128");
        assert_eq!(env_out["PATH"], "/nix/store/kde/bin:/bin:/usr/bin");
        assert_eq!(env_out["PULSE_SERVER"], format!("unix:{guest_runtime}/pulse/native"));
        assert_eq!(env_out["PULSE_COOKIE"], format!("{guest_runtime}/pulse/cookie"));

        // Caller-exported Wayland / GPU / D-Bus / systemd env must be preserved untouched.
        assert_eq!(env_out["WAYLAND_DISPLAY"], "/run/waycompose-host/wayland-0");
        assert_eq!(env_out["SV_SOCKET"], "/run/waycompose-host/sv-gpu");
        assert_eq!(env_out["SV_BELL"], "/run/waycompose-host/sv-gpu.bell");
        assert_eq!(env_out["WC_HL_PRIME"], host_prime.display().to_string());
        assert_eq!(env_out["WC_HL_RELAY"], host_relay.display().to_string());
        assert_eq!(env_out["HL_CONTAINER_SOCKET"], host_mgr.display().to_string());
        assert_eq!(env_out["DBUS_SESSION_BUS_ADDRESS"], format!("unix:path={guest_runtime}/bus"));
        assert_eq!(env_out["DBUS_SYSTEM_BUS_ADDRESS"], "unix:path=/run/dbus/system_bus_socket");
        assert_eq!(env_out["CUPS_SERVER"], "/run/cups/cups.sock");
        assert!(kde_root.join("run/cups").is_dir());
        assert!(kde_root.join("run/log/journal").is_dir());
        assert!(kde_root.join("var/log").is_dir());
        assert_eq!(env_out["SYSTEMD_UNIT_PATH"], "/etc/systemd/user");
        assert_eq!(env_out["WC_HL_COMPOSITOR_MODE"], "kwin");
        assert!(!env_out.contains_key("KWIN_RENDER_NODES"));
        assert_eq!(env_out["KWIN_DISABLE_VULKAN"], "1");
        assert_eq!(env_out["KWIN_NO_TIMER_QUERY"], "1");
        // DRM udev database for card0 + renderD128 is populated even in nested Wayland mode.
        assert!(kde_root.join("run/udev/data/c226:0").is_file());
        assert!(kde_root.join("run/udev/data/c226:128").is_file());

        // All 11 host graphics/linker overrides plus WC_DSL_CONFIG must be explicitly removed.
        let cmd_envs: BTreeMap<&OsStr, Option<&OsStr>> = cmd.get_envs().collect();
        for key in UNSET_ENV_VARS {
            assert_eq!(
                cmd_envs.get(OsStr::new(key)),
                Some(&None),
                "expected {key} explicitly removed on Command"
            );
            assert_eq!(env_out[*key], "__UNSET__", "expected {key} unset");
        }
        assert_eq!(
            cmd_envs.get(OsStr::new("WC_DSL_CONFIG")),
            Some(&None),
            "expected WC_DSL_CONFIG explicitly removed on KDE Command"
        );

        // Desktop session handoff must strip WC_DSL_CONFIG so nested container runners
        // always load their own `kde-container.conf`.
        let fake_exe = dir.path().join("pkg/bin/wc-dsl-launch");
        let fake_sess = dir.path().join("pkg/libexec/darwin-subsystem-linux-desktop-session");
        fs::create_dir_all(fake_exe.parent().unwrap()).unwrap();
        fs::create_dir_all(fake_sess.parent().unwrap()).unwrap();
        fs::write(&fake_sess, "#!/bin/sh\nprintf 'CFG=%s\\n' \"${WC_DSL_CONFIG-__UNSET__}\"\n").unwrap();
        fs::set_permissions(&fake_sess, fs::Permissions::from_mode(0o755)).unwrap();
        let mut sess_cmd = prepare_desktop_session_command(&fake_exe, None, &[]).unwrap();
        let sess_envs: BTreeMap<&OsStr, Option<&OsStr>> = sess_cmd.get_envs().collect();
        assert_eq!(
            sess_envs.get(OsStr::new("WC_DSL_CONFIG")),
            Some(&None),
            "expected WC_DSL_CONFIG explicitly removed on desktop session Command"
        );
        let sess_out = sess_cmd.output().unwrap();
        assert!(sess_out.status.success(), "{sess_out:?}");
        assert_eq!(String::from_utf8(sess_out.stdout).unwrap(), "CFG=__UNSET__\n");
    }

    #[test]
    fn gnome_container_runner_prepares_udev_passwd_session_id_virtual_root_and_exec_args() {
        let dir = TempDir::new("gnome-e2e");
        let home = dir.path().join("home");
        let session = dir.path().join("session");
        let sysroot = dir.path().join("sysroot");
        let ca_bundle = dir.path().join("ca-bundle.crt");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&session).unwrap();
        fs::create_dir_all(sysroot.join("etc")).unwrap();
        fs::write(&ca_bundle, b"FAKE CERT\n").unwrap();
        fs::write(
            sysroot.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\ndbus:x:81:81:dbus:/:/sbin/nologin\n",
        )
        .unwrap();
        fs::write(sysroot.join("etc/group"), "root:x:0:\ndbus:x:81:\n").unwrap();
        fs::write(
            sysroot.join("etc/shadow"),
            "root:!:20000:0:99999:7:::\ndbus:!:20000:0:99999:7:::\n",
        )
        .unwrap();

        let fake_hl = dir.path().join("fake-hl");
        fs::write(
            &fake_hl,
            "#!/bin/sh\n\
             printf 'XDG_SESSION_ID=%s\\n' \"$XDG_SESSION_ID\"\n\
             printf 'XDG_VTNR=%s\\n' \"$XDG_VTNR\"\n\
             printf 'XDG_CURRENT_DESKTOP=%s\\n' \"$XDG_CURRENT_DESKTOP\"\n\
             printf 'WAYLAND_DISPLAY=%s\\n' \"${WAYLAND_DISPLAY:-UNSET}\"\n\
             printf 'HL_VIRTUAL_ROOT=%s\\n' \"${HL_VIRTUAL_ROOT:-UNSET}\"\n\
             printf 'HL_CONTAINER_SOCKET=%s\\n' \"${HL_CONTAINER_SOCKET:-UNSET}\"\n\
             printf 'WC_HL_PRIME=%s\\n' \"${WC_HL_PRIME:-UNSET}\"\n\
             printf 'WC_HL_RELAY=%s\\n' \"${WC_HL_RELAY:-UNSET}\"\n\
             printf 'SV_SOCKET=%s\\n' \"${SV_SOCKET:-UNSET}\"\n\
             printf 'SV_BELL=%s\\n' \"${SV_BELL:-UNSET}\"\n\
             printf 'MUTTER_DEBUG_DUMMY_MODE_SPECS=%s\\n' \"${MUTTER_DEBUG_DUMMY_MODE_SPECS:-UNSET}\"\n\
             printf 'HL_MAX_USER_NAMESPACES=%s\\n' \"${HL_MAX_USER_NAMESPACES:-UNSET}\"\n\
             printf 'GST_PLUGIN_SYSTEM_PATH_1_0=%s\\n' \"${GST_PLUGIN_SYSTEM_PATH_1_0:-UNSET}\"\n\
             printf 'PATH=%s\\n' \"$PATH\"\n\
             printf 'HL_HOST_PATH=%s\\n' \"$HL_HOST_PATH\"\n\
             printf 'PULSE_SERVER=%s\\n' \"${PULSE_SERVER:-UNSET}\"\n\
             printf 'CUPS_SERVER=%s\\n' \"${CUPS_SERVER:-UNSET}\"\n\
             printf 'ARGS:'\n\
             for a in \"$@\"; do printf ' [%s]' \"$a\"; done\n\
             printf '\\n'\n",
        )
        .unwrap();
        fs::set_permissions(&fake_hl, fs::Permissions::from_mode(0o755)).unwrap();

        let cfg =
            GnomeContainerConfig::parse(&sample_gnome_config_text(&fake_hl, &sysroot, &ca_bundle))
                .unwrap();
        let id = UserIdentity {
            // SAFETY: `geteuid` is thread-safe and always succeeds.
            uid: unsafe { libc::geteuid() },
            // SAFETY: `getegid` is thread-safe and always succeeds.
            gid: unsafe { libc::getegid() },
            user: "gnometest".to_owned(),
            group: "staff".to_owned(),
            home: home.clone(),
        };

        let gnome_root = session.join("gnome");
        let gnome_runtime = gnome_root.join("runtime");
        fs::create_dir_all(gnome_root.join("run")).unwrap();
        fs::create_dir_all(&gnome_runtime).unwrap();
        fs::write(gnome_root.join("run/waycompose-session-id"), "c7\r\n").unwrap();

        // Bind host & GNOME container sockets.
        let _host_wl = UnixListener::bind(session.join("wayland-0")).unwrap();
        let _host_prime = UnixListener::bind(session.join("wayland-0.prime")).unwrap();
        let _host_gpu = UnixListener::bind(session.join("sv-gpu")).unwrap();
        let _host_bell = UnixListener::bind(session.join("sv-gpu.bell")).unwrap();
        let _host_relay = UnixListener::bind(session.join("sv-gpu.relay")).unwrap();
        let _gnome_mgr = UnixListener::bind(gnome_root.join("wc-hl-gnome.mgr.sock")).unwrap();
        let _gnome_bridge = UnixListener::bind(gnome_root.join("gnome-window-bridge.sock")).unwrap();
        let _gnome_wl = UnixListener::bind(gnome_runtime.join("wayland-0")).unwrap();

        let cmd_args = vec![
            OsString::from("/nix/store/gs/bin/gnome-session"),
            OsString::from("--session=gnome"),
        ];
        let missing_localtime = dir.path().join("no-localtime");
        let req = GnomeLaunchRequest {
            cfg: &cfg,
            id: &id,
            session: &session,
            command: &cmd_args,
            resolv_sources: &[],
            localtime_path: &missing_localtime,
            scutil_bin: None,
            ncpu: 4,
        };

        let mut env_map = BTreeMap::new();
        env_map.insert("PATH", OsString::from("/usr/bin:/bin"));
        env_map.insert("HL_GNOME_RES", OsString::from("1920x1080"));
        env_map.insert("HL_TIMEOUT", OsString::from("30"));

        let mut cmd = prepare_gnome_container_command(&req, |k| env_map.get(k).cloned()).unwrap();
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();

        // Verify directory layout & permissions.
        assert_eq!(
            fs::metadata(&gnome_runtime).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(gnome_root.join("var/lib/AccountsService/users").is_dir());
        assert!(gnome_root.join("var/lib/AccountsService/icons").is_dir());
        assert!(gnome_root.join("var/lib/upower").is_dir());
        assert!(gnome_root.join("var/lib/polkit-1").is_dir());
        assert!(gnome_root.join("var/log").is_dir());
        assert!(gnome_root.join("run/cups").is_dir());
        assert!(gnome_root.join("run/log/journal").is_dir());
        assert!(home.join(".config").is_dir());

        // Verify udev database & tag files.
        for &(name, expected) in SEAT_UDEV_DATA_FILES {
            let actual = fs::read_to_string(gnome_root.join("run/udev/data").join(name)).unwrap();
            assert_eq!(actual, expected, "udev data mismatch for {name}");
        }
        for rel in SEAT_UDEV_TOUCH_FILES {
            assert!(gnome_root.join(rel).is_file(), "missing udev file {rel}");
        }

        // Verify passwd / group / shadow merge (non-root user appended).
        let passwd = fs::read_to_string(gnome_root.join("passwd")).unwrap();
        let group = fs::read_to_string(gnome_root.join("group")).unwrap();
        let shadow = fs::read_to_string(gnome_root.join("shadow")).unwrap();
        assert!(passwd.contains("dbus:x:81:81:dbus:/:/sbin/nologin\n"));
        assert!(passwd.contains(&format!(
            "gnometest:x:{}:{}:gnometest:/home/user:/bin/bash\n",
            id.uid, id.gid
        )));
        assert!(group.contains(&format!("staff:x:{}:gnometest\n", id.gid)));
        assert!(shadow.contains("gnometest:!:20000:0:99999:7:::\n"));

        // Verify uid == 0 / gid == 0 does NOT append duplicate entries.
        let root_dir = TempDir::new("gnome-root-id");
        let root_id = UserIdentity {
            uid: 0,
            gid: 0,
            user: "root".to_owned(),
            group: "root".to_owned(),
            home: home.clone(),
        };
        ensure_gnome_passwd_group_shadow(root_dir.path(), &sysroot, &root_id).unwrap();
        assert_eq!(
            fs::read_to_string(root_dir.path().join("passwd")).unwrap(),
            "root:x:0:0:root:/root:/bin/sh\ndbus:x:81:81:dbus:/:/sbin/nologin\n"
        );
        assert_eq!(
            fs::read_to_string(root_dir.path().join("group")).unwrap(),
            "root:x:0:\ndbus:x:81:\n"
        );
        assert_eq!(
            fs::read_to_string(root_dir.path().join("shadow")).unwrap(),
            "root:!:20000:0:99999:7:::\ndbus:!:20000:0:99999:7:::\n"
        );

        // Verify GNOME runtime environment & direct hl invocation (no `env -- PATH=` wrapper).
        assert!(stdout.contains("XDG_SESSION_ID=c7\n"), "{stdout}");
        assert!(stdout.contains("XDG_VTNR=0\n"), "{stdout}");
        assert!(stdout.contains("XDG_CURRENT_DESKTOP=GNOME\n"), "{stdout}");
        assert!(stdout.contains("WAYLAND_DISPLAY=wayland-0\n"), "{stdout}");
        assert!(
            stdout.contains(&format!(
                "HL_CONTAINER_SOCKET={}\n",
                gnome_root.join("wc-hl-gnome.mgr.sock").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "WC_HL_PRIME={}\n",
                session.join("wayland-0.prime").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "WC_HL_RELAY={}\n",
                session.join("sv-gpu.relay").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains("SV_SOCKET=/run/waycompose-host/sv-gpu\n"),
            "{stdout}"
        );
        assert!(
            stdout.contains("SV_BELL=/run/waycompose-host/sv-gpu.bell\n"),
            "{stdout}"
        );
        // Normal (non-headless) GNOME session must NOT set MUTTER_DEBUG_DUMMY_MODE_SPECS.
        assert!(
            stdout.contains("MUTTER_DEBUG_DUMMY_MODE_SPECS=UNSET\n"),
            "{stdout}"
        );
        // Headless GNOME mode (`HL_GNOME_HEADLESS=1`) scopes MUTTER_DEBUG_DUMMY_MODE_SPECS.
        env_map.insert("HL_GNOME_HEADLESS", OsString::from("1"));
        let mut headless_cmd =
            prepare_gnome_container_command(&req, |k| env_map.get(k).cloned()).unwrap();
        let headless_out = headless_cmd.output().unwrap();
        assert!(headless_out.status.success(), "{headless_out:?}");
        let headless_stdout = String::from_utf8(headless_out.stdout).unwrap();
        assert!(
            headless_stdout.contains("MUTTER_DEBUG_DUMMY_MODE_SPECS=1920x1080\n"),
            "{headless_stdout}"
        );
        env_map.remove("HL_GNOME_HEADLESS");
        assert!(stdout.contains("HL_MAX_USER_NAMESPACES=UNSET\n"), "{stdout}");
        assert!(
            stdout.contains(
                "GST_PLUGIN_SYSTEM_PATH_1_0=/nix/store/gst/lib/gstreamer-1.0:/nix/store/gst-rs/lib/gstreamer-1.0\n"
            ),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "[--bind] [{}:/var/log]",
                gnome_root.join("var/log").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains("PATH=/nix/store/gnome/bin:/bin:/usr/bin\n"),
            "{stdout}"
        );
        assert!(stdout.contains("HL_HOST_PATH=/usr/bin:/bin\n"), "{stdout}");
        assert!(stdout.contains("PULSE_SERVER=UNSET\n"), "{stdout}");
        assert!(
            stdout.contains("CUPS_SERVER=/run/cups/cups.sock\n"),
            "{stdout}"
        );
        assert!(stdout.contains("[--timeout] [30]"), "{stdout}");
        assert!(
            stdout.contains(&format!(
                "[--bind] [{}:/run/wrappers:ro]",
                sysroot.join("run/wrappers").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "[--bind] [{}:/etc/ssl/certs/ca-certificates.crt:ro]",
                ca_bundle.display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "[--bind] [{}:/run/waycompose-host/wc-hl-gnome.mgr.sock]",
                gnome_root.join("wc-hl-gnome.mgr.sock").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "[--bind] [{}:/run/waycompose-host/gnome-window-bridge.sock]",
                gnome_root.join("gnome-window-bridge.sock").display()
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains("[/nix/store/gs/bin/gnome-session] [--session=gnome]"),
            "{stdout}"
        );

        // Test HL_VIRTUAL_ROOT=1 preserves WAYLAND_DISPLAY instead of rewriting to wayland-0,
        // and explicit XDG_SESSION_ID overrides the file.
        let mut vr_env = BTreeMap::new();
        vr_env.insert("HL_VIRTUAL_ROOT", OsString::from("1"));
        vr_env.insert("WAYLAND_DISPLAY", OsString::from("custom-vr"));
        vr_env.insert("XDG_SESSION_ID", OsString::from("99"));
        let mut vr_cmd = prepare_gnome_container_command(&req, |k| vr_env.get(k).cloned()).unwrap();
        let vr_out = vr_cmd.output().unwrap();
        assert!(vr_out.status.success(), "{vr_out:?}");
        let vr_stdout = String::from_utf8(vr_out.stdout).unwrap();
        assert!(vr_stdout.contains("HL_VIRTUAL_ROOT=1\n"), "{vr_stdout}");
        assert!(vr_stdout.contains("WAYLAND_DISPLAY=custom-vr\n"), "{vr_stdout}");
        assert!(vr_stdout.contains("XDG_SESSION_ID=99\n"), "{vr_stdout}");

        // Test WAYLAND_DISPLAY=/run/waycompose-host/wayland-0 is preserved without HL_VIRTUAL_ROOT,
        // and missing gnome_runtime/wayland-0 unsets non-host WAYLAND_DISPLAY.
        let mut host_wl_env = BTreeMap::new();
        host_wl_env.insert(
            "WAYLAND_DISPLAY",
            OsString::from("/run/waycompose-host/wayland-0"),
        );
        let mut host_wl_cmd =
            prepare_gnome_container_command(&req, |k| host_wl_env.get(k).cloned()).unwrap();
        let host_wl_stdout = String::from_utf8(host_wl_cmd.output().unwrap().stdout).unwrap();
        assert!(
            host_wl_stdout.contains("WAYLAND_DISPLAY=/run/waycompose-host/wayland-0\n"),
            "{host_wl_stdout}"
        );

        drop(_gnome_wl);
        fs::remove_file(gnome_runtime.join("wayland-0")).unwrap();
        let mut no_wl_env = BTreeMap::new();
        no_wl_env.insert("WAYLAND_DISPLAY", OsString::from("stale-display"));
        let mut no_wl_cmd =
            prepare_gnome_container_command(&req, |k| no_wl_env.get(k).cloned()).unwrap();
        let no_wl_stdout = String::from_utf8(no_wl_cmd.output().unwrap().stdout).unwrap();
        assert!(
            no_wl_stdout.contains("WAYLAND_DISPLAY=UNSET\n"),
            "{no_wl_stdout}"
        );
    }

    #[test]
    fn detect_host_timezone_resolves_symlinks_and_extracts_iana_names() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("tz-detect");
        let taipei = dir.path().join("var/db/timezone/zoneinfo/Asia/Taipei");
        let berlin = dir.path().join("nix/store/tz/share/zoneinfo/Europe/Berlin");
        let buenos_aires = dir
            .path()
            .join("usr/share/zoneinfo/America/Argentina/Buenos_Aires");
        let posix_ny = dir.path().join("usr/share/zoneinfo/posix/America/New_York");
        let plain = dir.path().join("plain-localtime");
        for f in [&taipei, &berlin, &buenos_aires, &posix_ny, &plain] {
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, b"TZif2").unwrap();
        }

        // macOS-style /etc/localtime -> /var/db/timezone/zoneinfo/Asia/Taipei.
        let mac_link = dir.path().join("mac-localtime");
        symlink(&taipei, &mac_link).unwrap();
        let (resolved, iana) = detect_host_timezone(&mac_link).unwrap();
        assert_eq!(resolved, fs::canonicalize(&taipei).unwrap());
        assert_eq!(iana.as_deref(), Some("Asia/Taipei"));

        // Chained NixOS-style symlink: localtime -> static-localtime -> .../zoneinfo/Europe/Berlin.
        let static_link = dir.path().join("static-localtime");
        let nix_link = dir.path().join("nix-localtime");
        symlink(&berlin, &static_link).unwrap();
        symlink(&static_link, &nix_link).unwrap();
        let (resolved, iana) = detect_host_timezone(&nix_link).unwrap();
        assert_eq!(resolved, fs::canonicalize(&berlin).unwrap());
        assert_eq!(iana.as_deref(), Some("Europe/Berlin"));

        // Three-component IANA zone and posix/ prefix stripping.
        let ba_link = dir.path().join("ba-localtime");
        symlink(&buenos_aires, &ba_link).unwrap();
        assert_eq!(
            detect_host_timezone(&ba_link).unwrap().1.as_deref(),
            Some("America/Argentina/Buenos_Aires")
        );

        let posix_link = dir.path().join("posix-localtime");
        symlink(&posix_ny, &posix_link).unwrap();
        assert_eq!(
            detect_host_timezone(&posix_link).unwrap().1.as_deref(),
            Some("America/New_York")
        );

        // Regular file without zoneinfo/ still returns resolved path with iana = None.
        let (resolved, iana) = detect_host_timezone(&plain).unwrap();
        assert_eq!(resolved, fs::canonicalize(&plain).unwrap());
        assert_eq!(iana, None);

        // Missing path, dangling symlink, and directory all return None.
        assert_eq!(detect_host_timezone(&dir.path().join("missing")), None);
        let dangling = dir.path().join("dangling-localtime");
        symlink(dir.path().join("zoneinfo/Asia/Taipei"), &dangling).unwrap();
        assert_eq!(detect_host_timezone(&dangling), None);
        assert_eq!(detect_host_timezone(dir.path()), None);
    }

    #[test]
    fn kde_ssl_env_gnome_xcursor_path_and_timezone_passthrough() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("ssl-tz-cursor");
        let home = dir.path().join("home");
        let session = dir.path().join("session");
        let sysroot = dir.path().join("sysroot");
        let ca_bundle = dir.path().join("ca-bundle.crt");
        let taipei = dir.path().join("var/db/timezone/zoneinfo/Asia/Taipei");
        let localtime = dir.path().join("etc-localtime");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&session).unwrap();
        fs::create_dir_all(sysroot.join("etc")).unwrap();
        fs::create_dir_all(taipei.parent().unwrap()).unwrap();
        fs::write(&ca_bundle, b"FAKE CERT\n").unwrap();
        fs::write(&taipei, b"TZif2").unwrap();
        symlink(&taipei, &localtime).unwrap();
        fs::write(sysroot.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        fs::write(sysroot.join("etc/group"), "root:x:0:\n").unwrap();
        fs::write(sysroot.join("etc/shadow"), "root:!:20000:0:99999:7:::\n").unwrap();

        let fake_hl = dir.path().join("fake-hl");
        fs::write(
            &fake_hl,
            "#!/bin/sh\n\
             printf 'SSL_CERT_FILE=%s\\n' \"${SSL_CERT_FILE:-UNSET}\"\n\
             printf 'NIX_SSL_CERT_FILE=%s\\n' \"${NIX_SSL_CERT_FILE:-UNSET}\"\n\
             printf 'SSL_CERT_DIR=%s\\n' \"${SSL_CERT_DIR:-UNSET}\"\n\
             printf 'XCURSOR_PATH=%s\\n' \"${XCURSOR_PATH:-UNSET}\"\n\
             printf 'TZ=%s\\n' \"${TZ:-UNSET}\"\n\
             printf 'TZDIR=%s\\n' \"${TZDIR:-UNSET}\"\n\
             for a in \"$@\"; do printf 'ARG:%s\\n' \"$a\"; done\n",
        )
        .unwrap();
        fs::set_permissions(&fake_hl, fs::Permissions::from_mode(0o755)).unwrap();

        let id = UserIdentity {
            // SAFETY: `geteuid` is thread-safe and always succeeds.
            uid: unsafe { libc::geteuid() },
            // SAFETY: `getegid` is thread-safe and always succeeds.
            gid: unsafe { libc::getegid() },
            user: "tester".to_owned(),
            group: "staff".to_owned(),
            home: home.clone(),
        };
        let resolved_taipei = fs::canonicalize(&taipei).unwrap();
        let expected_tz_bind = format!("ARG:{}:/etc/localtime:ro\n", resolved_taipei.display());

        // 1. KDE container: SSL env vars + /etc/localtime bind + TZ auto-detected.
        let kde_cfg = KdeContainerConfig::parse(&sample_kde_config_text(&fake_hl, &sysroot)).unwrap();
        let cmd_args = vec![OsString::from("/bin/true")];
        let kde_req = KdeLaunchRequest {
            cfg: &kde_cfg,
            id: &id,
            session: &session,
            command: &cmd_args,
            resolv_sources: &[],
            localtime_path: &localtime,
            scutil_bin: None,
            ncpu: 4,
        };
        let mut kde_cmd_auto = prepare_kde_container_command(&kde_req, |_| None).unwrap();
        let kde_out = String::from_utf8(kde_cmd_auto.output().unwrap().stdout).unwrap();
        assert!(
            kde_out.contains("SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt\n"),
            "{kde_out}"
        );
        assert!(
            kde_out.contains("NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt\n"),
            "{kde_out}"
        );
        assert!(kde_out.contains("SSL_CERT_DIR=/etc/ssl/certs\n"), "{kde_out}");
        assert!(kde_out.contains("TZ=Asia/Taipei\n"), "{kde_out}");
        assert!(kde_out.contains("TZDIR=/usr/share/zoneinfo\n"), "{kde_out}");
        assert!(kde_out.contains(&expected_tz_bind), "{kde_out}");

        // Explicit TZ in caller env is preserved, while /etc/localtime is still bound.
        let mut kde_cmd_override = prepare_kde_container_command(&kde_req, |k| {
            (k == "TZ").then(|| OsString::from("America/Los_Angeles"))
        })
        .unwrap();
        kde_cmd_override.env("TZ", "America/Los_Angeles");
        let kde_ov_out = String::from_utf8(kde_cmd_override.output().unwrap().stdout).unwrap();
        assert!(kde_ov_out.contains("TZ=America/Los_Angeles\n"), "{kde_ov_out}");
        assert!(kde_ov_out.contains("TZDIR=/usr/share/zoneinfo\n"), "{kde_ov_out}");
        assert!(kde_ov_out.contains(&expected_tz_bind), "{kde_ov_out}");

        // 2. GNOME container: XCURSOR_PATH with gnome_icon_dirs + SSL_CERT_DIR + TZ + bind.
        let gnome_text = format!(
            "{}gnome_icon_dirs=/nix/store/adwaita/share/icons\n",
            sample_gnome_config_text(&fake_hl, &sysroot, &ca_bundle)
        );
        let gnome_cfg = GnomeContainerConfig::parse(&gnome_text).unwrap();
        assert_eq!(gnome_cfg.gnome_icon_dirs, "/nix/store/adwaita/share/icons");
        let gnome_req = GnomeLaunchRequest {
            cfg: &gnome_cfg,
            id: &id,
            session: &session,
            command: &cmd_args,
            resolv_sources: &[],
            localtime_path: &localtime,
            scutil_bin: None,
            ncpu: 4,
        };
        let mut gnome_cmd = prepare_gnome_container_command(&gnome_req, |_| None).unwrap();
        let gnome_out = String::from_utf8(gnome_cmd.output().unwrap().stdout).unwrap();
        assert!(
            gnome_out.contains(
                "XCURSOR_PATH=/home/user/.local/share/icons:/nix/store/adwaita/share/icons:/usr/share/icons\n"
            ),
            "{gnome_out}"
        );
        assert!(
            gnome_out.contains("SSL_CERT_DIR=/etc/ssl/certs\n"),
            "{gnome_out}"
        );
        assert!(gnome_out.contains("TZ=Asia/Taipei\n"), "{gnome_out}");
        assert!(gnome_out.contains("TZDIR=/usr/share/zoneinfo\n"), "{gnome_out}");
        assert!(gnome_out.contains(&expected_tz_bind), "{gnome_out}");

        // Omitting gnome_icon_dirs still defaults cleanly without leading/double colons.
        let gnome_cfg_default =
            GnomeContainerConfig::parse(&sample_gnome_config_text(&fake_hl, &sysroot, &ca_bundle))
                .unwrap();
        assert_eq!(gnome_cfg_default.gnome_icon_dirs, "");
        let gnome_req_default = GnomeLaunchRequest {
            cfg: &gnome_cfg_default,
            ..gnome_req
        };
        let mut gnome_cmd_default =
            prepare_gnome_container_command(&gnome_req_default, |_| None).unwrap();
        let gnome_default_out =
            String::from_utf8(gnome_cmd_default.output().unwrap().stdout).unwrap();
        assert!(
            gnome_default_out
                .contains("XCURSOR_PATH=/home/user/.local/share/icons:/usr/share/icons\n"),
            "{gnome_default_out}"
        );

        // 3. Host runner: timezone bind + TZ + SSL env.
        let store_bin = dir.path().join("store/bin");
        fs::create_dir_all(&store_bin).unwrap();
        let host_cfg =
            LaunchConfig::parse(&sample_config_text(&fake_hl, &sysroot, &store_bin)).unwrap();
        let target = LaunchTarget::Command(vec![OsString::from("/bin/true")]);
        let host_req = LaunchRequest {
            cfg: &host_cfg,
            id: &id,
            session: &session,
            cwd: &home,
            target: &target,
            resolv_sources: &[],
            localtime_path: &localtime,
            ncpu: 4,
            store_prefix: STORE_PREFIX,
        };
        let mut host_cmd = prepare_host_command(&host_req, |_| None).unwrap();
        let host_out = String::from_utf8(host_cmd.output().unwrap().stdout).unwrap();
        assert!(host_out.contains("TZ=Asia/Taipei\n"), "{host_out}");
        assert!(host_out.contains("TZDIR=/usr/share/zoneinfo\n"), "{host_out}");
        assert!(host_out.contains(&expected_tz_bind), "{host_out}");
        assert!(
            host_out.contains("SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt\n"),
            "{host_out}"
        );
        assert!(
            host_out.contains("SSL_CERT_DIR=/etc/ssl/certs\n"),
            "{host_out}"
        );
    }

    #[test]
    fn host_dictation_api_and_native_pipewire_passthrough() {
        use std::os::unix::net::UnixListener;

        let dir = TempDir::new("dictation-pw");
        let home = dir.path().join("home");
        let session = dir.path().join("session");
        let sysroot = dir.path().join("sysroot");
        let store_bin = dir.path().join("store/bin");
        let ca_bundle = dir.path().join("ca-bundle.crt");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&session).unwrap();
        fs::create_dir_all(sysroot.join("etc")).unwrap();
        fs::create_dir_all(&store_bin).unwrap();
        fs::write(&ca_bundle, b"FAKE CERT\n").unwrap();
        fs::write(sysroot.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        fs::write(sysroot.join("etc/group"), "root:x:0:\n").unwrap();
        fs::write(sysroot.join("etc/shadow"), "root:!:20000:0:99999:7:::\n").unwrap();

        let fake_hl = dir.path().join("fake-hl");
        fs::write(
            &fake_hl,
            "#!/bin/sh\n\
             printf 'DICTATION_API_HOME=%s\\n' \"${DICTATION_API_HOME:-UNSET}\"\n\
             printf 'PIPEWIRE_RUNTIME_DIR=%s\\n' \"${PIPEWIRE_RUNTIME_DIR:-UNSET}\"\n\
             printf 'PIPEWIRE_REMOTE=%s\\n' \"${PIPEWIRE_REMOTE:-UNSET}\"\n\
             for a in \"$@\"; do printf 'ARG:%s\\n' \"$a\"; done\n",
        )
        .unwrap();
        fs::set_permissions(&fake_hl, fs::Permissions::from_mode(0o755)).unwrap();

        let id = UserIdentity {
            // SAFETY: `geteuid` is thread-safe and always succeeds.
            uid: unsafe { libc::geteuid() },
            // SAFETY: `getegid` is thread-safe and always succeeds.
            gid: unsafe { libc::getegid() },
            user: "tester".to_owned(),
            group: "staff".to_owned(),
            home: home.clone(),
        };
        let guest_runtime = format!("/run/user/{}", id.uid);
        let missing_localtime = dir.path().join("no-localtime");

        // 1. Standalone host runner: absent dictation dir -> no bind, no env.
        let host_cfg =
            LaunchConfig::parse(&sample_config_text(&fake_hl, &sysroot, &store_bin)).unwrap();
        let target = LaunchTarget::Command(vec![OsString::from("/bin/true")]);
        let host_req = LaunchRequest {
            cfg: &host_cfg,
            id: &id,
            session: &session,
            cwd: &home,
            target: &target,
            resolv_sources: &[],
            localtime_path: &missing_localtime,
            ncpu: 4,
            store_prefix: STORE_PREFIX,
        };
        let mut host_cmd_absent = prepare_host_command(&host_req, |_| None).unwrap();
        let host_out_absent =
            String::from_utf8(host_cmd_absent.output().unwrap().stdout).unwrap();
        assert!(
            host_out_absent.contains("DICTATION_API_HOME=UNSET\n"),
            "{host_out_absent}"
        );
        assert!(
            !host_out_absent.contains("/dictation-api:ro"),
            "{host_out_absent}"
        );

        // 2. Standalone host runner: existing macOS dictation dir -> :ro bind + env.
        let host_dictation = home.join("Library/Application Support/org.dictationapi.dictation-api");
        fs::create_dir_all(&host_dictation).unwrap();
        let _pw_listener = UnixListener::bind(session.join("pipewire-0")).unwrap();
        let mut host_cmd_present = prepare_host_command(&host_req, |_| None).unwrap();
        let host_out_present =
            String::from_utf8(host_cmd_present.output().unwrap().stdout).unwrap();
        assert!(
            host_out_present.contains(&format!(
                "DICTATION_API_HOME={guest_runtime}/dictation-api\n"
            )),
            "{host_out_present}"
        );
        assert!(
            host_out_present.contains(&format!(
                "ARG:{}:{guest_runtime}/dictation-api:ro\n",
                host_dictation.display()
            )),
            "{host_out_present}"
        );
        assert!(
            host_out_present.contains(&format!("PIPEWIRE_RUNTIME_DIR={guest_runtime}\n")),
            "{host_out_present}"
        );
        assert!(
            host_out_present.contains("PIPEWIRE_REMOTE=pipewire-0\n"),
            "{host_out_present}"
        );

        // 3. KDE container: host pipewire-0 socket -> bind-mounted + sentinel + DICTATION_API_HOME.
        let kde_cfg = KdeContainerConfig::parse(&sample_kde_config_text(&fake_hl, &sysroot)).unwrap();
        let cmd_args = vec![OsString::from("/bin/true")];
        let kde_req = KdeLaunchRequest {
            cfg: &kde_cfg,
            id: &id,
            session: &session,
            command: &cmd_args,
            resolv_sources: &[],
            localtime_path: &missing_localtime,
            scutil_bin: None,
            ncpu: 4,
        };
        let mut kde_cmd_pw = prepare_kde_container_command(&kde_req, |_| None).unwrap();
        let kde_out_pw = String::from_utf8(kde_cmd_pw.output().unwrap().stdout).unwrap();
        assert!(
            kde_out_pw.contains(&format!(
                "DICTATION_API_HOME={guest_runtime}/dictation-api\n"
            )),
            "{kde_out_pw}"
        );
        assert!(
            kde_out_pw.contains(&format!(
                "ARG:{}:{guest_runtime}/pipewire-0\n",
                session.join("pipewire-0").display()
            )),
            "{kde_out_pw}"
        );
        assert!(
            kde_out_pw.contains(&format!("PIPEWIRE_RUNTIME_DIR={guest_runtime}\n")),
            "{kde_out_pw}"
        );
        assert!(
            kde_out_pw.contains("PIPEWIRE_REMOTE=pipewire-0\n"),
            "{kde_out_pw}"
        );
        assert!(session.join("kde/runtime/.wc-host-pipewire").is_file());
        assert!(!session.join("kde/runtime/.wc-host-pulse").exists());
        assert!(session.join("kde/runtime/dictation-api").is_dir());

        // Host pulse dir -> bind-mounted + .wc-host-pulse sentinel; removing it clears the sentinel.
        fs::create_dir_all(session.join("pulse")).unwrap();
        let mut kde_cmd_pulse = prepare_kde_container_command(&kde_req, |_| None).unwrap();
        let _ = kde_cmd_pulse.output().unwrap();
        assert!(session.join("kde/runtime/.wc-host-pulse").is_file());
        fs::remove_dir_all(session.join("pulse")).unwrap();
        let mut kde_cmd_nopulse = prepare_kde_container_command(&kde_req, |_| None).unwrap();
        let _ = kde_cmd_nopulse.output().unwrap();
        assert!(!session.join("kde/runtime/.wc-host-pulse").exists());

        // 4. GNOME container: host pipewire-0 socket -> bind-mounted + sentinel.
        let gnome_cfg =
            GnomeContainerConfig::parse(&sample_gnome_config_text(&fake_hl, &sysroot, &ca_bundle))
                .unwrap();
        let gnome_req = GnomeLaunchRequest {
            cfg: &gnome_cfg,
            id: &id,
            session: &session,
            command: &cmd_args,
            resolv_sources: &[],
            localtime_path: &missing_localtime,
            scutil_bin: None,
            ncpu: 4,
        };
        let mut gnome_cmd_pw = prepare_gnome_container_command(&gnome_req, |_| None).unwrap();
        let gnome_out_pw = String::from_utf8(gnome_cmd_pw.output().unwrap().stdout).unwrap();
        assert!(
            gnome_out_pw.contains(&format!(
                "ARG:{}:{guest_runtime}/pipewire-0\n",
                session.join("pipewire-0").display()
            )),
            "{gnome_out_pw}"
        );
        assert!(session.join("gnome/runtime/.wc-host-pipewire").is_file());

        // 5. Removing host pipewire-0 cleans up sentinels and omits pipewire-0 bind.
        drop(_pw_listener);
        fs::remove_file(session.join("pipewire-0")).unwrap();
        let mut kde_cmd_nopw = prepare_kde_container_command(&kde_req, |_| None).unwrap();
        let kde_out_nopw = String::from_utf8(kde_cmd_nopw.output().unwrap().stdout).unwrap();
        assert!(
            !kde_out_nopw.contains(&format!("{guest_runtime}/pipewire-0")),
            "{kde_out_nopw}"
        );
        assert!(!session.join("kde/runtime/.wc-host-pipewire").exists());
    }

    #[test]
    fn kde_container_runner_drm_mode_seeds_udev_binds_input_and_propagates_session_id() {
        let dir = TempDir::new("kde-drm");
        let home = dir.path().join("home");
        let session = dir.path().join("session");
        let sysroot = dir.path().join("sysroot");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&session).unwrap();
        fs::create_dir_all(&sysroot).unwrap();

        let fake_hl = dir.path().join("fake-hl");
        fs::write(
            &fake_hl,
            "#!/bin/sh\n\
             printf 'XDG_SESSION_ID=%s\\n' \"$XDG_SESSION_ID\"\n\
             printf 'XDG_SEAT=%s\\n' \"$XDG_SEAT\"\n\
             printf 'XDG_VTNR=%s\\n' \"$XDG_VTNR\"\n\
             for a in \"$@\"; do printf 'ARG:%s\\n' \"$a\"; done\n",
        )
        .unwrap();
        fs::set_permissions(&fake_hl, fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = KdeContainerConfig::parse(&sample_kde_config_text(&fake_hl, &sysroot)).unwrap();
        let id = UserIdentity {
            // SAFETY: `geteuid` is thread-safe and always succeeds.
            uid: unsafe { libc::geteuid() },
            // SAFETY: `getegid` is thread-safe and always succeeds.
            gid: unsafe { libc::getegid() },
            user: "kdedrm".to_owned(),
            group: "staff".to_owned(),
            home: home.clone(),
        };

        let kde_root = session.join("kde");
        fs::create_dir_all(kde_root.join("run")).unwrap();
        fs::write(kde_root.join("run/waycompose-session-id"), "c4\r\n").unwrap();

        let cmd_args = vec![OsString::from("/bin/true")];
        let missing_localtime = dir.path().join("no-localtime");
        let req = KdeLaunchRequest {
            cfg: &cfg,
            id: &id,
            session: &session,
            command: &cmd_args,
            resolv_sources: &[],
            localtime_path: &missing_localtime,
            scutil_bin: None,
            ncpu: 4,
        };

        // Default (unset WC_KWIN_BACKEND -> DRM/KMS mode) seeds udev DB, binds /dev/input,
        // resolves XDG_SESSION_ID from run/waycompose-session-id, and sets XDG_SEAT=seat0, XDG_VTNR=0.
        let mut drm_cmd = prepare_kde_container_command(&req, |_| None).unwrap();
        let drm_out = String::from_utf8(drm_cmd.output().unwrap().stdout).unwrap();
        for &(name, expected) in SEAT_UDEV_DATA_FILES {
            let actual = fs::read_to_string(kde_root.join("run/udev/data").join(name)).unwrap();
            assert_eq!(actual, expected, "KDE udev data mismatch for {name}");
        }
        for rel in SEAT_UDEV_TOUCH_FILES {
            assert!(kde_root.join(rel).is_file(), "missing KDE udev file {rel}");
        }
        assert!(
            drm_out.contains(&format!(
                "ARG:{}:/dev/input:ro\n",
                sysroot.join("dev/input").display()
            )),
            "{drm_out}"
        );
        assert!(drm_out.contains("XDG_SESSION_ID=c4\n"), "{drm_out}");
        assert!(drm_out.contains("XDG_SEAT=seat0\n"), "{drm_out}");
        assert!(drm_out.contains("XDG_VTNR=0\n"), "{drm_out}");

        // Explicit XDG_SESSION_ID in caller env overrides the file in DRM mode.
        let mut override_env = BTreeMap::new();
        override_env.insert("WC_KWIN_BACKEND", OsString::from("drm"));
        override_env.insert("XDG_SESSION_ID", OsString::from("42"));
        let mut ov_cmd =
            prepare_kde_container_command(&req, |k| override_env.get(k).cloned()).unwrap();
        let ov_out = String::from_utf8(ov_cmd.output().unwrap().stdout).unwrap();
        assert!(ov_out.contains("XDG_SESSION_ID=42\n"), "{ov_out}");
        assert!(ov_out.contains("XDG_SEAT=seat0\n"), "{ov_out}");
        assert!(ov_out.contains("XDG_VTNR=0\n"), "{ov_out}");

        // Explicit WC_KWIN_BACKEND=wayland keeps legacy XDG_VTNR=1, XDG_SESSION_ID=1, and omits /dev/input.
        let mut wl_env = BTreeMap::new();
        wl_env.insert("WC_KWIN_BACKEND", OsString::from("wayland"));
        let mut wl_cmd = prepare_kde_container_command(&req, |k| wl_env.get(k).cloned()).unwrap();
        let wl_out = String::from_utf8(wl_cmd.output().unwrap().stdout).unwrap();
        assert!(!wl_out.contains(":/dev/input:ro\n"), "{wl_out}");
        assert!(wl_out.contains("XDG_SESSION_ID=1\n"), "{wl_out}");
        assert!(wl_out.contains("XDG_VTNR=1\n"), "{wl_out}");
    }

    fn sample_cosmic_config_text(hl_bin: &Path, sysroot: &Path, ca_bundle: &Path) -> String {
        format!(
            "\
# cosmic-container.conf test fixture
hl_bin={}
sysroot={}
trampoline_bin=/nix/store/aaaa-tools/bin/wc-elf-trampoline
ca_bundle={}
guest_path=/nix/store/cosmic/bin:/bin:/usr/bin
cosmic_data_dirs=/home/user/.local/share:/usr/share/waycompose:/nix/store/c1/share:/usr/share
cosmic_config_dirs=/nix/store/c1/etc/xdg:/etc/xdg
cosmic_icon_dirs=/nix/store/cosmic-icons/share/icons
dconf_profile=/nix/store/dconf/profile/user
x11_base_rules_xml=/nix/store/xkb/share/X11/xkb/rules/base.xml
x11_extra_rules_xml=/nix/store/xkb/share/X11/xkb/rules/base.extras.xml
gio_extra_modules=/nix/store/dconf/lib/gio/modules
gi_typelib_path=/nix/store/gi/lib/girepository-1.0
gst_plugin_system_path=/nix/store/gst/lib/gstreamer-1.0
gsettings_overrides_dir=/nix/store/ov/glib-2.0/schemas
xkb_config_root=/nix/store/xkb/share/X11/xkb
spa_plugin_dir=/nix/store/pw/lib/spa-0.2
pipewire_module_dir=/nix/store/pw/lib/pipewire-0.3
wireplumber_module_dir=/nix/store/wp/lib/wireplumber-0.5
wireplumber_data_dir=/nix/store/wp/share/wireplumber
wireplumber_config_dir=/nix/store/wp/share/wireplumber
native_terminfo_dir=/nix/store/nc/share/terminfo
",
            hl_bin.display(),
            sysroot.display(),
            ca_bundle.display(),
        )
    }

    #[test]
    fn dispatches_cosmic_container_runner_argv0_flag_and_config() {
        let os = |s: &str| OsString::from(s);

        assert_eq!(
            parse_invocation(
                OsStr::new("/nix/store/xyz-wc-hl-cosmic-runner/bin/wc-hl-cosmic-runner"),
                &[os("/tmp/sess"), os("/usr/bin/cosmic-session")],
            ),
            Ok(DispatchAction::LaunchCosmicContainer {
                config_override: None,
                session: PathBuf::from("/tmp/sess"),
                command: vec![os("/usr/bin/cosmic-session")],
            })
        );
        assert_eq!(
            parse_invocation(
                OsStr::new("wc-dsl-launch"),
                &[
                    os("--cosmic-container"),
                    os("--config"),
                    os("/etc/cosmic.conf"),
                    os("/tmp/sess"),
                    os("/usr/bin/cosmic-comp"),
                ],
            ),
            Ok(DispatchAction::LaunchCosmicContainer {
                config_override: Some(PathBuf::from("/etc/cosmic.conf")),
                session: PathBuf::from("/tmp/sess"),
                command: vec![os("/usr/bin/cosmic-comp")],
            })
        );
        assert_eq!(
            parse_invocation(
                OsStr::new("wc-dsl-launch"),
                &[
                    os("--config=/etc/cosmic.conf"),
                    os("--cosmic-container"),
                    os("/tmp/sess"),
                    os("/bin/true"),
                ],
            ),
            Ok(DispatchAction::LaunchCosmicContainer {
                config_override: Some(PathBuf::from("/etc/cosmic.conf")),
                session: PathBuf::from("/tmp/sess"),
                command: vec![os("/bin/true")],
            })
        );

        let (code, msg) = parse_invocation(OsStr::new("wc-hl-cosmic-runner"), &[]).unwrap_err();
        assert_eq!(code, 2);
        assert!(msg.contains("wc-hl-cosmic-runner"), "{msg}");

        let cfg = CosmicContainerConfig::parse(&sample_cosmic_config_text(
            Path::new("/nix/store/hl/bin/hl"),
            Path::new("/nix/store/cosmic-sysroot"),
            Path::new("/nix/store/ca/ca-bundle.crt"),
        ))
        .unwrap();
        assert_eq!(cfg.xcursor_theme, "Cosmic");
        assert_eq!(cfg.xcursor_size, "24");
        assert_eq!(cfg.dconf_profile, "/nix/store/dconf/profile/user");
        assert_eq!(
            cfg.x11_base_rules_xml,
            "/nix/store/xkb/share/X11/xkb/rules/base.xml"
        );
        assert_eq!(
            cfg.x11_extra_rules_xml,
            "/nix/store/xkb/share/X11/xkb/rules/base.extras.xml"
        );
        assert!(
            CosmicContainerConfig::parse(
                "hl_bin=/bin/hl\nsysroot=/s\ntrampoline_bin=/t\nguest_path=/bin\n"
            )
            .unwrap_err()
            .contains("ca_bundle")
        );
    }

    #[test]
    fn cosmic_container_runner_drm_and_nested_wayland_modes() {
        let dir = TempDir::new("cosmic-modes");
        let home = dir.path().join("home");
        let session = dir.path().join("session");
        let sysroot = dir.path().join("sysroot");
        let ca_bundle = dir.path().join("ca-bundle.crt");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&session).unwrap();
        fs::create_dir_all(sysroot.join("etc")).unwrap();
        fs::write(&ca_bundle, b"FAKE CERT\n").unwrap();
        fs::write(
            sysroot.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\ndbus:x:81:81:dbus:/:/sbin/nologin\n",
        )
        .unwrap();
        fs::write(sysroot.join("etc/group"), "root:x:0:\ndbus:x:81:\n").unwrap();
        fs::write(
            sysroot.join("etc/shadow"),
            "root:!:20000:0:99999:7:::\ndbus:!:20000:0:99999:7:::\n",
        )
        .unwrap();

        let fake_hl = dir.path().join("fake-hl");
        fs::write(
            &fake_hl,
            "#!/bin/sh\n\
             for k in \
               XDG_SESSION_ID XDG_SEAT XDG_VTNR XDG_CURRENT_DESKTOP XDG_SESSION_DESKTOP \
               XDG_SESSION_TYPE COSMIC_BACKEND WAYLAND_DISPLAY DCONF_PROFILE \
               X11_BASE_RULES_XML X11_EXTRA_RULES_XML XCURSOR_THEME XCURSOR_SIZE XCURSOR_PATH \
               XDG_DATA_DIRS XDG_CONFIG_DIRS GDK_BACKEND MOZ_ENABLE_WAYLAND QT_QPA_PLATFORM \
               _JAVA_AWT_WM_NONREPARENTING HL_BINFMT_MIRROR_ROOT; \
             do\n\
               eval \"v=\\${$k-UNSET}\"\n\
               printf '%s=%s\\n' \"$k\" \"$v\"\n\
             done\n\
             for a in \"$@\"; do printf 'ARG:%s\\n' \"$a\"; done\n",
        )
        .unwrap();
        fs::set_permissions(&fake_hl, fs::Permissions::from_mode(0o755)).unwrap();

        let cfg =
            CosmicContainerConfig::parse(&sample_cosmic_config_text(&fake_hl, &sysroot, &ca_bundle))
                .unwrap();
        let id = UserIdentity {
            // SAFETY: `geteuid` is thread-safe and always succeeds.
            uid: unsafe { libc::geteuid() },
            // SAFETY: `getegid` is thread-safe and always succeeds.
            gid: unsafe { libc::getegid() },
            user: "cosmictest".to_owned(),
            group: "staff".to_owned(),
            home: home.clone(),
        };

        let cosmic_root = session.join("cosmic");
        let cosmic_runtime = cosmic_root.join("runtime");
        fs::create_dir_all(cosmic_root.join("run")).unwrap();
        fs::create_dir_all(&cosmic_runtime).unwrap();
        fs::write(cosmic_root.join("run/waycompose-session-id"), "c9\r\n").unwrap();
        let _host_wl = UnixListener::bind(session.join("wayland-0")).unwrap();

        let cmd_args = vec![OsString::from("/nix/store/cosmic/bin/cosmic-session")];
        let missing_localtime = dir.path().join("no-localtime");
        let req = CosmicLaunchRequest {
            cfg: &cfg,
            id: &id,
            session: &session,
            command: &cmd_args,
            resolv_sources: &[],
            localtime_path: &missing_localtime,
            scutil_bin: None,
            ncpu: 4,
        };

        // 1. Default DRM mode (HL_COSMIC_KMS unset != "0"):
        //    seeds udev DB, binds /dev/input, reads session ID from cosmic/run/waycompose-session-id,
        //    sets COSMIC XDG + toolkit env vars, and isolates state under $session/cosmic/*.
        let mut drm_cmd = prepare_cosmic_container_command(&req, |_| None).unwrap();
        let drm_out = String::from_utf8(drm_cmd.output().unwrap().stdout).unwrap();
        for sub in ["run", "tmp", "shm", "runtime", "var/lib", "binfmt"] {
            assert!(
                cosmic_root.join(sub).is_dir(),
                "missing isolated COSMIC dir $session/cosmic/{sub}"
            );
        }
        assert_eq!(
            fs::metadata(&cosmic_runtime).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for &(name, expected) in SEAT_UDEV_DATA_FILES {
            let actual =
                fs::read_to_string(cosmic_root.join("run/udev/data").join(name)).unwrap();
            assert_eq!(actual, expected, "COSMIC udev data mismatch for {name}");
        }
        for rel in SEAT_UDEV_TOUCH_FILES {
            assert!(cosmic_root.join(rel).is_file(), "missing COSMIC udev file {rel}");
        }
        assert!(
            drm_out.contains(&format!(
                "ARG:{}:/dev/input:ro\n",
                sysroot.join("dev/input").display()
            )),
            "{drm_out}"
        );
        assert!(drm_out.contains("XDG_SESSION_ID=c9\n"), "{drm_out}");
        assert!(drm_out.contains("XDG_SEAT=seat0\n"), "{drm_out}");
        assert!(drm_out.contains("XDG_VTNR=0\n"), "{drm_out}");
        assert!(drm_out.contains("XDG_CURRENT_DESKTOP=COSMIC\n"), "{drm_out}");
        assert!(drm_out.contains("XDG_SESSION_DESKTOP=COSMIC\n"), "{drm_out}");
        assert!(drm_out.contains("XDG_SESSION_TYPE=wayland\n"), "{drm_out}");
        assert!(drm_out.contains("GDK_BACKEND=wayland,x11\n"), "{drm_out}");
        assert!(drm_out.contains("MOZ_ENABLE_WAYLAND=1\n"), "{drm_out}");
        assert!(drm_out.contains("QT_QPA_PLATFORM=wayland;xcb\n"), "{drm_out}");
        assert!(drm_out.contains("_JAVA_AWT_WM_NONREPARENTING=1\n"), "{drm_out}");
        assert!(
            drm_out.contains("DCONF_PROFILE=/nix/store/dconf/profile/user\n"),
            "{drm_out}"
        );
        assert!(
            drm_out.contains("X11_BASE_RULES_XML=/nix/store/xkb/share/X11/xkb/rules/base.xml\n"),
            "{drm_out}"
        );
        assert!(
            drm_out.contains(
                "X11_EXTRA_RULES_XML=/nix/store/xkb/share/X11/xkb/rules/base.extras.xml\n"
            ),
            "{drm_out}"
        );
        assert!(drm_out.contains("XCURSOR_THEME=Cosmic\n"), "{drm_out}");
        assert!(drm_out.contains("XCURSOR_SIZE=24\n"), "{drm_out}");
        assert!(
            drm_out.contains(
                "XCURSOR_PATH=/home/user/.local/share/icons:/nix/store/cosmic-icons/share/icons:/usr/share/icons\n"
            ),
            "{drm_out}"
        );
        assert!(drm_out.contains("COSMIC_BACKEND=UNSET\n"), "{drm_out}");
        assert!(
            drm_out.contains(&format!(
                "HL_BINFMT_MIRROR_ROOT={}\n",
                cosmic_root.join("binfmt").display()
            )),
            "{drm_out}"
        );

        // 2. Nested Wayland mode (HL_COSMIC_KMS=0):
        //    omits /dev/input bind and exports COSMIC_BACKEND=winit + WAYLAND_DISPLAY=/run/waycompose-host/wayland-0.
        let mut wl_env = BTreeMap::new();
        wl_env.insert("HL_COSMIC_KMS", OsString::from("0"));
        let mut wl_cmd =
            prepare_cosmic_container_command(&req, |k| wl_env.get(k).cloned()).unwrap();
        let wl_out = String::from_utf8(wl_cmd.output().unwrap().stdout).unwrap();
        assert!(!wl_out.contains(":/dev/input:ro\n"), "{wl_out}");
        assert!(wl_out.contains("COSMIC_BACKEND=winit\n"), "{wl_out}");
        assert!(
            wl_out.contains("WAYLAND_DISPLAY=/run/waycompose-host/wayland-0\n"),
            "{wl_out}"
        );
        assert!(wl_out.contains("XDG_CURRENT_DESKTOP=COSMIC\n"), "{wl_out}");
        assert!(wl_out.contains("XDG_SESSION_DESKTOP=COSMIC\n"), "{wl_out}");
        assert!(wl_out.contains("XDG_SESSION_TYPE=wayland\n"), "{wl_out}");
        assert!(wl_out.contains("XDG_SESSION_ID=1\n"), "{wl_out}");
        assert!(wl_out.contains("XDG_VTNR=1\n"), "{wl_out}");
    }
}
