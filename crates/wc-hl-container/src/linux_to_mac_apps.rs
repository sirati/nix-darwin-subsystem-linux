//! Reverse Linux XDG `.desktop` -> slim macOS `.app` bundle generator.
//!
//! Opt-in per-app macOS Dock / Cmd+Tab / menu-bar separation without requiring
//! local `codesign`: each Linux desktop entry becomes a tiny `.app` bundle
//! whose `CFBundleExecutable` is a POSIX `#!/bin/sh` shim (`wc-hl-face-shim`)
//! that execs the already-signed `sv-guest` face binary (or `WC_HL_FACE_BIN`)
//! with `WC_MAC_ROLE=face`, `WC_FACE_APP_ID`, and its Dock menu actions.
//!
//! Circular loop guard: any `.desktop` entry carrying
//! `X-Waycompose-MacOS-App=true` (written by `crate::macos_apps`) is skipped so
//! macOS `.app` -> `.desktop` -> `.app` loops can never happen.
//!
//! Pure Rust (`std` + `libc` only, zero external crates).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Executable name inside `<App>.app/Contents/MacOS/` when using the POSIX shim fallback.
pub const SHIM_EXECUTABLE: &str = "wc-hl-face-shim";

/// Executable name inside `<App>.app/Contents/MacOS/` when copying a pre-signed Mach-O face binary.
pub const BINARY_EXECUTABLE: &str = "wc-hl-face";

/// Default subdirectory under `$HOME` for generated Waycompose macOS `.app` bundles.
pub const DEFAULT_MAC_APPS_SUBDIR: &str = "Applications/Waycompose Apps";

/// Default output directory for generated Waycompose macOS `.app` bundles
/// (`~/Applications/Waycompose Apps`).
pub fn default_mac_apps_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home.trim()).join(DEFAULT_MAC_APPS_SUBDIR);
    }
    PathBuf::from("/tmp/Waycompose Apps")
}

/// Bundle identifier prefix for generated Hyper Linux face bundles.
pub const BUNDLE_ID_PREFIX: &str = "org.waycompose.hl-app.";

/// Environment variable that opts into per-app macOS `.app` bundle separation.
pub const ENV_APP_SEPARATION: &str = "WC_HL_MACOS_APP_SEPARATION";

/// Environment variable selecting the Hyper Linux compositor mode (`kwin` disables
/// macOS app separation because KWin owns the desktop session).
pub const ENV_COMPOSITOR_MODE: &str = "WC_HL_COMPOSITOR_MODE";

/// Environment variable that prunes managed bundles when separation is disabled.
pub const ENV_PRUNE_WHEN_DISABLED: &str = "WC_HL_MACOS_APP_SEPARATION_PRUNE";

/// Environment variable overriding the signed face executable invoked by the shim.
pub const ENV_FACE_BIN: &str = "WC_HL_FACE_BIN";

/// Default face binary name when `WC_HL_FACE_BIN` is not set.
pub const DEFAULT_FACE_BIN: &str = "sv-guest";

/// Relative path inside a bundle for merged static + dynamic Dock menu items.
pub const DOCK_ACTIONS_REL_PATH: &str = "Contents/Resources/dock-actions.json";

/// One `[Desktop Action <id>]` entry parsed from a Linux `.desktop` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopAction {
    pub id: String,
    pub name: String,
    pub exec: Option<String>,
}

/// Parsed Linux XDG `.desktop` application entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxDesktopApp {
    /// Filename stem of the `.desktop` file (e.g. `firefox` for `firefox.desktop`).
    pub desktop_id: String,
    /// Display name from `[Desktop Entry]` `Name=`.
    pub name: String,
    /// Wayland `app_id`: `StartupWMClass` when present, else `desktop_id`.
    pub app_id: String,
    /// Raw `Icon=` value (name or absolute path).
    pub icon: Option<String>,
    /// Raw `Exec=` command template.
    pub exec: Option<String>,
    /// Declared MIME types and `x-scheme-handler/*` entries.
    pub mime_types: Vec<String>,
    /// Static `[Desktop Action <id>]` entries (e.g. `new-window`, `new-private-window`).
    pub actions: Vec<DesktopAction>,
    /// Source `.desktop` file path (empty if parsed from memory).
    pub source_path: PathBuf,
}

/// A runtime dynamic Dock menu item (e.g. a recently opened tab or quick-list target).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicDockItem {
    pub id: String,
    pub title: String,
    /// Launch key forwarded to the Hyper Linux launcher (e.g. `open:https://...` or `action:...`).
    pub key: String,
}

/// A unified Dock menu entry serialized into `Contents/Resources/dock-actions.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockAction {
    pub id: String,
    pub title: String,
    pub key: String,
    pub exec: Option<String>,
    pub host_launcher: Option<String>,
    pub dynamic: bool,
}

/// Opt-in configuration for reverse `.desktop` -> `.app` bundle generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacAppSeparationConfig {
    /// Explicit opt-in toggle. When `false`, zero bundles are created.
    pub enabled: bool,
    /// When `enabled == false` and this is `true`, remove previously generated
    /// Waycompose-managed bundles from `out_dir`.
    pub prune_when_disabled: bool,
    /// When `enabled == true` and this is `true`, prune previously generated
    /// Waycompose-managed bundles not present in the current scan. Set `false`
    /// for single-app one-shot syncs so other standalone bundles stay intact.
    pub prune_stale: bool,
    /// Path or binary name of the already-signed face binary invoked by the bundle.
    /// When this points to a real Mach-O binary on disk, it is copied directly
    /// into `Contents/MacOS/wc-hl-face` (preserving `NSBundle.mainBundle`,
    /// `AppIcon.icns`, and `CFBundleName` with zero local `codesign`); otherwise
    /// a `#!/bin/sh` shim is written as `Contents/MacOS/wc-hl-face-shim`.
    pub face_bin: String,
    /// Search roots for resolving Linux icon theme names (e.g. `/usr/share/icons`).
    pub icon_search_dirs: Vec<PathBuf>,
    /// Optional explicit host launcher overrides keyed by `app_id`, `desktop_id`,
    /// or `"*"` (e.g. `"firefox" => "/Users/.../.local/bin/darwin-subsystem-linux-firefox"`).
    pub host_launchers: BTreeMap<String, String>,
}

impl Default for MacAppSeparationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            prune_when_disabled: false,
            prune_stale: true,
            face_bin: DEFAULT_FACE_BIN.to_string(),
            icon_search_dirs: default_linux_icon_dirs(),
            host_launchers: BTreeMap::new(),
        }
    }
}

/// Short alias for [`MacAppSeparationConfig`].
pub type AppSeparationConfig = MacAppSeparationConfig;

/// Decide whether opt-in per-app macOS `.app` separation is enabled given
/// `WC_HL_MACOS_APP_SEPARATION` and `WC_HL_COMPOSITOR_MODE`.
///
/// Disabled by default (when `WC_HL_MACOS_APP_SEPARATION` is unset or `0`) and
/// always disabled when `WC_HL_COMPOSITOR_MODE=kwin`.
pub fn is_app_separation_enabled(
    app_separation_env: Option<&str>,
    compositor_mode_env: Option<&str>,
) -> bool {
    if let Some(mode) = compositor_mode_env
        && mode.trim().eq_ignore_ascii_case("kwin")
    {
        return false;
    }
    app_separation_env.is_some_and(|v| is_truthy(v.trim()))
}

/// Decide whether one-shot per-app sync (`--sync-linux-apps-once`) should run
/// given `WC_HL_MACOS_APP_SEPARATION` and `WC_HL_COMPOSITOR_MODE`.
///
/// Enabled by default when explicitly requested via `--sync-linux-apps-once`,
/// disabled when `WC_HL_COMPOSITOR_MODE=kwin` or `WC_HL_MACOS_APP_SEPARATION`
/// is explicitly falsy (`0`, `false`, `no`, `off`).
pub fn is_one_shot_separation_enabled(
    app_separation_env: Option<&str>,
    compositor_mode_env: Option<&str>,
) -> bool {
    if let Some(mode) = compositor_mode_env
        && mode.trim().eq_ignore_ascii_case("kwin")
    {
        return false;
    }
    if let Some(val) = app_separation_env {
        let v = val.trim();
        if v == "0"
            || v.eq_ignore_ascii_case("false")
            || v.eq_ignore_ascii_case("no")
            || v.eq_ignore_ascii_case("off")
        {
            return false;
        }
    }
    true
}

impl MacAppSeparationConfig {
    /// Construct configuration from environment variables (`WC_HL_MACOS_APP_SEPARATION=1`,
    /// disabled when unset/0 or when `WC_HL_COMPOSITOR_MODE=kwin`).
    pub fn from_env() -> Self {
        let app_sep = std::env::var(ENV_APP_SEPARATION).ok();
        let comp_mode = std::env::var(ENV_COMPOSITOR_MODE).ok();
        let enabled = is_app_separation_enabled(app_sep.as_deref(), comp_mode.as_deref());
        let prune_when_disabled = env_truthy(ENV_PRUNE_WHEN_DISABLED);
        let face_bin = std::env::var(ENV_FACE_BIN)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_FACE_BIN.to_string());
        Self {
            enabled,
            prune_when_disabled,
            prune_stale: true,
            face_bin,
            icon_search_dirs: default_linux_icon_dirs(),
            host_launchers: BTreeMap::new(),
        }
    }

    /// Construct configuration for an explicit one-shot sync (`--sync-linux-apps-once`),
    /// which enables generation unless opted out via `WC_HL_MACOS_APP_SEPARATION=0`
    /// or `WC_HL_COMPOSITOR_MODE=kwin`, and does not prune unrelated managed bundles.
    pub fn from_env_one_shot() -> Self {
        let app_sep = std::env::var(ENV_APP_SEPARATION).ok();
        let comp_mode = std::env::var(ENV_COMPOSITOR_MODE).ok();
        let enabled = is_one_shot_separation_enabled(app_sep.as_deref(), comp_mode.as_deref());
        let mut cfg = Self::from_env();
        cfg.enabled = enabled;
        cfg.prune_stale = false;
        cfg
    }
}

/// Summary returned by [`sync_linux_desktop_to_mac_apps`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacAppSyncStats {
    pub scanned_desktops: usize,
    pub written_bundles: usize,
    pub updated_bundles: usize,
    pub unchanged_bundles: usize,
    pub removed_bundles: usize,
    pub written_icons: usize,
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| is_truthy(v.trim()))
}

fn is_truthy(val: &str) -> bool {
    val == "1" || val.eq_ignore_ascii_case("true") || val.eq_ignore_ascii_case("yes")
}

/// Parse a colon-separated list of Linux `.desktop` application directories
/// (e.g. from `--linux-desktop-dirs`).
pub fn parse_linux_desktop_dirs(colon_separated: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in colon_separated.split(':') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pb = PathBuf::from(trimmed);
        if seen.insert(pb.clone()) {
            dirs.push(pb);
        }
    }
    dirs
}

/// Default Linux XDG `.desktop` application directories in precedence order
/// (`$XDG_DATA_HOME/applications` or `$HOME/.local/share/applications`, followed
/// by `<dir>/applications` for each entry in `$XDG_DATA_DIRS` or
/// `/usr/local/share:/usr/share`).
pub fn default_linux_desktop_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |p: PathBuf| {
        if seen.insert(p.clone()) {
            dirs.push(p);
        }
    };

    if let Ok(xdg_home) = std::env::var("XDG_DATA_HOME")
        && !xdg_home.trim().is_empty()
    {
        push(PathBuf::from(xdg_home.trim()).join("applications"));
    } else if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        push(PathBuf::from(home.trim()).join(".local/share/applications"));
    }

    let xdg_dirs = std::env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".to_string());
    for raw in xdg_dirs.split(':') {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            push(PathBuf::from(trimmed).join("applications"));
        }
    }
    dirs
}

/// Default Linux icon search roots.
pub fn default_linux_icon_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        dirs.push(PathBuf::from(&home).join(".local/share/icons"));
    }
    dirs.push(PathBuf::from("/usr/share/icons"));
    dirs.push(PathBuf::from("/usr/share/pixmaps"));
    dirs
}

// ---------------------------------------------------------------------------
// XDG `.desktop` parser
// ---------------------------------------------------------------------------

/// Unescape a freedesktop `.desktop` string value.
pub fn unescape_desktop_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('s') => out.push(' '),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse one Linux XDG `.desktop` file into a [`LinuxDesktopApp`].
///
/// Returns `Ok(None)` if the entry should be skipped:
/// - `NoDisplay=true`
/// - `Hidden=true`
/// - `X-Waycompose-MacOS-App=true` (circular loop prevention)
/// - `Type` is not `Application`
/// - Missing `[Desktop Entry]` or `Name=`
pub fn parse_desktop_entry(
    content: &str,
    desktop_id: &str,
    source_path: PathBuf,
) -> Result<Option<LinuxDesktopApp>, String> {
    #[derive(Clone, Debug)]
    enum Section {
        None,
        DesktopEntry,
        DesktopAction(String),
        Other,
    }

    let mut section = Section::None;
    let mut has_desktop_entry = false;
    let mut entry_type: Option<String> = None;
    let mut name: Option<String> = None;
    let mut icon: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut startup_wm_class: Option<String> = None;
    let mut mime_types: Vec<String> = Vec::new();
    let mut declared_actions: Vec<String> = Vec::new();
    let mut no_display = false;
    let mut hidden = false;
    let mut is_macos_bridge_app = false;

    let mut action_order: Vec<String> = Vec::new();
    let mut action_map: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = &line[1..line.len() - 1];
            if header == "Desktop Entry" {
                section = Section::DesktopEntry;
                has_desktop_entry = true;
            } else if let Some(action_id) = header.strip_prefix("Desktop Action ") {
                let id = action_id.trim();
                if !id.is_empty() {
                    if !action_map.contains_key(id) {
                        action_order.push(id.to_string());
                        action_map.insert(id.to_string(), (None, None));
                    }
                    section = Section::DesktopAction(id.to_string());
                } else {
                    section = Section::Other;
                }
            } else {
                section = Section::Other;
            }
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        // Skip localized keys like `Name[de]` so unlocalized values always win.
        if key.contains('[') {
            continue;
        }
        let val = raw_val.trim();

        match &section {
            Section::DesktopEntry => match key {
                "Type" => entry_type = Some(unescape_desktop_string(val)),
                "Name" => {
                    let s = unescape_desktop_string(val);
                    if !s.is_empty() {
                        name = Some(s);
                    }
                }
                "Icon" => {
                    let s = unescape_desktop_string(val);
                    if !s.is_empty() {
                        icon = Some(s);
                    }
                }
                "Exec" => {
                    let s = unescape_desktop_string(val);
                    if !s.is_empty() {
                        exec = Some(s);
                    }
                }
                "StartupWMClass" => {
                    let s = unescape_desktop_string(val);
                    if !s.is_empty() {
                        startup_wm_class = Some(s);
                    }
                }
                "MimeType" => {
                    let mut seen = BTreeSet::new();
                    for part in val.split(';') {
                        let m = unescape_desktop_string(part.trim());
                        if !m.is_empty() && seen.insert(m.clone()) {
                            mime_types.push(m);
                        }
                    }
                }
                "Actions" => {
                    let mut seen = BTreeSet::new();
                    for part in val.split(';') {
                        let a = part.trim();
                        if !a.is_empty() && seen.insert(a.to_string()) {
                            declared_actions.push(a.to_string());
                        }
                    }
                }
                "NoDisplay" => no_display = is_truthy(val),
                "Hidden" => hidden = is_truthy(val),
                "X-Waycompose-MacOS-App" => is_macos_bridge_app = is_truthy(val),
                _ => {}
            },
            Section::DesktopAction(action_id) => {
                if let Some(entry) = action_map.get_mut(action_id) {
                    match key {
                        "Name" => {
                            let s = unescape_desktop_string(val);
                            if !s.is_empty() {
                                entry.0 = Some(s);
                            }
                        }
                        "Exec" => {
                            let s = unescape_desktop_string(val);
                            if !s.is_empty() {
                                entry.1 = Some(s);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Section::None | Section::Other => {}
        }
    }

    if !has_desktop_entry || no_display || hidden || is_macos_bridge_app {
        return Ok(None);
    }
    if entry_type.as_deref() != Some("Application") {
        return Ok(None);
    }
    let Some(name) = name else {
        return Ok(None);
    };

    let mut actions = Vec::new();
    let mut emitted = BTreeSet::new();
    // Respect `Actions=` declaration order first, then any remaining `[Desktop Action ...]` sections.
    for id in declared_actions.iter().chain(action_order.iter()) {
        if !emitted.insert(id.clone()) {
            continue;
        }
        if let Some((Some(aname), aexec)) = action_map.get(id) {
            actions.push(DesktopAction {
                id: id.clone(),
                name: aname.clone(),
                exec: aexec.clone(),
            });
        }
    }

    let clean_desktop_id = desktop_id.trim();
    let app_id = startup_wm_class
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| clean_desktop_id.to_string());

    Ok(Some(LinuxDesktopApp {
        desktop_id: clean_desktop_id.to_string(),
        name,
        app_id,
        icon,
        exec,
        mime_types,
        actions,
        source_path,
    }))
}

/// Scan Linux XDG `.desktop` directories in precedence order, skipping hidden,
/// `NoDisplay=true`, and `X-Waycompose-MacOS-App=true` entries.
pub fn scan_linux_desktop_dirs(desktop_dirs: &[PathBuf]) -> Vec<LinuxDesktopApp> {
    let mut apps = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for dir in desktop_dirs {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();

        for path in paths {
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") || !path.is_file() {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()).map(str::to_string) else {
                continue;
            };
            if seen_ids.contains(&stem) {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            if let Ok(Some(app)) = parse_desktop_entry(&text, &stem, path) {
                seen_ids.insert(stem);
                apps.push(app);
            }
        }
    }

    apps
}

// ---------------------------------------------------------------------------
// Pure-Rust PNG -> `.icns` writer
// ---------------------------------------------------------------------------

/// Parse `(width, height)` from a PNG's `IHDR` chunk.
pub fn png_dimensions(png_bytes: &[u8]) -> Result<(u32, u32), String> {
    if png_bytes.len() < 24 || &png_bytes[..8] != PNG_MAGIC {
        return Err("invalid PNG header".into());
    }
    let chunk_len = u32::from_be_bytes(
        png_bytes[8..12]
            .try_into()
            .map_err(|_| "truncated PNG header")?,
    );
    if chunk_len < 13 || &png_bytes[12..16] != b"IHDR" {
        return Err("PNG missing IHDR chunk".into());
    }
    let width = u32::from_be_bytes(
        png_bytes[16..20]
            .try_into()
            .map_err(|_| "truncated PNG header")?,
    );
    let height = u32::from_be_bytes(
        png_bytes[20..24]
            .try_into()
            .map_err(|_| "truncated PNG header")?,
    );
    if width == 0 || height == 0 {
        return Err("PNG has zero dimension".into());
    }
    Ok((width, height))
}

/// Select the Apple `.icns` OSType chunk code for a PNG of `width` x `height`.
pub fn icns_chunk_tag_for_size(width: u32, height: u32) -> &'static [u8; 4] {
    match width.max(height) {
        0..=16 => b"icp4",
        17..=32 => b"icp5",
        33..=64 => b"icp6",
        65..=128 => b"ic07",
        129..=256 => b"ic08",
        257..=512 => b"ic09",
        _ => b"ic10",
    }
}

/// Wrap raw PNG bytes into a valid macOS `.icns` container (`icns` magic +
/// size-matched PNG chunk such as `ic08` / `ic09` / `ic10`).
pub fn png_to_icns(png_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let (w, h) = png_dimensions(png_bytes)?;
    let tag = icns_chunk_tag_for_size(w, h);
    let chunk_len = 8usize
        .checked_add(png_bytes.len())
        .ok_or_else(|| "PNG size overflow".to_string())?;
    let total_len = 8usize
        .checked_add(chunk_len)
        .ok_or_else(|| "ICNS size overflow".to_string())?;
    let total_u32 =
        u32::try_from(total_len).map_err(|_| "ICNS exceeds 4 GiB limit".to_string())?;
    let chunk_u32 =
        u32::try_from(chunk_len).map_err(|_| "ICNS chunk exceeds 4 GiB limit".to_string())?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(b"icns");
    out.extend_from_slice(&total_u32.to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(&chunk_u32.to_be_bytes());
    out.extend_from_slice(png_bytes);
    Ok(out)
}

/// Resolve a Linux `Icon=` specification (absolute path or icon-theme name) to
/// PNG bytes using `icon_search_dirs`.
pub fn resolve_linux_icon_png(icon: &str, icon_search_dirs: &[PathBuf]) -> Option<Vec<u8>> {
    let icon = icon.trim();
    if icon.is_empty() {
        return None;
    }

    let as_path = Path::new(icon);
    if as_path.is_absolute() {
        if as_path.is_file() {
            let bytes = fs::read(as_path).ok()?;
            if bytes.starts_with(PNG_MAGIC) {
                return Some(bytes);
            }
        }
        return None;
    }

    let stem = icon.strip_suffix(".png").unwrap_or(icon);
    let sizes = ["512x512", "256x256", "128x128", "64x64", "48x48", "32x32", "16x16"];

    for root in icon_search_dirs {
        for size in sizes {
            let candidate = root
                .join("hicolor")
                .join(size)
                .join("apps")
                .join(format!("{stem}.png"));
            if candidate.is_file()
                && let Ok(bytes) = fs::read(&candidate)
                && bytes.starts_with(PNG_MAGIC)
            {
                return Some(bytes);
            }
        }
        let direct = root.join(format!("{stem}.png"));
        if direct.is_file()
            && let Ok(bytes) = fs::read(&direct)
            && bytes.starts_with(PNG_MAGIC)
        {
            return Some(bytes);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Naming, Info.plist, POSIX face shim, and dynamic Dock actions JSON
// ---------------------------------------------------------------------------

/// Sanitize a Linux `app_id` / `desktop_id` into a reverse-DNS bundle identifier
/// component (`org.waycompose.hl-app.<sanitized>`).
pub fn bundle_identifier(desktop_id: &str) -> String {
    let sanitized: String = desktop_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('.');
    let suffix = if trimmed.is_empty() { "app" } else { trimmed };
    format!("{BUNDLE_ID_PREFIX}{suffix}")
}

/// Sanitize an application display name for `<SanitizedName>.app`.
pub fn sanitize_bundle_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !matches!(c, '/' | ':' | '\0' | '\n' | '\r'))
        .collect::<String>()
        .trim()
        .trim_start_matches('.')
        .trim()
        .to_string();
    if cleaned.is_empty() {
        "Linux Application".to_string()
    } else {
        cleaned
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn mime_to_uti(mime: &str) -> Option<&'static str> {
    match mime.trim().to_ascii_lowercase().as_str() {
        "text/plain" => Some("public.plain-text"),
        "text/html" | "application/xhtml+xml" => Some("public.html"),
        "application/xml" | "text/xml" => Some("public.xml"),
        "application/json" => Some("public.json"),
        "text/csv" => Some("public.comma-separated-values-text"),
        "text/markdown" => Some("net.daringfireball.markdown"),
        "application/pdf" => Some("com.adobe.pdf"),
        "image/png" => Some("public.png"),
        "image/jpeg" => Some("public.jpeg"),
        "image/gif" => Some("com.compuserve.gif"),
        "image/svg+xml" => Some("public.svg-image"),
        "image/tiff" => Some("public.tiff"),
        "image/webp" => Some("org.webmproject.webp"),
        "audio/mpeg" => Some("public.mp3"),
        "audio/mp4" => Some("public.mpeg-4-audio"),
        "audio/wav" => Some("com.microsoft.waveform-audio"),
        "video/mp4" => Some("public.mpeg-4"),
        "video/quicktime" => Some("com.apple.quicktime-movie"),
        "application/zip" => Some("public.zip-archive"),
        _ => None,
    }
}

fn safe_url_scheme(mime: &str) -> Option<String> {
    let scheme = mime
        .trim()
        .strip_prefix("x-scheme-handler/")?
        .to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    // Never claim dangerous schemes in LaunchServices.
    if matches!(
        scheme.as_str(),
        "javascript" | "data" | "file" | "vbscript" | "about"
    ) {
        return None;
    }
    Some(scheme)
}

/// Return `true` if `path` exists as a regular file (following symlinks) and
/// starts with a Mach-O or Fat/Universal Mach-O magic number.
pub fn is_macho_binary(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    matches!(
        magic,
        [0xFE, 0xED, 0xFA, 0xCE] // MH_MAGIC
            | [0xCE, 0xFA, 0xED, 0xFE] // MH_CIGAM
            | [0xFE, 0xED, 0xFA, 0xCF] // MH_MAGIC_64
            | [0xCF, 0xFA, 0xED, 0xFE] // MH_CIGAM_64
            | [0xCA, 0xFE, 0xBA, 0xBE] // FAT_MAGIC
            | [0xBE, 0xBA, 0xFE, 0xCA] // FAT_CIGAM
            | [0xCA, 0xFE, 0xBA, 0xBF] // FAT_MAGIC_64
            | [0xBF, 0xBA, 0xFE, 0xCA] // FAT_CIGAM_64
    )
}

/// Extract the command token from a `.desktop` `Exec=` line as a fallback host launcher.
pub fn derive_host_launcher_from_exec(exec: Option<&str>) -> Option<String> {
    let raw = exec?.trim();
    if raw.is_empty() {
        return None;
    }
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            },
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    let mut idx = 0usize;
    if tokens.get(idx).is_some_and(|t| t == "env" || t == "/usr/bin/env") {
        idx += 1;
        while tokens.get(idx).is_some_and(|t| t.contains('=') && !t.starts_with('/')) {
            idx += 1;
        }
    }
    tokens
        .get(idx)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.starts_with('%'))
}

/// Resolve `WaycomposeHostLauncher` for `app` from explicit `--host-launcher`
/// overrides (matching `app_id`, `desktop_id`, case-insensitively, or `"*"`),
/// falling back to the command derived from the `.desktop` file's `Exec=`.
pub fn resolve_host_launcher(
    app: &LinuxDesktopApp,
    host_launchers: &BTreeMap<String, String>,
) -> Option<String> {
    for key in [&app.app_id, &app.desktop_id] {
        if let Some(v) = host_launchers.get(key)
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_string());
        }
    }
    for (k, v) in host_launchers {
        if !v.trim().is_empty()
            && (k.eq_ignore_ascii_case(&app.app_id) || k.eq_ignore_ascii_case(&app.desktop_id))
        {
            return Some(v.trim().to_string());
        }
    }
    if let Some(v) = host_launchers.get("*")
        && !v.trim().is_empty()
    {
        return Some(v.trim().to_string());
    }
    derive_host_launcher_from_exec(app.exec.as_deref())
}

/// Format `Contents/Info.plist` for a macOS face `.app` bundle using the default
/// shim executable and `.desktop`-derived `WaycomposeHostLauncher`.
pub fn format_info_plist(app: &LinuxDesktopApp, has_icon: bool) -> String {
    let derived = derive_host_launcher_from_exec(app.exec.as_deref());
    format_info_plist_with_options(app, has_icon, SHIM_EXECUTABLE, derived.as_deref())
}

/// Format `Contents/Info.plist` for a macOS face `.app` bundle with explicit
/// `CFBundleExecutable` and `WaycomposeHostLauncher`.
pub fn format_info_plist_with_options(
    app: &LinuxDesktopApp,
    has_icon: bool,
    executable: &str,
    host_launcher: Option<&str>,
) -> String {
    let bid = bundle_identifier(&app.desktop_id);
    let mut out = String::with_capacity(1024);
    out.push_str(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n",
    );
    let _ = writeln!(out, "\t<key>CFBundleExecutable</key>");
    let _ = writeln!(out, "\t<string>{}</string>", xml_escape(executable));
    let _ = writeln!(out, "\t<key>CFBundleIdentifier</key>");
    let _ = writeln!(out, "\t<string>{}</string>", xml_escape(&bid));
    let _ = writeln!(out, "\t<key>CFBundleName</key>");
    let _ = writeln!(out, "\t<string>{}</string>", xml_escape(&app.name));
    let _ = writeln!(out, "\t<key>CFBundleDisplayName</key>");
    let _ = writeln!(out, "\t<string>{}</string>", xml_escape(&app.name));
    out.push_str(
        "\t<key>CFBundlePackageType</key>\n\
         \t<string>APPL</string>\n\
         \t<key>CFBundleShortVersionString</key>\n\
         \t<string>1.0</string>\n\
         \t<key>CFBundleVersion</key>\n\
         \t<string>1</string>\n\
         \t<key>LSMinimumSystemVersion</key>\n\
         \t<string>14.0</string>\n\
         \t<key>NSHighResolutionCapable</key>\n\
         \t<true/>\n",
    );
    if has_icon {
        out.push_str(
            "\t<key>CFBundleIconFile</key>\n\
             \t<string>AppIcon.icns</string>\n",
        );
    }

    // Separate document MIME types from x-scheme-handler URL schemes.
    let mut doc_mimes = Vec::new();
    let mut doc_utis = Vec::new();
    let mut seen_utis = BTreeSet::new();
    let mut url_schemes = Vec::new();
    let mut seen_schemes = BTreeSet::new();

    for m in &app.mime_types {
        if let Some(scheme) = safe_url_scheme(m) {
            if seen_schemes.insert(scheme.clone()) {
                url_schemes.push(scheme);
            }
        } else if m.contains('/') && !m.starts_with("x-scheme-handler/") {
            let lower = m.trim().to_ascii_lowercase();
            if !doc_mimes.contains(&lower) {
                doc_mimes.push(lower.clone());
            }
            if let Some(uti) = mime_to_uti(&lower)
                && seen_utis.insert(uti)
            {
                doc_utis.push(uti);
            }
        }
    }

    if !doc_mimes.is_empty() {
        out.push_str(
            "\t<key>CFBundleDocumentTypes</key>\n\
             \t<array>\n\
             \t\t<dict>\n\
             \t\t\t<key>CFBundleTypeName</key>\n",
        );
        let _ = writeln!(out, "\t\t\t<string>{} Document</string>", xml_escape(&app.name));
        out.push_str(
            "\t\t\t<key>CFBundleTypeRole</key>\n\
             \t\t\t<string>Viewer</string>\n\
             \t\t\t<key>CFBundleTypeMIMETypes</key>\n\
             \t\t\t<array>\n",
        );
        for mime in &doc_mimes {
            let _ = writeln!(out, "\t\t\t\t<string>{}</string>", xml_escape(mime));
        }
        out.push_str("\t\t\t</array>\n");
        if !doc_utis.is_empty() {
            out.push_str("\t\t\t<key>LSItemContentTypes</key>\n\t\t\t<array>\n");
            for uti in &doc_utis {
                let _ = writeln!(out, "\t\t\t\t<string>{uti}</string>");
            }
            out.push_str("\t\t\t</array>\n");
        }
        out.push_str("\t\t</dict>\n\t</array>\n");
    }

    if !url_schemes.is_empty() {
        out.push_str(
            "\t<key>CFBundleURLTypes</key>\n\
             \t<array>\n\
             \t\t<dict>\n\
             \t\t\t<key>CFBundleURLName</key>\n",
        );
        let _ = writeln!(out, "\t\t\t<string>{}</string>", xml_escape(&bid));
        out.push_str("\t\t\t<key>CFBundleURLSchemes</key>\n\t\t\t<array>\n");
        for scheme in &url_schemes {
            let _ = writeln!(out, "\t\t\t\t<string>{}</string>", xml_escape(scheme));
        }
        out.push_str("\t\t\t</array>\n\t\t</dict>\n\t</array>\n");
    }

    // Waycompose-specific metadata for the face process and Dock menu.
    out.push_str("\t<key>WaycomposeManaged</key>\n\t<true/>\n");
    let _ = writeln!(out, "\t<key>WaycomposeAppId</key>");
    let _ = writeln!(out, "\t<string>{}</string>", xml_escape(&app.app_id));
    let _ = writeln!(out, "\t<key>WaycomposeDesktopId</key>");
    let _ = writeln!(out, "\t<string>{}</string>", xml_escape(&app.desktop_id));
    if let Some(launcher) = host_launcher.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = writeln!(out, "\t<key>WaycomposeHostLauncher</key>");
        let _ = writeln!(out, "\t<string>{}</string>", xml_escape(launcher));
    }

    out.push_str("\t<key>WaycomposeDesktopActions</key>\n\t<array>\n");
    for act in &app.actions {
        out.push_str("\t\t<dict>\n");
        let _ = writeln!(out, "\t\t\t<key>id</key>");
        let _ = writeln!(out, "\t\t\t<string>{}</string>", xml_escape(&act.id));
        let _ = writeln!(out, "\t\t\t<key>name</key>");
        let _ = writeln!(out, "\t\t\t<string>{}</string>", xml_escape(&act.name));
        let _ = writeln!(out, "\t\t\t<key>key</key>");
        let _ = writeln!(out, "\t\t\t<string>action:{}</string>", xml_escape(&act.id));
        if let Some(ref aexec) = act.exec {
            let _ = writeln!(out, "\t\t\t<key>exec</key>");
            let _ = writeln!(out, "\t\t\t<string>{}</string>", xml_escape(aexec));
        }
        out.push_str("\t\t</dict>\n");
    }
    out.push_str("\t</array>\n");

    out.push_str("</dict>\n</plist>\n");
    out
}

/// Merge static `[Desktop Action ...]` entries and dynamic runtime Dock items
/// (e.g. recently opened tabs) into the unified Dock menu action list.
pub fn merge_dock_actions(
    static_actions: &[DesktopAction],
    dynamic_items: &[DynamicDockItem],
) -> Vec<DockAction> {
    merge_dock_actions_with_launcher(static_actions, dynamic_items, None)
}

/// Merge static `[Desktop Action ...]` entries and dynamic runtime Dock items,
/// annotating static actions with `host_launcher` when provided.
pub fn merge_dock_actions_with_launcher(
    static_actions: &[DesktopAction],
    dynamic_items: &[DynamicDockItem],
    host_launcher: Option<&str>,
) -> Vec<DockAction> {
    let launcher = host_launcher
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut out = Vec::with_capacity(static_actions.len() + dynamic_items.len());
    for act in static_actions {
        out.push(DockAction {
            id: act.id.clone(),
            title: act.name.clone(),
            key: format!("action:{}", act.id),
            exec: act.exec.clone(),
            host_launcher: launcher.clone(),
            dynamic: false,
        });
    }
    for item in dynamic_items {
        if item.title.trim().is_empty() || item.key.trim().is_empty() {
            continue;
        }
        out.push(DockAction {
            id: item.id.clone(),
            title: item.title.clone(),
            key: item.key.clone(),
            exec: None,
            host_launcher: None,
            dynamic: true,
        });
    }
    out
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Serialize a list of [`DockAction`] items to JSON (pure Rust, zero external crates).
pub fn format_dock_actions_json(actions: &[DockAction]) -> String {
    let mut out = String::from("[\n");
    for (idx, a) in actions.iter().enumerate() {
        out.push_str("  {");
        let _ = write!(
            out,
            "\"id\":{},\"title\":{},\"key\":{},\"dynamic\":{}",
            json_escape(&a.id),
            json_escape(&a.title),
            json_escape(&a.key),
            if a.dynamic { "true" } else { "false" }
        );
        if let Some(ref exec) = a.exec {
            let _ = write!(out, ",\"exec\":{}", json_escape(exec));
        }
        if let Some(ref host_launcher) = a.host_launcher {
            let _ = write!(out, ",\"host_launcher\":{}", json_escape(host_launcher));
        }
        out.push('}');
        if idx + 1 < actions.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("]\n");
    out
}

/// Parse a `dock-actions.json` payload produced by [`format_dock_actions_json`].
pub fn parse_dock_actions_json(input: &str) -> Result<Vec<DockAction>, String> {
    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> Parser<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
        }

        fn peek(&mut self) -> Option<u8> {
            self.skip_ws();
            self.bytes.get(self.pos).copied()
        }

        fn expect_byte(&mut self, b: u8) -> Result<(), String> {
            self.skip_ws();
            if self.bytes.get(self.pos) == Some(&b) {
                self.pos += 1;
                Ok(())
            } else {
                Err(format!("expected '{}' at byte {}", b as char, self.pos))
            }
        }

        fn parse_string(&mut self) -> Result<String, String> {
            self.expect_byte(b'"')?;
            let mut out = String::new();
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                self.pos += 1;
                if b == b'"' {
                    return Ok(out);
                }
                if b == b'\\' {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "unterminated escape in JSON string".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| "truncated \\u escape".to_string())?;
                            self.pos += 4;
                            let s = std::str::from_utf8(hex)
                                .map_err(|_| "invalid \\u escape".to_string())?;
                            let code = u32::from_str_radix(s, 16)
                                .map_err(|_| "invalid hex in \\u escape".to_string())?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| "invalid unicode scalar in \\u".to_string())?;
                            out.push(ch);
                        }
                        other => return Err(format!("invalid escape \\{}", other as char)),
                    }
                } else {
                    // Decode UTF-8 starting at self.pos - 1
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|e| format!("invalid UTF-8 in JSON: {e}"))?;
                    let ch = rest.chars().next().ok_or("truncated JSON string")?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
            Err("unterminated JSON string".into())
        }

        fn parse_bool(&mut self) -> Result<bool, String> {
            self.skip_ws();
            if self.bytes[self.pos..].starts_with(b"true") {
                self.pos += 4;
                Ok(true)
            } else if self.bytes[self.pos..].starts_with(b"false") {
                self.pos += 5;
                Ok(false)
            } else {
                Err(format!("expected boolean at byte {}", self.pos))
            }
        }

        fn parse_object(&mut self) -> Result<DockAction, String> {
            self.expect_byte(b'{')?;
            let mut id = String::new();
            let mut title = String::new();
            let mut key = String::new();
            let mut exec = None;
            let mut host_launcher = None;
            let mut dynamic = false;

            if self.peek() != Some(b'}') {
                loop {
                    let field = self.parse_string()?;
                    self.expect_byte(b':')?;
                    match field.as_str() {
                        "id" => id = self.parse_string()?,
                        "title" => title = self.parse_string()?,
                        "key" => key = self.parse_string()?,
                        "exec" => exec = Some(self.parse_string()?),
                        "host_launcher" => host_launcher = Some(self.parse_string()?),
                        "dynamic" => dynamic = self.parse_bool()?,
                        _ => {
                            // Skip unknown string or bool values.
                            if self.peek() == Some(b'"') {
                                let _ = self.parse_string()?;
                            } else {
                                let _ = self.parse_bool()?;
                            }
                        }
                    }
                    if self.peek() == Some(b',') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
            }
            self.expect_byte(b'}')?;
            Ok(DockAction {
                id,
                title,
                key,
                exec,
                host_launcher,
                dynamic,
            })
        }
    }

    let mut p = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.expect_byte(b'[')?;
    let mut items = Vec::new();
    if p.peek() != Some(b']') {
        loop {
            items.push(p.parse_object()?);
            if p.peek() == Some(b',') {
                p.pos += 1;
            } else {
                break;
            }
        }
    }
    p.expect_byte(b']')?;
    Ok(items)
}

fn sh_single_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\0' {
            continue;
        }
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Format the tiny POSIX `#!/bin/sh` shim (`Contents/MacOS/wc-hl-face-shim`)
/// that requires zero local codesigning and execs the already-signed face binary.
pub fn format_face_shim(app: &LinuxDesktopApp, face_bin: &str) -> String {
    let static_actions = merge_dock_actions(&app.actions, &[]);
    let compact_json = format_dock_actions_json(&static_actions).replace('\n', "");
    format!(
        "#!/bin/sh\n\
         # Waycompose Hyper Linux slim face shim (no local codesigning required).\n\
         set -eu\n\
         BUNDLE_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")/../..\" && pwd)\"\n\
         export WC_MAC_ROLE=face\n\
         export WC_FACE_APP_ID={app_id}\n\
         export WC_FACE_DESKTOP_ID={desktop_id}\n\
         export WC_FACE_DOCK_ACTIONS_FILE=\"$BUNDLE_DIR/{dock_rel}\"\n\
         export WC_FACE_DESKTOP_ACTIONS={actions_json}\n\
         DEFAULT_FACE_BIN={default_bin}\n\
         FACE_BIN=\"${{{env_bin}:-$DEFAULT_FACE_BIN}}\"\n\
         exec \"$FACE_BIN\" --face-app-id \"$WC_FACE_APP_ID\" --dock-actions \"$WC_FACE_DOCK_ACTIONS_FILE\" \"$@\"\n",
        app_id = sh_single_quote(&app.app_id),
        desktop_id = sh_single_quote(&app.desktop_id),
        dock_rel = DOCK_ACTIONS_REL_PATH,
        actions_json = sh_single_quote(&compact_json),
        default_bin = sh_single_quote(face_bin),
        env_bin = ENV_FACE_BIN,
    )
}

/// Atomically update a bundle's `Contents/Resources/dock-actions.json` by
/// merging its static `[Desktop Action ...]` items with runtime dynamic items
/// (such as recently opened browser tabs), preserving any existing `host_launcher`.
pub fn update_bundle_dock_actions(
    bundle_dir: &Path,
    static_actions: &[DesktopAction],
    dynamic_items: &[DynamicDockItem],
) -> io::Result<Vec<DockAction>> {
    let path = bundle_dir.join(DOCK_ACTIONS_REL_PATH);
    let existing_launcher = fs::read_to_string(&path)
        .ok()
        .and_then(|s| parse_dock_actions_json(&s).ok())
        .and_then(|items| items.into_iter().find_map(|a| a.host_launcher));
    let merged = merge_dock_actions_with_launcher(
        static_actions,
        dynamic_items,
        existing_launcher.as_deref(),
    );
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = format_dock_actions_json(&merged);
    let _ = atomic_write_if_changed(&path, json.as_bytes())?;
    Ok(merged)
}

fn atomic_write_if_changed(path: &Path, content: &[u8]) -> io::Result<bool> {
    if let Ok(existing) = fs::read(path)
        && existing == content
    {
        return Ok(false);
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bundle");
    let tmp_path = path.with_file_name(format!(".{fname}.tmp.{}", std::process::id()));
    fs::write(&tmp_path, content)?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(true)
}

fn files_have_identical_bytes(a: &Path, b: &Path) -> io::Result<bool> {
    let meta_a = fs::metadata(a)?;
    let meta_b = fs::metadata(b)?;
    if meta_a.len() != meta_b.len() {
        return Ok(false);
    }
    let mut fa = fs::File::open(a)?;
    let mut fb = fs::File::open(b)?;
    let mut buf_a = [0u8; 65536];
    let mut buf_b = [0u8; 65536];
    loop {
        let na = fa.read(&mut buf_a)?;
        if na == 0 {
            return Ok(true);
        }
        fb.read_exact(&mut buf_b[..na])?;
        if buf_a[..na] != buf_b[..na] {
            return Ok(false);
        }
    }
}

/// Atomically copy `src` to `dst` if `dst` is missing or differs in content.
/// Always creates an independent inode (copy, not hardlink/symlink) so macOS
/// LaunchServices assigns each `.app` bundle its own process identity.
fn atomic_copy_file_if_changed(src: &Path, dst: &Path) -> io::Result<bool> {
    if dst.is_file() && files_have_identical_bytes(src, dst).unwrap_or(false) {
        return Ok(false);
    }
    let fname = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("face");
    let tmp_path = dst.with_file_name(format!(".{fname}.tmp.{}", std::process::id()));
    let copy_res = (|| -> io::Result<()> {
        let mut from = fs::File::open(src)?;
        let mut to = fs::File::create(&tmp_path)?;
        io::copy(&mut from, &mut to)?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))?;
        fs::rename(&tmp_path, dst)?;
        Ok(())
    })();
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(true)
}

#[cfg(target_os = "macos")]
fn register_bundle_with_launch_services(bundle_dir: &Path) {
    const LSREGISTER: &str =
        "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
    let _ = std::process::Command::new(LSREGISTER)
        .args(["-f", &bundle_dir.to_string_lossy()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

#[cfg(not(target_os = "macos"))]
fn register_bundle_with_launch_services(_bundle_dir: &Path) {}

/// Build the effective icon search directory list for `desktop_dirs` and `base_icon_dirs`:
/// automatically includes `<desktop_dir>/../icons` (and `<desktop_dir>/../pixmaps`)
/// for every scanned desktop directory so Nix store paths like
/// `/nix/store/<app>/share/applications` discover `/nix/store/<app>/share/icons`.
pub fn effective_icon_search_dirs(
    desktop_dirs: &[PathBuf],
    base_icon_dirs: &[PathBuf],
    app_source_path: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |p: PathBuf| {
        if seen.insert(p.clone()) {
            dirs.push(p);
        }
    };

    // Prioritize the app's own `<share>/icons` sibling first (e.g. Nix package output).
    if let Some(src) = app_source_path
        && let Some(share_dir) = src.parent().and_then(Path::parent)
    {
        push(share_dir.join("icons"));
        push(share_dir.join("pixmaps"));
    }

    for d in base_icon_dirs {
        push(d.clone());
    }

    for desktop_dir in desktop_dirs {
        if let Some(parent) = desktop_dir.parent() {
            push(parent.join("icons"));
            push(parent.join("pixmaps"));
        }
    }
    dirs
}

fn is_waycompose_managed_bundle(bundle_dir: &Path) -> bool {
    let plist_path = bundle_dir.join("Contents/Info.plist");
    let Ok(text) = fs::read_to_string(&plist_path) else {
        return false;
    };
    text.contains("<key>WaycomposeManaged</key>")
        && text.contains(BUNDLE_ID_PREFIX)
}

fn prune_managed_bundles(out_dir: &Path, keep: &BTreeSet<String>) -> io::Result<usize> {
    if !out_dir.is_dir() {
        return Ok(0);
    }
    let mut removed = 0usize;
    for entry in fs::read_dir(out_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("app") || !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !keep.contains(name) && is_waycompose_managed_bundle(&path) {
            fs::remove_dir_all(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Synchronize Linux XDG `.desktop` entries into slim macOS `.app` bundles
/// under `out_dir` (e.g. `~/Applications/HyperLinux`).
///
/// Explicitly opt-in via `config.enabled`:
/// - When `config.enabled == false`: writes zero bundles (and removes stale
///   managed bundles only if `config.prune_when_disabled == true`).
/// - When `config.enabled == true`: scans `desktop_dirs`, creates/updates
///   `<out_dir>/<SanitizedName>.app` with `Contents/Info.plist`,
///   `Contents/MacOS/wc-hl-face-shim`, optional `Contents/Resources/AppIcon.icns`,
///   and `Contents/Resources/dock-actions.json` (preserving any existing dynamic
///   Dock items on refresh), without invoking `codesign`.
pub fn sync_linux_desktop_to_mac_apps(
    desktop_dirs: &[PathBuf],
    out_dir: &Path,
    config: &MacAppSeparationConfig,
) -> io::Result<MacAppSyncStats> {
    if !config.enabled {
        let removed_bundles = if config.prune_when_disabled {
            prune_managed_bundles(out_dir, &BTreeSet::new())?
        } else {
            0
        };
        return Ok(MacAppSyncStats {
            removed_bundles,
            ..MacAppSyncStats::default()
        });
    }

    let apps = scan_linux_desktop_dirs(desktop_dirs);
    fs::create_dir_all(out_dir)?;

    let mut stats = MacAppSyncStats {
        scanned_desktops: apps.len(),
        ..MacAppSyncStats::default()
    };
    let mut keep_bundles = BTreeSet::new();

    let face_bin_path = Path::new(&config.face_bin);
    let copy_macho_face = is_macho_binary(face_bin_path);
    let executable_name = if copy_macho_face {
        BINARY_EXECUTABLE
    } else {
        SHIM_EXECUTABLE
    };

    for app in &apps {
        let base_name = sanitize_bundle_name(&app.name);
        let mut bundle_file = format!("{base_name}.app");
        if keep_bundles.contains(&bundle_file) {
            let disambig = sanitize_bundle_name(&app.desktop_id);
            bundle_file = format!("{base_name} ({disambig}).app");
        }
        let bundle_dir = out_dir.join(&bundle_file);
        let existed = bundle_dir.is_dir();

        let contents_dir = bundle_dir.join("Contents");
        let macos_dir = contents_dir.join("MacOS");
        let resources_dir = contents_dir.join("Resources");
        fs::create_dir_all(&macos_dir)?;
        fs::create_dir_all(&resources_dir)?;

        let mut changed = false;

        // Icon -> pure-Rust PNG-to-ICNS writer (automatically searches
        // `<desktop_dir>/../icons` alongside explicit `config.icon_search_dirs`).
        let app_src = if app.source_path.as_os_str().is_empty() {
            None
        } else {
            Some(app.source_path.as_path())
        };
        let icon_dirs = effective_icon_search_dirs(desktop_dirs, &config.icon_search_dirs, app_src);
        let icns_path = resources_dir.join("AppIcon.icns");
        let has_icon = if let Some(ref icon_spec) = app.icon
            && let Some(png_bytes) = resolve_linux_icon_png(icon_spec, &icon_dirs)
            && let Ok(icns_bytes) = png_to_icns(&png_bytes)
        {
            if atomic_write_if_changed(&icns_path, &icns_bytes)? {
                stats.written_icons += 1;
                changed = true;
            }
            true
        } else {
            if icns_path.exists() {
                let _ = fs::remove_file(&icns_path);
                changed = true;
            }
            false
        };

        let host_launcher = resolve_host_launcher(app, &config.host_launchers);

        // Info.plist
        let plist = format_info_plist_with_options(
            app,
            has_icon,
            executable_name,
            host_launcher.as_deref(),
        );
        if atomic_write_if_changed(&contents_dir.join("Info.plist"), plist.as_bytes())? {
            changed = true;
        }

        // Bundle executable: copy pre-signed Mach-O face binary when available
        // (preserves NSBundle.mainBundle, AppIcon.icns, and CFBundleName with
        // zero local codesign), else fall back to the POSIX #!/bin/sh shim.
        if copy_macho_face {
            let bin_path = macos_dir.join(BINARY_EXECUTABLE);
            if atomic_copy_file_if_changed(face_bin_path, &bin_path)? {
                changed = true;
            }
            fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755))?;
            let stale_shim = macos_dir.join(SHIM_EXECUTABLE);
            if stale_shim.exists() {
                let _ = fs::remove_file(&stale_shim);
                changed = true;
            }
        } else {
            let shim_path = macos_dir.join(SHIM_EXECUTABLE);
            let shim = format_face_shim(app, &config.face_bin);
            if atomic_write_if_changed(&shim_path, shim.as_bytes())? {
                changed = true;
            }
            fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755))?;
            let stale_bin = macos_dir.join(BINARY_EXECUTABLE);
            if stale_bin.exists() {
                let _ = fs::remove_file(&stale_bin);
                changed = true;
            }
        }

        // Dock actions JSON: preserve any runtime dynamic items already recorded.
        let dock_path = bundle_dir.join(DOCK_ACTIONS_REL_PATH);
        let existing_dynamic: Vec<DynamicDockItem> = fs::read_to_string(&dock_path)
            .ok()
            .and_then(|s| parse_dock_actions_json(&s).ok())
            .map(|items| {
                items
                    .into_iter()
                    .filter(|a| a.dynamic)
                    .map(|a| DynamicDockItem {
                        id: a.id,
                        title: a.title,
                        key: a.key,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let merged = merge_dock_actions_with_launcher(
            &app.actions,
            &existing_dynamic,
            host_launcher.as_deref(),
        );
        let dock_json = format_dock_actions_json(&merged);
        if atomic_write_if_changed(&dock_path, dock_json.as_bytes())? {
            changed = true;
        }

        if !existed {
            stats.written_bundles += 1;
            register_bundle_with_launch_services(&bundle_dir);
        } else if changed {
            stats.updated_bundles += 1;
            register_bundle_with_launch_services(&bundle_dir);
        } else {
            stats.unchanged_bundles += 1;
        }
        keep_bundles.insert(bundle_file);
    }

    if config.prune_stale {
        stats.removed_bundles = prune_managed_bundles(out_dir, &keep_bundles)?;
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macos_apps;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wc-hl-linux-to-mac-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Construct a minimal valid PNG payload with a real IHDR chunk of `(w, h)`.
    fn make_valid_png(width: u32, height: u32) -> Vec<u8> {
        let mut png = Vec::new();
        png.extend_from_slice(PNG_MAGIC);
        // IHDR length (13)
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&width.to_be_bytes());
        png.extend_from_slice(&height.to_be_bytes());
        // bit depth=8, color type=6 (RGBA), compression=0, filter=0, interlace=0
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        // placeholder CRC
        png.extend_from_slice(&[0u8; 4]);
        // IEND chunk
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
        png
    }

    const FIREFOX_DESKTOP: &str = r#"[Desktop Entry]
Version=1.5
Type=Application
Name=Firefox
Name[de]=Firefox Webbrowser
Exec=firefox %u
Icon=firefox
StartupWMClass=firefox-esr
MimeType=text/html;application/xhtml+xml;x-scheme-handler/https;x-scheme-handler/javascript;
Actions=new-window;new-private-window;

[Desktop Action new-window]
Name=Open a New Window
Exec=firefox --new-window

[Desktop Action new-private-window]
Name=Open a New Private Window
Exec=firefox --private-window
"#;

    #[test]
    fn parse_desktop_extracts_actions_and_skips_macos_bridge_and_nodisplay() {
        let app = parse_desktop_entry(FIREFOX_DESKTOP, "firefox", PathBuf::from("/usr/share/applications/firefox.desktop"))
            .unwrap()
            .expect("firefox entry parsed");
        assert_eq!(app.desktop_id, "firefox");
        assert_eq!(app.name, "Firefox");
        assert_eq!(app.app_id, "firefox-esr");
        assert_eq!(app.icon.as_deref(), Some("firefox"));
        assert_eq!(app.exec.as_deref(), Some("firefox %u"));
        assert_eq!(
            app.mime_types,
            vec![
                "text/html",
                "application/xhtml+xml",
                "x-scheme-handler/https",
                "x-scheme-handler/javascript"
            ]
        );
        assert_eq!(app.actions.len(), 2);
        assert_eq!(
            app.actions[0],
            DesktopAction {
                id: "new-window".into(),
                name: "Open a New Window".into(),
                exec: Some("firefox --new-window".into()),
            }
        );
        assert_eq!(
            app.actions[1],
            DesktopAction {
                id: "new-private-window".into(),
                name: "Open a New Private Window".into(),
                exec: Some("firefox --private-window".into()),
            }
        );

        // Circular loop prevention: skip entries marked X-Waycompose-MacOS-App=true.
        let macos_bridge_desktop = "\
[Desktop Entry]
Type=Application
Name=Safari
Exec=wc-macos-app-launch --bundle-id com.apple.Safari --app-path /Applications/Safari.app
X-Waycompose-MacOS-App=true
";
        assert_eq!(
            parse_desktop_entry(macos_bridge_desktop, "macos-com.apple.Safari", PathBuf::new()).unwrap(),
            None
        );

        // Skip NoDisplay=true and Hidden=true.
        let no_display = "\
[Desktop Entry]
Type=Application
Name=Hidden Helper
Exec=/usr/bin/helper
NoDisplay=true
";
        assert_eq!(
            parse_desktop_entry(no_display, "helper", PathBuf::new()).unwrap(),
            None
        );

        let hidden = "\
[Desktop Entry]
Type=Application
Name=Deleted App
Exec=/usr/bin/deleted
Hidden=true
";
        assert_eq!(
            parse_desktop_entry(hidden, "deleted", PathBuf::new()).unwrap(),
            None
        );
    }

    #[test]
    fn png_to_icns_roundtrips_with_macos_apps_extract_icns_png() {
        for (size, expected_tag) in [(64u32, b"icp6"), (128, b"ic07"), (256, b"ic08"), (512, b"ic09"), (1024, b"ic10")] {
            let png = make_valid_png(size, size);
            let icns = png_to_icns(&png).unwrap();
            assert_eq!(&icns[0..4], b"icns");
            assert_eq!(u32::from_be_bytes(icns[4..8].try_into().unwrap()) as usize, icns.len());
            assert_eq!(&icns[8..12], expected_tag);
            let extracted = macos_apps::extract_icns_png(&icns).expect("extract_icns_png must read our icns");
            assert_eq!(extracted, png);
        }
        assert!(png_to_icns(b"not a png").is_err());
    }

    #[test]
    fn opt_in_gating_and_bundle_generation_without_codesign() {
        let root = tmp_dir("sync");
        let desktop_dir = root.join("applications");
        let icons_dir = root.join("icons");
        let out_dir = root.join("MacApps");
        fs::create_dir_all(&desktop_dir).unwrap();
        fs::create_dir_all(icons_dir.join("hicolor/256x256/apps")).unwrap();

        fs::write(desktop_dir.join("firefox.desktop"), FIREFOX_DESKTOP).unwrap();
        fs::write(
            desktop_dir.join("macos-com.apple.Safari.desktop"),
            "[Desktop Entry]\nType=Application\nName=Safari\nX-Waycompose-MacOS-App=true\n",
        )
        .unwrap();
        fs::write(
            desktop_dir.join("hidden.desktop"),
            "[Desktop Entry]\nType=Application\nName=Hidden\nNoDisplay=true\n",
        )
        .unwrap();

        let png_256 = make_valid_png(256, 256);
        fs::write(icons_dir.join("hicolor/256x256/apps/firefox.png"), &png_256).unwrap();

        // 1. Disabled (default): writes 0 bundles and does not even create out_dir.
        let disabled_cfg = MacAppSeparationConfig {
            enabled: false,
            prune_when_disabled: false,
            face_bin: "/opt/waycompose/sv-guest".into(),
            icon_search_dirs: vec![icons_dir.clone()],
            ..MacAppSeparationConfig::default()
        };
        let stats_off = sync_linux_desktop_to_mac_apps(
            std::slice::from_ref(&desktop_dir),
            &out_dir,
            &disabled_cfg,
        )
        .unwrap();
        assert_eq!(stats_off, MacAppSyncStats::default());
        assert!(!out_dir.exists());

        // 2. Enabled: creates slim Firefox.app bundle without codesign.
        let enabled_cfg = MacAppSeparationConfig {
            enabled: true,
            prune_when_disabled: false,
            face_bin: "/opt/waycompose/sv-guest".into(),
            icon_search_dirs: vec![icons_dir.clone()],
            ..MacAppSeparationConfig::default()
        };
        let stats_on = sync_linux_desktop_to_mac_apps(
            std::slice::from_ref(&desktop_dir),
            &out_dir,
            &enabled_cfg,
        )
        .unwrap();
        assert_eq!(stats_on.scanned_desktops, 1);
        assert_eq!(stats_on.written_bundles, 1);
        assert_eq!(stats_on.written_icons, 1);

        let bundle = out_dir.join("Firefox.app");
        assert!(bundle.is_dir());
        assert!(!out_dir.join("Safari.app").exists(), "circular macOS bridge app skipped");
        assert!(!out_dir.join("Hidden.app").exists(), "NoDisplay app skipped");

        // Verify Info.plist parses cleanly via macos_apps::parse_info_plist too!
        let plist_bytes = fs::read(bundle.join("Contents/Info.plist")).unwrap();
        let plist_text = String::from_utf8(plist_bytes.clone()).unwrap();
        assert!(plist_text.contains("<string>org.waycompose.hl-app.firefox</string>"));
        assert!(plist_text.contains("<string>wc-hl-face-shim</string>"));
        assert!(plist_text.contains("<string>AppIcon.icns</string>"));
        assert!(plist_text.contains("<key>WaycomposeAppId</key>\n\t<string>firefox-esr</string>"));
        assert!(plist_text.contains("<key>WaycomposeDesktopActions</key>"));
        assert!(plist_text.contains("<string>new-window</string>"));
        assert!(plist_text.contains("<string>new-private-window</string>"));
        assert!(plist_text.contains("<key>CFBundleDocumentTypes</key>"));
        assert!(plist_text.contains("<string>public.html</string>"));
        assert!(plist_text.contains("<key>CFBundleURLTypes</key>"));
        assert!(plist_text.contains("<string>https</string>"));
        assert!(!plist_text.contains("javascript"), "unsafe scheme never claimed");

        let parsed_back = macos_apps::parse_info_plist(&plist_bytes).unwrap();
        assert_eq!(parsed_back.bundle_id, "org.waycompose.hl-app.firefox");
        assert_eq!(parsed_back.name, "Firefox");
        assert_eq!(parsed_back.executable.as_deref(), Some("wc-hl-face-shim"));
        assert_eq!(parsed_back.icon_file.as_deref(), Some("AppIcon.icns"));

        // Verify POSIX shim script (executable, no codesign).
        let shim_path = bundle.join("Contents/MacOS/wc-hl-face-shim");
        let shim_text = fs::read_to_string(&shim_path).unwrap();
        assert!(shim_text.starts_with("#!/bin/sh\n"));
        assert!(shim_text.contains("export WC_MAC_ROLE=face"));
        assert!(shim_text.contains("export WC_FACE_APP_ID='firefox-esr'"));
        assert!(shim_text.contains("DEFAULT_FACE_BIN='/opt/waycompose/sv-guest'"));
        assert!(shim_text.contains("FACE_BIN=\"${WC_HL_FACE_BIN:-$DEFAULT_FACE_BIN}\""));
        let mode = fs::metadata(&shim_path).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0, "shim must be executable");

        // Verify AppIcon.icns roundtrips back to exact PNG bytes.
        let icns_bytes = fs::read(bundle.join("Contents/Resources/AppIcon.icns")).unwrap();
        assert_eq!(macos_apps::extract_icns_png(&icns_bytes), Some(png_256));

        // Verify dock-actions.json contains static actions.
        let dock_json = fs::read_to_string(bundle.join(DOCK_ACTIONS_REL_PATH)).unwrap();
        let dock_items = parse_dock_actions_json(&dock_json).unwrap();
        assert_eq!(dock_items.len(), 2);
        assert_eq!(dock_items[0].key, "action:new-window");
        assert_eq!(dock_items[1].key, "action:new-private-window");
        assert!(!dock_items[0].dynamic);

        // 3. Re-sync when disabled with prune_when_disabled removes managed bundle,
        //    leaving unmanaged user bundles untouched.
        let user_bundle = out_dir.join("UserCustom.app");
        fs::create_dir_all(user_bundle.join("Contents")).unwrap();
        fs::write(
            user_bundle.join("Contents/Info.plist"),
            "<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>com.user.Custom</string></dict></plist>",
        )
        .unwrap();

        let prune_cfg = MacAppSeparationConfig {
            enabled: false,
            prune_when_disabled: true,
            ..disabled_cfg
        };
        let stats_prune = sync_linux_desktop_to_mac_apps(&[desktop_dir], &out_dir, &prune_cfg).unwrap();
        assert_eq!(stats_prune.removed_bundles, 1);
        assert!(!bundle.exists());
        assert!(user_bundle.exists(), "unmanaged bundle must never be deleted");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dynamic_dock_actions_merge_and_preserve_across_sync() {
        let root = tmp_dir("dock");
        let desktop_dir = root.join("applications");
        let out_dir = root.join("MacApps");
        fs::create_dir_all(&desktop_dir).unwrap();
        fs::write(desktop_dir.join("firefox.desktop"), FIREFOX_DESKTOP).unwrap();

        let cfg = MacAppSeparationConfig {
            enabled: true,
            prune_when_disabled: false,
            face_bin: DEFAULT_FACE_BIN.into(),
            icon_search_dirs: vec![],
            ..MacAppSeparationConfig::default()
        };
        sync_linux_desktop_to_mac_apps(std::slice::from_ref(&desktop_dir), &out_dir, &cfg).unwrap();

        let app = parse_desktop_entry(FIREFOX_DESKTOP, "firefox", PathBuf::new())
            .unwrap()
            .unwrap();
        let bundle = out_dir.join("Firefox.app");

        let dynamic = vec![
            DynamicDockItem {
                id: "recent-1".into(),
                title: "Rust Docs — \"std\"".into(),
                key: "open:https://doc.rust-lang.org/std/".into(),
            },
            DynamicDockItem {
                id: "recent-2".into(),
                title: "Waycompose Design".into(),
                key: "open:https://example.org/waycompose".into(),
            },
        ];
        let merged = update_bundle_dock_actions(&bundle, &app.actions, &dynamic).unwrap();
        assert_eq!(merged.len(), 4);
        assert_eq!(merged[0].title, "Open a New Window");
        assert!(!merged[0].dynamic);
        assert_eq!(merged[1].title, "Open a New Private Window");
        assert!(!merged[1].dynamic);
        assert_eq!(merged[2].title, "Rust Docs — \"std\"");
        assert_eq!(merged[2].key, "open:https://doc.rust-lang.org/std/");
        assert!(merged[2].dynamic);
        assert_eq!(merged[3].title, "Waycompose Design");
        assert!(merged[3].dynamic);

        // JSON roundtrip check.
        let disk_json = fs::read_to_string(bundle.join(DOCK_ACTIONS_REL_PATH)).unwrap();
        assert_eq!(parse_dock_actions_json(&disk_json).unwrap(), merged);

        // Re-running sync must preserve the dynamic recent tabs!
        let stats2 = sync_linux_desktop_to_mac_apps(&[desktop_dir], &out_dir, &cfg).unwrap();
        assert_eq!(stats2.unchanged_bundles, 1);
        let after_sync = parse_dock_actions_json(
            &fs::read_to_string(bundle.join(DOCK_ACTIONS_REL_PATH)).unwrap(),
        )
        .unwrap();
        assert_eq!(after_sync, merged);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn firefox_and_macos_calculator_sync_with_dynamic_dock_actions_and_env_gating() {
        // Verify env gating: disabled by default, disabled on 0, disabled in kwin mode,
        // enabled only when WC_HL_MACOS_APP_SEPARATION=1 and compositor mode is not kwin.
        assert!(!is_app_separation_enabled(None, None));
        assert!(!is_app_separation_enabled(Some("0"), None));
        assert!(!is_app_separation_enabled(Some("false"), None));
        assert!(!is_app_separation_enabled(Some("1"), Some("kwin")));
        assert!(!is_app_separation_enabled(Some("1"), Some("KWIN")));
        assert!(is_app_separation_enabled(Some("1"), None));
        assert!(is_app_separation_enabled(Some("1"), Some("native")));
        assert!(is_app_separation_enabled(Some("true"), Some("waycompose")));

        assert_eq!(
            parse_linux_desktop_dirs("/a/apps::/b/apps:/a/apps:/c/apps "),
            vec![
                PathBuf::from("/a/apps"),
                PathBuf::from("/b/apps"),
                PathBuf::from("/c/apps"),
            ]
        );

        let root = tmp_dir("integration");
        let desktop_dir = root.join("linux-applications");
        let icons_dir = root.join("linux-icons");
        let out_dir = root.join("MacApps");
        fs::create_dir_all(&desktop_dir).unwrap();
        fs::create_dir_all(icons_dir.join("hicolor/256x256/apps")).unwrap();

        // 1. Create temp Firefox .desktop with [Desktop Action new-window] &
        //    [Desktop Action new-private-window] plus a 256x256 PNG icon.
        fs::write(desktop_dir.join("firefox.desktop"), FIREFOX_DESKTOP).unwrap();
        let firefox_png = make_valid_png(256, 256);
        fs::write(
            icons_dir.join("hicolor/256x256/apps/firefox.png"),
            &firefox_png,
        )
        .unwrap();

        // 2. Create macos-Calculator.desktop with X-Waycompose-MacOS-App=true (must be skipped!).
        let macos_calc_desktop = "\
[Desktop Entry]
Version=1.0
Type=Application
Name=Calculator
Exec=wc-macos-app-launch --bundle-id com.apple.calculator --app-path /System/Applications/Calculator.app
Icon=macos-com.apple.calculator
X-Waycompose-MacOS-App=true
";
        fs::write(
            desktop_dir.join("macos-Calculator.desktop"),
            macos_calc_desktop,
        )
        .unwrap();

        // 3. Pre-populate dynamic dock-actions.json simulating recently opened Firefox tabs
        //    so sync must merge static [Desktop Action] items with the dynamic tabs.
        let bundle = out_dir.join("Firefox.app");
        let dock_path = bundle.join(DOCK_ACTIONS_REL_PATH);
        fs::create_dir_all(dock_path.parent().unwrap()).unwrap();
        let pre_existing_dynamic = vec![
            DockAction {
                id: "tab-1".into(),
                title: "GitHub - Waycompose".into(),
                key: "open:https://github.com/waycompose/waycompose".into(),
                exec: None,
                host_launcher: None,
                dynamic: true,
            },
            DockAction {
                id: "tab-2".into(),
                title: "Rust Reference".into(),
                key: "open:https://doc.rust-lang.org/reference/".into(),
                exec: None,
                host_launcher: None,
                dynamic: true,
            },
        ];
        fs::write(&dock_path, format_dock_actions_json(&pre_existing_dynamic)).unwrap();

        // 4. Run sync with AppSeparationConfig enabled.
        let cfg = AppSeparationConfig {
            enabled: true,
            prune_when_disabled: false,
            face_bin: "/usr/local/bin/sv-guest".into(),
            icon_search_dirs: vec![icons_dir],
            ..AppSeparationConfig::default()
        };
        let stats = sync_linux_desktop_to_mac_apps(&[desktop_dir], &out_dir, &cfg).unwrap();
        assert_eq!(stats.scanned_desktops, 1, "macos-Calculator.desktop must be skipped");
        assert_eq!(stats.written_icons, 1);

        // 5. Verify macos-Calculator.desktop was NOT turned into a macOS .app bundle.
        assert!(!out_dir.join("Calculator.app").exists());
        assert!(!out_dir.join("macos-Calculator.app").exists());

        // 6. Verify Info.plist and zero local codesigning.
        let plist_path = bundle.join("Contents/Info.plist");
        assert!(plist_path.is_file());
        let plist_bytes = fs::read(&plist_path).unwrap();
        let plist_text = String::from_utf8(plist_bytes.clone()).unwrap();
        assert!(plist_text.contains("<key>CFBundleExecutable</key>\n\t<string>wc-hl-face-shim</string>"));
        assert!(plist_text.contains("<key>CFBundleIdentifier</key>\n\t<string>org.waycompose.hl-app.firefox</string>"));
        assert!(plist_text.contains("<key>CFBundleIconFile</key>\n\t<string>AppIcon.icns</string>"));
        assert!(plist_text.contains("<key>WaycomposeManaged</key>\n\t<true/>"));
        assert!(plist_text.contains("<string>new-window</string>"));
        assert!(plist_text.contains("<string>new-private-window</string>"));
        assert!(
            !bundle.join("Contents/_CodeSignature").exists(),
            "slim shim bundle must require zero local codesigning"
        );
        let parsed_plist = macos_apps::parse_info_plist(&plist_bytes).unwrap();
        assert_eq!(parsed_plist.name, "Firefox");
        assert_eq!(parsed_plist.executable.as_deref(), Some(SHIM_EXECUTABLE));

        // 7. Verify Contents/MacOS/wc-hl-face-shim is an executable #!/bin/sh script.
        let shim_path = bundle.join("Contents/MacOS").join(SHIM_EXECUTABLE);
        assert!(shim_path.is_file());
        let shim_text = fs::read_to_string(&shim_path).unwrap();
        assert!(shim_text.starts_with("#!/bin/sh\n"));
        assert!(shim_text.contains("export WC_MAC_ROLE=face"));
        assert!(shim_text.contains("export WC_FACE_APP_ID='firefox-esr'"));
        assert!(shim_text.contains("DEFAULT_FACE_BIN='/usr/local/bin/sv-guest'"));
        assert!(shim_text.contains("FACE_BIN=\"${WC_HL_FACE_BIN:-$DEFAULT_FACE_BIN}\""));
        assert!(
            shim_text
                .lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .all(|l| !l.contains("codesign")),
            "shim commands must not invoke codesign"
        );
        let mode = fs::metadata(&shim_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o755, 0o755, "shim must be executable (0755)");

        // 8. Verify Contents/Resources/AppIcon.icns is valid and preserves the PNG icon.
        let icns_path = bundle.join("Contents/Resources/AppIcon.icns");
        assert!(icns_path.is_file());
        let icns_bytes = fs::read(&icns_path).unwrap();
        assert_eq!(&icns_bytes[..4], b"icns");
        assert_eq!(macos_apps::extract_icns_png(&icns_bytes), Some(firefox_png));

        // 9. Verify merged static + dynamic dock-actions.json.
        let merged_json = fs::read_to_string(&dock_path).unwrap();
        let merged_actions = parse_dock_actions_json(&merged_json).unwrap();
        assert_eq!(merged_actions.len(), 4);
        assert_eq!(merged_actions[0].id, "new-window");
        assert_eq!(merged_actions[0].title, "Open a New Window");
        assert_eq!(merged_actions[0].key, "action:new-window");
        assert!(!merged_actions[0].dynamic);
        assert_eq!(merged_actions[1].id, "new-private-window");
        assert_eq!(merged_actions[1].title, "Open a New Private Window");
        assert_eq!(merged_actions[1].key, "action:new-private-window");
        assert!(!merged_actions[1].dynamic);
        assert_eq!(merged_actions[2].id, "tab-1");
        assert_eq!(merged_actions[2].title, "GitHub - Waycompose");
        assert_eq!(merged_actions[2].key, "open:https://github.com/waycompose/waycompose");
        assert!(merged_actions[2].dynamic);
        assert_eq!(merged_actions[3].id, "tab-2");
        assert_eq!(merged_actions[3].title, "Rust Reference");
        assert_eq!(merged_actions[3].key, "open:https://doc.rust-lang.org/reference/");
        assert!(merged_actions[3].dynamic);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn copies_macho_face_binary_auto_discovers_sibling_icons_and_records_host_launcher() {
        let root = tmp_dir("macho-face");
        // Simulate a Nix store package layout: <pkg>/share/applications & <pkg>/share/icons
        let pkg_share = root.join("nix-store-firefox/share");
        let desktop_dir = pkg_share.join("applications");
        let sibling_icons = pkg_share.join("icons/hicolor/128x128/apps");
        let out_dir = root.join("Waycompose Apps");
        fs::create_dir_all(&desktop_dir).unwrap();
        fs::create_dir_all(&sibling_icons).unwrap();

        fs::write(desktop_dir.join("firefox.desktop"), FIREFOX_DESKTOP).unwrap();
        let firefox_png = make_valid_png(128, 128);
        fs::write(sibling_icons.join("firefox.png"), &firefox_png).unwrap();

        // Fake arm64 Mach-O binary (MH_MAGIC_64 little-endian: CF FA ED FE + payload).
        let fake_macho_path = root.join("sv-guest");
        let mut fake_macho_bytes = vec![0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01];
        fake_macho_bytes.extend_from_slice(b"signed-macho-face-payload");
        fs::write(&fake_macho_path, &fake_macho_bytes).unwrap();
        assert!(is_macho_binary(&fake_macho_path));

        // Non-Mach-O script must not be detected as Mach-O.
        let fake_script_path = root.join("not-macho.sh");
        fs::write(&fake_script_path, "#!/bin/sh\nexit 0\n").unwrap();
        assert!(!is_macho_binary(&fake_script_path));

        // Pre-populate an unrelated managed bundle to verify prune_stale=false keeps it.
        let other_bundle = out_dir.join("Konsole.app");
        fs::create_dir_all(other_bundle.join("Contents")).unwrap();
        fs::write(
            other_bundle.join("Contents/Info.plist"),
            "<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>org.waycompose.hl-app.konsole</string><key>WaycomposeManaged</key><true/></dict></plist>",
        )
        .unwrap();

        let mut launchers = BTreeMap::new();
        launchers.insert(
            "firefox".to_string(),
            "/Users/sirati/.local/bin/darwin-subsystem-linux-firefox".to_string(),
        );

        let cfg = MacAppSeparationConfig {
            enabled: true,
            prune_when_disabled: false,
            prune_stale: false,
            face_bin: fake_macho_path.to_string_lossy().into_owned(),
            // Intentionally empty: sibling `<desktop_dir>/../icons` must be auto-discovered!
            icon_search_dirs: vec![],
            host_launchers: launchers,
        };

        let stats = sync_linux_desktop_to_mac_apps(
            std::slice::from_ref(&desktop_dir),
            &out_dir,
            &cfg,
        )
        .unwrap();
        assert_eq!(stats.scanned_desktops, 1);
        assert_eq!(stats.written_bundles, 1);
        assert_eq!(stats.written_icons, 1);
        assert_eq!(stats.removed_bundles, 0);
        assert!(other_bundle.is_dir(), "prune_stale=false must keep other standalone bundles");

        let bundle = out_dir.join("Firefox.app");
        let bin_path = bundle.join("Contents/MacOS").join(BINARY_EXECUTABLE);
        assert!(bin_path.is_file(), "Mach-O face binary must be copied into Contents/MacOS/wc-hl-face");
        assert!(!bundle.join("Contents/MacOS").join(SHIM_EXECUTABLE).exists());
        assert_eq!(fs::read(&bin_path).unwrap(), fake_macho_bytes);
        assert_ne!(fs::metadata(&bin_path).unwrap().permissions().mode() & 0o111, 0);

        let plist_bytes = fs::read(bundle.join("Contents/Info.plist")).unwrap();
        let plist_text = String::from_utf8(plist_bytes.clone()).unwrap();
        assert!(plist_text.contains("<key>CFBundleExecutable</key>\n\t<string>wc-hl-face</string>"));
        assert!(plist_text.contains(
            "<key>WaycomposeHostLauncher</key>\n\t<string>/Users/sirati/.local/bin/darwin-subsystem-linux-firefox</string>"
        ));
        assert!(plist_text.contains("<key>CFBundleIconFile</key>\n\t<string>AppIcon.icns</string>"));
        let parsed = macos_apps::parse_info_plist(&plist_bytes).unwrap();
        assert_eq!(parsed.executable.as_deref(), Some(BINARY_EXECUTABLE));

        // Sibling icon discovered and converted to ICNS.
        let icns_bytes = fs::read(bundle.join("Contents/Resources/AppIcon.icns")).unwrap();
        assert_eq!(macos_apps::extract_icns_png(&icns_bytes), Some(firefox_png));

        // dock-actions.json records host_launcher on static actions.
        let actions = parse_dock_actions_json(
            &fs::read_to_string(bundle.join(DOCK_ACTIONS_REL_PATH)).unwrap(),
        )
        .unwrap();
        assert_eq!(actions.len(), 2);
        assert_eq!(
            actions[0].host_launcher.as_deref(),
            Some("/Users/sirati/.local/bin/darwin-subsystem-linux-firefox")
        );
        assert_eq!(
            actions[1].host_launcher.as_deref(),
            Some("/Users/sirati/.local/bin/darwin-subsystem-linux-firefox")
        );

        // Re-syncing identical Mach-O binary is a no-op (unchanged_bundles == 1).
        let stats2 = sync_linux_desktop_to_mac_apps(
            std::slice::from_ref(&desktop_dir),
            &out_dir,
            &cfg,
        )
        .unwrap();
        assert_eq!(stats2.unchanged_bundles, 1);
        assert_eq!(stats2.updated_bundles, 0);

        // One-shot env helper checks.
        assert!(is_one_shot_separation_enabled(None, None));
        assert!(is_one_shot_separation_enabled(Some("1"), None));
        assert!(!is_one_shot_separation_enabled(Some("0"), None));
        assert!(!is_one_shot_separation_enabled(Some("false"), None));
        assert!(!is_one_shot_separation_enabled(None, Some("kwin")));
        assert!(!is_one_shot_separation_enabled(Some("1"), Some("KWIN")));

        // Exec derivation checks.
        assert_eq!(
            derive_host_launcher_from_exec(Some("firefox --name firefox %U")).as_deref(),
            Some("firefox")
        );
        assert_eq!(
            derive_host_launcher_from_exec(Some("env FOO=1 /usr/bin/my-app %f")).as_deref(),
            Some("/usr/bin/my-app")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn face_shim_safely_quotes_shell_metacharacters_in_face_bin() {
        let app = LinuxDesktopApp {
            desktop_id: "org.example.app".to_string(),
            name: "Example".to_string(),
            app_id: "org.example.app".to_string(),
            icon: None,
            exec: None,
            mime_types: Vec::new(),
            actions: Vec::new(),
            source_path: PathBuf::from("/usr/share/applications/org.example.app.desktop"),
        };
        let adversarial = "/opt/bin/$(touch /tmp/pwn)`id`}\"\\' $HOME\n#injected";
        let shim = format_face_shim(&app, adversarial);

        // Must be syntactically valid POSIX sh.
        let root = tmp_dir("shim-quote");
        let shim_path = root.join("shim.sh");
        fs::write(&shim_path, &shim).unwrap();
        let status = std::process::Command::new("/bin/sh")
            .arg("-n")
            .arg(&shim_path)
            .status()
            .unwrap();
        assert!(status.success(), "generated shim failed /bin/sh -n:\n{shim}");

        // Evaluating only the DEFAULT_FACE_BIN / FACE_BIN assignment (without exec)
        // must yield the exact literal adversarial path with zero command substitution.
        let probe = shim.replace(
            "exec \"$FACE_BIN\"",
            "printf '%s' \"$FACE_BIN\" ; exit 0 #",
        );
        let probe_path = root.join("probe.sh");
        fs::write(&probe_path, &probe).unwrap();
        let out = std::process::Command::new("/bin/sh")
            .arg(&probe_path)
            .env_remove(ENV_FACE_BIN)
            .output()
            .unwrap();
        assert!(out.status.success(), "probe failed: {:?}", out);
        assert_eq!(String::from_utf8_lossy(&out.stdout), adversarial);

        let _ = fs::remove_dir_all(&root);
    }
}
