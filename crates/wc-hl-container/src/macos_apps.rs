//! Automatic macOS `.app` bundle discovery, `Info.plist` parsing (XML and
//! Apple binary `bplist00`), `.icns` PNG icon extraction, and Linux XDG
//! `.desktop` entry synchronization.
//!
//! Pure Rust (`std` + `libc` only, zero external crates) so all parsers and
//! generators behave identically on macOS hosts and Linux CI/tests.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_PLIST_DEPTH: usize = 64;
const MAX_BPLIST_OBJECTS: u64 = 1_000_000;

/// Metadata extracted from a macOS `.app` bundle's `Contents/Info.plist`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacAppInfo {
    pub bundle_id: String,
    pub name: String,
    pub display_name: Option<String>,
    pub app_path: PathBuf,
    pub executable: Option<String>,
    pub icon_file: Option<String>,
    pub categories: Vec<String>,
    pub mime_types: Vec<String>,
    pub no_display: bool,
}

/// Record of a macOS `.app` launched via `wc-hl-manager` (`OP_MACOS_LAUNCH_APP`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchedMacApp {
    pub host_pid: i32,
    pub vpid: i32,
    pub bundle_id: String,
    pub app_path: String,
    pub wayland_display: String,
}

/// Summary returned by [`sync_desktop_entries`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncStats {
    pub total_apps: usize,
    pub written_desktop: usize,
    pub removed_desktop: usize,
    pub written_icons: usize,
    pub removed_icons: usize,
}

#[derive(Clone, Debug, PartialEq)]
enum PlistValue {
    Dict(Vec<(String, PlistValue)>),
    Array(Vec<PlistValue>),
    String(String),
    Bool(bool),
    Int(i64),
    Other,
}

impl PlistValue {
    fn as_dict(&self) -> Option<&[(String, PlistValue)]> {
        match self {
            PlistValue::Dict(d) => Some(d),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[PlistValue]> {
        match self {
            PlistValue::Array(a) => Some(a),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            PlistValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn is_truthy(&self) -> bool {
        match self {
            PlistValue::Bool(b) => *b,
            PlistValue::Int(n) => *n != 0,
            PlistValue::String(s) => {
                let t = s.trim();
                t == "1"
                    || t.eq_ignore_ascii_case("true")
                    || t.eq_ignore_ascii_case("yes")
            }
            _ => false,
        }
    }
}

fn dict_get<'a>(dict: &'a [(String, PlistValue)], key: &str) -> Option<&'a PlistValue> {
    dict.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn dict_get_nonempty_str(dict: &[(String, PlistValue)], key: &str) -> Option<String> {
    dict_get(dict, key)
        .and_then(PlistValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Parse an `Info.plist` payload in either XML (`<?xml...<plist>`) or Apple
/// binary (`bplist00`) format into a [`MacAppInfo`].
///
/// The returned [`MacAppInfo::app_path`] is empty until populated by the caller
/// (e.g. [`scan_app_dirs`]).
pub fn parse_info_plist(bytes: &[u8]) -> Result<MacAppInfo, String> {
    let root = if bytes.len() >= 6 && &bytes[..6] == b"bplist" {
        parse_bplist(bytes)?
    } else {
        let text = std::str::from_utf8(bytes)
            .map_err(|e| format!("XML plist is not valid UTF-8: {e}"))?;
        parse_xml_plist(text)?
    };
    plist_value_to_app_info(root)
}

fn plist_value_to_app_info(root: PlistValue) -> Result<MacAppInfo, String> {
    let dict = root
        .as_dict()
        .ok_or_else(|| "Info.plist root value is not a dictionary".to_string())?;

    let bundle_id = dict_get_nonempty_str(dict, "CFBundleIdentifier")
        .ok_or_else(|| "Info.plist missing CFBundleIdentifier".to_string())?;

    let display_name = dict_get_nonempty_str(dict, "CFBundleDisplayName");
    let executable = dict_get_nonempty_str(dict, "CFBundleExecutable");
    let name = dict_get_nonempty_str(dict, "CFBundleName")
        .or_else(|| display_name.clone())
        .or_else(|| executable.clone())
        .unwrap_or_else(|| {
            bundle_id
                .rsplit('.')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(&bundle_id)
                .to_string()
        });

    let icon_file = dict_get_nonempty_str(dict, "CFBundleIconFile")
        .or_else(|| dict_get_nonempty_str(dict, "CFBundleIconName"));

    let mut categories = dict_get_nonempty_str(dict, "LSApplicationCategoryType")
        .map(|cat| map_macos_category_to_xdg(&cat))
        .unwrap_or_default();

    let mut mime_types = extract_mime_types(dict);
    enrich_app_metadata(&bundle_id, &mut categories, &mut mime_types);

    let ui_element = dict_get(dict, "LSUIElement").is_some_and(PlistValue::is_truthy);
    let bg_only = dict_get(dict, "LSBackgroundOnly").is_some_and(PlistValue::is_truthy);
    let no_display = ui_element || bg_only;

    Ok(MacAppInfo {
        bundle_id,
        name,
        display_name,
        app_path: PathBuf::new(),
        executable,
        icon_file,
        categories,
        mime_types,
        no_display,
    })
}

/// Map Apple's `LSApplicationCategoryType` (`public.app-category.*`) to
/// standard freedesktop XDG menu categories.
pub fn map_macos_category_to_xdg(cat: &str) -> Vec<String> {
    let suffix = cat
        .trim()
        .strip_prefix("public.app-category.")
        .unwrap_or(cat.trim());
    let mapped: &[&str] = match suffix {
        "developer-tools" => &["Development"],
        "utilities" | "weather" => &["Utility"],
        "productivity" | "business" | "finance" => &["Office"],
        "graphics-design" | "photography" => &["Graphics"],
        "music" => &["AudioVideo", "Audio"],
        "video" => &["AudioVideo", "Video"],
        "entertainment" => &["AudioVideo"],
        "social-networking" | "news" => &["Network"],
        "education" | "reference" | "books" => &["Education"],
        "medical" | "healthcare-fitness" => &["Science"],
        "lifestyle" | "travel" | "food-and-drink" | "shopping" | "sports" => &["Utility"],
        "settings" | "preferences" => &["Settings"],
        "system" => &["System"],
        s if s == "games" || s.ends_with("-games") => &["Game"],
        _ => &[],
    };
    mapped.iter().map(|s| (*s).to_string()).collect()
}

fn uti_to_mime(uti: &str) -> Option<&'static str> {
    match uti.trim() {
        "public.plain-text" | "public.utf8-plain-text" | "public.text" | "public.source-code" => {
            Some("text/plain")
        }
        "public.html" => Some("text/html"),
        "public.xhtml" => Some("application/xhtml+xml"),
        "public.xml" => Some("application/xml"),
        "public.json" => Some("application/json"),
        "public.comma-separated-values-text" => Some("text/csv"),
        "public.rtf" => Some("text/rtf"),
        "net.daringfireball.markdown" => Some("text/markdown"),
        "public.shell-script" => Some("application/x-sh"),
        "com.apple.mail.email" | "public.email-message" | "com.apple.mail.emlx" => {
            Some("message/rfc822")
        }
        "com.apple.ical.ics"
        | "com.apple.ical.vcs"
        | "public.calendar-event"
        | "public.to-do-item" => Some("text/calendar"),
        "public.vcard" => Some("text/vcard"),
        "com.adobe.pdf" => Some("application/pdf"),
        "public.png" => Some("image/png"),
        "public.jpeg" => Some("image/jpeg"),
        "com.compuserve.gif" => Some("image/gif"),
        "public.svg-image" => Some("image/svg+xml"),
        "public.tiff" => Some("image/tiff"),
        "org.webmproject.webp" | "public.webp" => Some("image/webp"),
        "com.microsoft.bmp" => Some("image/bmp"),
        "public.heic" => Some("image/heic"),
        "public.heif" => Some("image/heif"),
        "public.avif" => Some("image/avif"),
        "com.microsoft.ico" => Some("image/x-icon"),
        "public.image" => Some("image/*"),
        "public.mp3" => Some("audio/mpeg"),
        "public.mpeg-4-audio" | "com.apple.m4a-audio" => Some("audio/mp4"),
        "public.aac-audio" => Some("audio/aac"),
        "com.microsoft.waveform-audio" => Some("audio/wav"),
        "org.xiph.flac" | "public.flac" => Some("audio/flac"),
        "org.xiph.ogg-audio" | "org.xiph.oga" => Some("audio/ogg"),
        "org.xiph.opus" => Some("audio/opus"),
        "public.aiff-audio" | "public.aifc-audio" => Some("audio/aiff"),
        "public.audio" => Some("audio/*"),
        "public.mpeg-4" | "com.apple.m4v-video" => Some("video/mp4"),
        "org.webmproject.webm" => Some("video/webm"),
        "org.matroska.mkv" | "com.matroska.mkv" => Some("video/x-matroska"),
        "com.apple.quicktime-movie" => Some("video/quicktime"),
        "public.mpeg" => Some("video/mpeg"),
        "public.avi" => Some("video/x-msvideo"),
        "org.xiph.ogv" => Some("video/ogg"),
        "public.movie" | "public.video" | "public.audiovisual-content" => Some("video/*"),
        "public.zip-archive" | "com.pkware.zip-archive" => Some("application/zip"),
        "org.gnu.gnu-zip-archive" => Some("application/gzip"),
        "public.tar-archive" => Some("application/x-tar"),
        "public.bzip2-archive" => Some("application/x-bzip2"),
        "org.tukaani.xz-archive" => Some("application/x-xz"),
        "org.7-zip.7-zip-archive" => Some("application/x-7z-compressed"),
        "com.rarlab.rar-archive" => Some("application/vnd.rar"),
        "com.microsoft.word.doc" => Some("application/msword"),
        "org.openxmlformats.wordprocessingml.document" => {
            Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        }
        "com.microsoft.excel.xls" => Some("application/vnd.ms-excel"),
        "org.openxmlformats.spreadsheetml.sheet" => {
            Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        }
        "com.microsoft.powerpoint.ppt" => Some("application/vnd.ms-powerpoint"),
        "org.openxmlformats.presentationml.presentation" => {
            Some("application/vnd.openxmlformats-officedocument.presentationml.presentation")
        }
        "org.idpf.epub-container" => Some("application/epub+zip"),
        _ => None,
    }
}

fn extension_to_mime(ext: &str) -> Option<&'static str> {
    match ext.trim().to_ascii_lowercase().as_str() {
        "txt" | "text" | "log" => Some("text/plain"),
        "md" | "markdown" => Some("text/markdown"),
        "html" | "htm" => Some("text/html"),
        "xhtml" | "xht" => Some("application/xhtml+xml"),
        "xml" => Some("application/xml"),
        "json" => Some("application/json"),
        "csv" => Some("text/csv"),
        "rtf" => Some("text/rtf"),
        "sh" => Some("application/x-sh"),
        "eml" | "emlx" => Some("message/rfc822"),
        "ics" | "ical" | "vcs" | "ifb" => Some("text/calendar"),
        "vcf" | "vcard" => Some("text/vcard"),
        "pdf" => Some("application/pdf"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" | "jpe" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "svg" | "svgz" => Some("image/svg+xml"),
        "webp" => Some("image/webp"),
        "tif" | "tiff" => Some("image/tiff"),
        "bmp" => Some("image/bmp"),
        "heic" => Some("image/heic"),
        "heif" => Some("image/heif"),
        "avif" => Some("image/avif"),
        "ico" => Some("image/x-icon"),
        "mp3" => Some("audio/mpeg"),
        "flac" => Some("audio/flac"),
        "ogg" | "oga" => Some("audio/ogg"),
        "opus" => Some("audio/opus"),
        "wav" | "wave" => Some("audio/wav"),
        "m4a" | "m4b" => Some("audio/mp4"),
        "aac" => Some("audio/aac"),
        "aif" | "aiff" => Some("audio/aiff"),
        "mp4" | "m4v" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "mkv" => Some("video/x-matroska"),
        "mov" | "qt" => Some("video/quicktime"),
        "mpg" | "mpeg" => Some("video/mpeg"),
        "avi" => Some("video/x-msvideo"),
        "ogv" => Some("video/ogg"),
        "zip" => Some("application/zip"),
        "gz" | "gzip" => Some("application/gzip"),
        "tar" => Some("application/x-tar"),
        "bz2" => Some("application/x-bzip2"),
        "xz" => Some("application/x-xz"),
        "7z" => Some("application/x-7z-compressed"),
        "rar" => Some("application/vnd.rar"),
        "doc" => Some("application/msword"),
        "docx" => Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "xls" => Some("application/vnd.ms-excel"),
        "xlsx" => Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "ppt" => Some("application/vnd.ms-powerpoint"),
        "pptx" => {
            Some("application/vnd.openxmlformats-officedocument.presentationml.presentation")
        }
        "epub" => Some("application/epub+zip"),
        _ => None,
    }
}

/// Validate and normalize an RFC 3986 URL scheme (`[a-z][a-z0-9+.-]*`) for
/// freedesktop `x-scheme-handler/<scheme>` advertisement.
fn sanitize_url_scheme(raw: &str) -> Option<String> {
    let scheme = raw.trim().to_ascii_lowercase();
    if scheme.is_empty() || scheme.len() > 64 {
        return None;
    }
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }
    if matches!(
        scheme.as_str(),
        "file" | "javascript" | "data" | "vbscript" | "about"
    ) {
        return None;
    }
    Some(scheme)
}

fn is_role_none(entry: &[(String, PlistValue)]) -> bool {
    dict_get_nonempty_str(entry, "CFBundleTypeRole")
        .is_some_and(|r| r.eq_ignore_ascii_case("none"))
}

fn extract_mime_types(dict: &[(String, PlistValue)]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_mime = |m: &str| {
        let trimmed = m.trim();
        if !trimmed.is_empty() && trimmed.contains('/') && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    };

    if let Some(doc_types) =
        dict_get(dict, "CFBundleDocumentTypes").and_then(PlistValue::as_array)
    {
        for entry in doc_types {
            let Some(doc) = entry.as_dict() else {
                continue;
            };
            if is_role_none(doc) {
                continue;
            }
            if let Some(mimes) =
                dict_get(doc, "CFBundleTypeMIMETypes").and_then(PlistValue::as_array)
            {
                for m in mimes {
                    if let Some(s) = m.as_str() {
                        push_mime(s);
                    }
                }
            }
            if let Some(utis) = dict_get(doc, "LSItemContentTypes").and_then(PlistValue::as_array) {
                for u in utis {
                    if let Some(s) = u.as_str().and_then(uti_to_mime) {
                        push_mime(s);
                    }
                }
            }
            if let Some(exts) =
                dict_get(doc, "CFBundleTypeExtensions").and_then(PlistValue::as_array)
            {
                for e in exts {
                    if let Some(s) = e.as_str().and_then(extension_to_mime) {
                        push_mime(s);
                    }
                }
            }
        }
    }

    if let Some(url_types) = dict_get(dict, "CFBundleURLTypes").and_then(PlistValue::as_array) {
        for entry in url_types {
            let Some(url_dict) = entry.as_dict() else {
                continue;
            };
            if is_role_none(url_dict) {
                continue;
            }
            match dict_get(url_dict, "CFBundleURLSchemes") {
                Some(PlistValue::Array(schemes)) => {
                    for s in schemes {
                        if let Some(scheme) = s.as_str().and_then(sanitize_url_scheme) {
                            push_mime(&format!("x-scheme-handler/{scheme}"));
                        }
                    }
                }
                Some(PlistValue::String(s)) => {
                    if let Some(scheme) = sanitize_url_scheme(s) {
                        push_mime(&format!("x-scheme-handler/{scheme}"));
                    }
                }
                _ => {}
            }
        }
    }

    out
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|existing| existing == item) {
        list.push(item.to_string());
    }
}

/// Enrich a macOS app's freedesktop `Categories=` and `MimeType=` metadata:
/// 1. Built-in scheme/MIME/category enrichment for standard macOS system apps
///    whose modern `Info.plist` delegates schemes to LaunchServices/extensions.
/// 2. Category inference from advertised MIME types & URL scheme handlers so
///    KDE System Settings and GNOME Settings Default Applications pickers list
///    every matching macOS app (Mail, FaceTime, Messages, Safari, Calendar,
///    Contacts, Maps, Thunderbird, Firefox, Chrome, etc.).
fn enrich_app_metadata(
    bundle_id: &str,
    categories: &mut Vec<String>,
    mime_types: &mut Vec<String>,
) {
    let bid_lower = bundle_id.trim().to_ascii_lowercase();
    let (builtin_mimes, builtin_cats): (&[&str], &[&str]) = match bid_lower.as_str() {
        "com.apple.mail" => (
            &["x-scheme-handler/mailto", "message/rfc822"],
            &["Network", "Email"],
        ),
        "com.apple.facetime" | "com.apple.phone" => (
            &[
                "x-scheme-handler/tel",
                "x-scheme-handler/callto",
                "x-scheme-handler/facetime",
                "x-scheme-handler/facetime-audio",
            ],
            &["Network", "Telephony"],
        ),
        "com.apple.mobilesms" => (
            &[
                "x-scheme-handler/sms",
                "x-scheme-handler/smsto",
                "x-scheme-handler/imessage",
            ],
            &["Network", "InstantMessaging"],
        ),
        "com.apple.safari" => (
            &[
                "x-scheme-handler/http",
                "x-scheme-handler/https",
                "text/html",
                "application/xhtml+xml",
            ],
            &["Network", "WebBrowser"],
        ),
        "com.apple.ical" => (
            &["x-scheme-handler/webcal", "text/calendar"],
            &["Office", "Calendar"],
        ),
        "com.apple.addressbook" => (
            &["text/vcard", "text/x-vcard"],
            &["Office", "ContactManagement"],
        ),
        "com.apple.maps" => (
            &["x-scheme-handler/geo", "x-scheme-handler/maps"],
            &["Utility", "Maps"],
        ),
        "com.apple.preview" => (
            &[
                "application/pdf",
                "image/png",
                "image/jpeg",
                "image/webp",
                "image/gif",
                "image/tiff",
            ],
            &["Graphics", "Viewer"],
        ),
        "com.apple.quicktimeplayerx" => (
            &[
                "video/mp4",
                "video/quicktime",
                "audio/mpeg",
                "audio/mp4",
                "audio/wav",
            ],
            &["AudioVideo", "Player"],
        ),
        "com.apple.music" => (
            &["audio/mpeg", "audio/mp4", "audio/flac", "audio/wav"],
            &["AudioVideo", "Audio", "Player"],
        ),
        _ => (&[], &[]),
    };

    for m in builtin_mimes {
        push_unique(mime_types, m);
    }
    for c in builtin_cats {
        push_unique(categories, c);
    }

    let has_mime = |needle: &str| mime_types.iter().any(|m| m.eq_ignore_ascii_case(needle));

    if has_mime("x-scheme-handler/mailto") || has_mime("message/rfc822") {
        push_unique(categories, "Network");
        push_unique(categories, "Email");
    }
    if has_mime("x-scheme-handler/tel")
        || has_mime("x-scheme-handler/callto")
        || has_mime("x-scheme-handler/sip")
    {
        push_unique(categories, "Network");
        push_unique(categories, "Telephony");
    }
    if has_mime("x-scheme-handler/sms") || has_mime("x-scheme-handler/smsto") {
        push_unique(categories, "Network");
        push_unique(categories, "InstantMessaging");
    }
    if has_mime("x-scheme-handler/http") && has_mime("x-scheme-handler/https") {
        push_unique(categories, "Network");
        push_unique(categories, "WebBrowser");
    }
    if has_mime("text/calendar") || has_mime("x-scheme-handler/webcal") {
        push_unique(categories, "Office");
        push_unique(categories, "Calendar");
    }
    if has_mime("text/vcard") || has_mime("text/x-vcard") {
        push_unique(categories, "Office");
        push_unique(categories, "ContactManagement");
    }
    if has_mime("x-scheme-handler/geo") {
        push_unique(categories, "Utility");
        push_unique(categories, "Maps");
    }
}

fn effective_app_metadata(app: &MacAppInfo) -> (Vec<String>, Vec<String>) {
    let mut categories = app.categories.clone();
    let mut mime_types = app.mime_types.clone();
    enrich_app_metadata(&app.bundle_id, &mut categories, &mut mime_types);
    (categories, mime_types)
}

// ---------------------------------------------------------------------------
// Apple binary plist (`bplist00`) pure-Rust parser
// ---------------------------------------------------------------------------

fn read_be_u64(slice: &[u8]) -> Result<u64, String> {
    if slice.is_empty() || slice.len() > 8 {
        return Err(format!("invalid big-endian integer width: {}", slice.len()));
    }
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

struct BplistParser<'a> {
    bytes: &'a [u8],
    offset_int_size: usize,
    object_ref_size: usize,
    num_objects: u64,
    offset_table_offset: usize,
}

impl<'a> BplistParser<'a> {
    fn parse(bytes: &'a [u8]) -> Result<PlistValue, String> {
        if bytes.len() < 40 {
            return Err("bplist truncated: smaller than header + trailer".into());
        }
        if &bytes[..6] != b"bplist" {
            return Err("invalid bplist magic".into());
        }
        let trailer = &bytes[bytes.len() - 32..];
        let offset_int_size = trailer[6] as usize;
        let object_ref_size = trailer[7] as usize;
        if !matches!(offset_int_size, 1 | 2 | 4 | 8) {
            return Err(format!("invalid bplist offset_int_size: {offset_int_size}"));
        }
        if !matches!(object_ref_size, 1 | 2 | 4 | 8) {
            return Err(format!("invalid bplist object_ref_size: {object_ref_size}"));
        }
        let num_objects = u64::from_be_bytes(
            trailer[8..16]
                .try_into()
                .map_err(|_| "invalid bplist field width")?,
        );
        let top_object = u64::from_be_bytes(
            trailer[16..24]
                .try_into()
                .map_err(|_| "invalid bplist field width")?,
        );
        let offset_table_offset_u64 = u64::from_be_bytes(
            trailer[24..32]
                .try_into()
                .map_err(|_| "invalid bplist field width")?,
        );

        if num_objects == 0 || num_objects > MAX_BPLIST_OBJECTS {
            return Err(format!("invalid bplist num_objects: {num_objects}"));
        }
        if top_object >= num_objects {
            return Err("bplist top_object out of range".into());
        }
        let offset_table_offset = usize::try_from(offset_table_offset_u64)
            .map_err(|_| "bplist offset_table_offset overflow".to_string())?;
        let table_bytes = usize::try_from(num_objects)
            .ok()
            .and_then(|n| n.checked_mul(offset_int_size))
            .ok_or_else(|| "bplist offset table size overflow".to_string())?;
        let table_end = offset_table_offset
            .checked_add(table_bytes)
            .ok_or_else(|| "bplist offset table end overflow".to_string())?;
        if offset_table_offset < 8 || table_end > bytes.len() - 32 {
            return Err("bplist offset table out of bounds".into());
        }

        let parser = Self {
            bytes,
            offset_int_size,
            object_ref_size,
            num_objects,
            offset_table_offset,
        };
        parser.parse_object(top_object, 0)
    }

    fn object_offset(&self, obj_idx: u64) -> Result<usize, String> {
        if obj_idx >= self.num_objects {
            return Err(format!("bplist object ref {obj_idx} out of range"));
        }
        let entry_pos = self
            .offset_table_offset
            .checked_add((obj_idx as usize) * self.offset_int_size)
            .ok_or_else(|| "bplist offset entry overflow".to_string())?;
        let slice = self
            .bytes
            .get(entry_pos..entry_pos + self.offset_int_size)
            .ok_or_else(|| "bplist offset entry out of bounds".to_string())?;
        let off = read_be_u64(slice)? as usize;
        if off < 8 || off >= self.offset_table_offset {
            return Err(format!("bplist object offset {off} out of bounds"));
        }
        Ok(off)
    }

    fn read_length(&self, pos: &mut usize, info: u8) -> Result<usize, String> {
        if info < 0x0f {
            return Ok(info as usize);
        }
        let marker = *self
            .bytes
            .get(*pos)
            .ok_or_else(|| "bplist truncated length marker".to_string())?;
        *pos += 1;
        if (marker >> 4) != 0x01 {
            return Err(format!(
                "bplist expected int marker for length, got 0x{marker:02x}"
            ));
        }
        let exp = (marker & 0x0f) as u32;
        if exp > 4 {
            return Err(format!("bplist length int too wide: 2^{exp} bytes"));
        }
        let width = 1usize << exp;
        let slice = self
            .bytes
            .get(*pos..*pos + width)
            .ok_or_else(|| "bplist truncated length integer".to_string())?;
        *pos += width;
        let val = if width == 16 {
            if slice[..8].iter().any(|&b| b != 0) {
                return Err("bplist 128-bit length overflow".into());
            }
            read_be_u64(&slice[8..16])?
        } else {
            read_be_u64(slice)?
        };
        usize::try_from(val).map_err(|_| "bplist length exceeds usize".to_string())
    }

    fn read_ref(&self, pos: &mut usize) -> Result<u64, String> {
        let end = pos
            .checked_add(self.object_ref_size)
            .ok_or_else(|| "bplist ref position overflow".to_string())?;
        if end > self.offset_table_offset {
            return Err("bplist object ref out of bounds".into());
        }
        let slice = self
            .bytes
            .get(*pos..end)
            .ok_or_else(|| "bplist truncated object ref".to_string())?;
        *pos = end;
        read_be_u64(slice)
    }

    fn parse_object(&self, obj_idx: u64, depth: usize) -> Result<PlistValue, String> {
        if depth > MAX_PLIST_DEPTH {
            return Err("bplist exceeded maximum nesting depth".into());
        }
        let mut pos = self.object_offset(obj_idx)?;
        let marker = *self
            .bytes
            .get(pos)
            .ok_or_else(|| "bplist truncated object marker".to_string())?;
        pos += 1;
        let kind = marker >> 4;
        let info = marker & 0x0f;

        match kind {
            0x0 => match info {
                0x08 => Ok(PlistValue::Bool(false)),
                0x09 => Ok(PlistValue::Bool(true)),
                0x00 | 0x0f => Ok(PlistValue::Other),
                _ => Err(format!("unknown bplist primitive 0x{marker:02x}")),
            },
            0x1 => {
                if info > 4 {
                    return Err(format!("bplist int too wide: 2^{info}"));
                }
                let width = 1usize << info;
                let end = pos
                    .checked_add(width)
                    .ok_or_else(|| "bplist int end overflow".to_string())?;
                if end > self.offset_table_offset {
                    return Err("bplist int out of bounds".into());
                }
                let slice = &self.bytes[pos..end];
                let v = match width {
                    1 | 2 | 4 => read_be_u64(slice)? as i64,
                    8 => i64::from_be_bytes(
                        slice.try_into().map_err(|_| "invalid bplist field width")?,
                    ),
                    16 => i128::from_be_bytes(
                        slice.try_into().map_err(|_| "invalid bplist field width")?,
                    ) as i64,
                    _ => return Err("invalid bplist integer width".into()),
                };
                Ok(PlistValue::Int(v))
            }
            0x2 | 0x3 | 0x4 | 0x8 => Ok(PlistValue::Other),
            0x5 => {
                let len = self.read_length(&mut pos, info)?;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| "bplist ascii string overflow".to_string())?;
                if end > self.offset_table_offset {
                    return Err("bplist ascii string out of bounds".into());
                }
                Ok(PlistValue::String(
                    String::from_utf8_lossy(&self.bytes[pos..end]).into_owned(),
                ))
            }
            0x6 => {
                let count = self.read_length(&mut pos, info)?;
                let byte_len = count
                    .checked_mul(2)
                    .ok_or_else(|| "bplist utf16 string byte length overflow".to_string())?;
                let end = pos
                    .checked_add(byte_len)
                    .ok_or_else(|| "bplist utf16 string end overflow".to_string())?;
                if end > self.offset_table_offset {
                    return Err("bplist utf16 string out of bounds".into());
                }
                let mut units = Vec::with_capacity(count);
                for chunk in self.bytes[pos..end].chunks_exact(2) {
                    units.push(u16::from_be_bytes([chunk[0], chunk[1]]));
                }
                Ok(PlistValue::String(String::from_utf16_lossy(&units)))
            }
            0xA | 0xC => {
                let count = self.read_length(&mut pos, info)?;
                let refs_bytes = count
                    .checked_mul(self.object_ref_size)
                    .ok_or_else(|| "bplist array size overflow".to_string())?;
                if pos.checked_add(refs_bytes).is_none_or(|e| e > self.offset_table_offset) {
                    return Err("bplist array refs out of bounds".into());
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let r = self.read_ref(&mut pos)?;
                    items.push(self.parse_object(r, depth + 1)?);
                }
                Ok(PlistValue::Array(items))
            }
            0xD => {
                let count = self.read_length(&mut pos, info)?;
                let refs_bytes = count
                    .checked_mul(2)
                    .and_then(|c| c.checked_mul(self.object_ref_size))
                    .ok_or_else(|| "bplist dict size overflow".to_string())?;
                if pos.checked_add(refs_bytes).is_none_or(|e| e > self.offset_table_offset) {
                    return Err("bplist dict refs out of bounds".into());
                }
                let mut key_refs = Vec::with_capacity(count);
                for _ in 0..count {
                    key_refs.push(self.read_ref(&mut pos)?);
                }
                let mut val_refs = Vec::with_capacity(count);
                for _ in 0..count {
                    val_refs.push(self.read_ref(&mut pos)?);
                }
                let mut entries = Vec::with_capacity(count);
                for (kr, vr) in key_refs.into_iter().zip(val_refs) {
                    let k = self.parse_object(kr, depth + 1)?;
                    let v = self.parse_object(vr, depth + 1)?;
                    if let PlistValue::String(ks) = k {
                        entries.push((ks, v));
                    }
                }
                Ok(PlistValue::Dict(entries))
            }
            _ => Err(format!("unsupported bplist object marker 0x{marker:02x}")),
        }
    }
}

fn parse_bplist(bytes: &[u8]) -> Result<PlistValue, String> {
    BplistParser::parse(bytes)
}

// ---------------------------------------------------------------------------
// XML plist pure-Rust parser
// ---------------------------------------------------------------------------

struct XmlParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlParser<'a> {
    fn new(src: &'a str) -> Self {
        let trimmed = src.strip_prefix('\u{feff}').unwrap_or(src);
        Self {
            src: trimmed,
            pos: 0,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws_and_prolog(&mut self) {
        loop {
            let trimmed = self.rest().trim_start();
            self.pos = self.src.len() - trimmed.len();
            let r = self.rest();
            if r.starts_with("<!--") {
                if let Some(end) = r.find("-->") {
                    self.pos += end + 3;
                    continue;
                }
                self.pos = self.src.len();
                return;
            }
            if r.starts_with("<?") {
                if let Some(end) = r.find("?>") {
                    self.pos += end + 2;
                    continue;
                }
                self.pos = self.src.len();
                return;
            }
            if r.starts_with("<!") {
                if let Some(end) = r.find('>') {
                    self.pos += end + 1;
                    continue;
                }
                self.pos = self.src.len();
                return;
            }
            break;
        }
    }

    /// Parse an opening or self-closing tag at current position.
    /// Returns `(tag_name, is_self_closing)`.
    fn read_open_tag(&mut self) -> Result<(String, bool), String> {
        self.skip_ws_and_prolog();
        if !self.rest().starts_with('<') || self.rest().starts_with("</") {
            return Err("XML plist: expected opening tag".into());
        }
        let close = self
            .rest()
            .find('>')
            .ok_or_else(|| "XML plist: unterminated tag".to_string())?;
        let inner = &self.rest()[1..close];
        self.pos += close + 1;

        let trimmed = inner.trim();
        let (body, self_closing) = match trimmed.strip_suffix('/') {
            Some(b) => (b.trim(), true),
            None => (trimmed, false),
        };
        let name = body
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        if name.is_empty() {
            return Err("XML plist: empty tag name".into());
        }
        Ok((name.to_string(), self_closing))
    }

    fn peek_close_tag(&mut self, expected: &str) -> bool {
        self.skip_ws_and_prolog();
        let r = self.rest();
        if let Some(after) = r.strip_prefix("</")
            && let Some(gt) = after.find('>')
        {
            return after[..gt].trim() == expected;
        }
        false
    }

    fn consume_close_tag(&mut self, expected: &str) -> Result<(), String> {
        self.skip_ws_and_prolog();
        let r = self.rest();
        let Some(after) = r.strip_prefix("</") else {
            return Err(format!("XML plist: expected </{expected}>"));
        };
        let Some(gt) = after.find('>') else {
            return Err(format!("XML plist: unterminated </{expected}>"));
        };
        let name = after[..gt].trim();
        if name != expected {
            return Err(format!(
                "XML plist: mismatched closing tag </{name}>, expected </{expected}>"
            ));
        }
        self.pos += 2 + gt + 1;
        Ok(())
    }

    fn read_text_until_close(&mut self, tag: &str) -> Result<String, String> {
        let mut raw = String::new();
        loop {
            let r = self.rest();
            let Some(lt) = r.find('<') else {
                return Err(format!("XML plist: missing </{tag}>"));
            };
            raw.push_str(&r[..lt]);
            self.pos += lt;
            if self.rest().starts_with("<!--") {
                let end = self
                    .rest()
                    .find("-->")
                    .ok_or_else(|| "XML plist: unterminated comment".to_string())?;
                self.pos += end + 3;
                continue;
            }
            if self.rest().starts_with("<![CDATA[") {
                let after = &self.rest()[9..];
                let end = after
                    .find("]]>")
                    .ok_or_else(|| "XML plist: unterminated CDATA".to_string())?;
                raw.push_str(&after[..end]);
                self.pos += 9 + end + 3;
                continue;
            }
            self.consume_close_tag(tag)?;
            break;
        }
        Ok(decode_xml_entities(&raw))
    }

    fn parse_value(&mut self, depth: usize) -> Result<PlistValue, String> {
        if depth > MAX_PLIST_DEPTH {
            return Err("XML plist: exceeded maximum nesting depth".into());
        }
        let (tag, self_closing) = self.read_open_tag()?;
        match tag.as_str() {
            "true" => {
                if !self_closing {
                    let _ = self.read_text_until_close("true")?;
                }
                Ok(PlistValue::Bool(true))
            }
            "false" => {
                if !self_closing {
                    let _ = self.read_text_until_close("false")?;
                }
                Ok(PlistValue::Bool(false))
            }
            "string" => {
                if self_closing {
                    Ok(PlistValue::String(String::new()))
                } else {
                    Ok(PlistValue::String(self.read_text_until_close("string")?))
                }
            }
            "integer" => {
                if self_closing {
                    Ok(PlistValue::Int(0))
                } else {
                    let txt = self.read_text_until_close("integer")?;
                    let v = txt
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| format!("XML plist: invalid integer '{txt}'"))?;
                    Ok(PlistValue::Int(v))
                }
            }
            "real" | "date" | "data" => {
                if !self_closing {
                    let _ = self.read_text_until_close(&tag)?;
                }
                Ok(PlistValue::Other)
            }
            "array" => {
                if self_closing {
                    return Ok(PlistValue::Array(Vec::new()));
                }
                let mut items = Vec::new();
                while !self.peek_close_tag("array") {
                    items.push(self.parse_value(depth + 1)?);
                }
                self.consume_close_tag("array")?;
                Ok(PlistValue::Array(items))
            }
            "dict" => {
                if self_closing {
                    return Ok(PlistValue::Dict(Vec::new()));
                }
                let mut entries = Vec::new();
                while !self.peek_close_tag("dict") {
                    let (ktag, kself) = self.read_open_tag()?;
                    if ktag != "key" {
                        return Err(format!("XML plist: expected <key>, found <{ktag}>"));
                    }
                    let key = if kself {
                        String::new()
                    } else {
                        self.read_text_until_close("key")?
                    };
                    let val = self.parse_value(depth + 1)?;
                    entries.push((key, val));
                }
                self.consume_close_tag("dict")?;
                Ok(PlistValue::Dict(entries))
            }
            other => {
                if !self_closing {
                    let _ = self.read_text_until_close(other)?;
                }
                Ok(PlistValue::Other)
            }
        }
    }
}

fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let entity = &after[..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                s if s.starts_with("#x") || s.starts_with("#X") => {
                    u32::from_str_radix(&s[2..], 16).ok().and_then(char::from_u32)
                }
                s if s.starts_with('#') => s[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn parse_xml_plist(src: &str) -> Result<PlistValue, String> {
    let mut p = XmlParser::new(src);
    p.skip_ws_and_prolog();
    let (tag, self_closing) = p.read_open_tag()?;
    if tag == "plist" {
        if self_closing {
            return Err("XML plist: empty <plist/> element".into());
        }
        let val = p.parse_value(0)?;
        p.consume_close_tag("plist")?;
        Ok(val)
    } else if tag == "dict" {
        // Re-parse directly from start if caller supplied a bare <dict>...</dict>.
        let mut p2 = XmlParser::new(src);
        p2.parse_value(0)
    } else {
        Err(format!("XML plist: unexpected root tag <{tag}>"))
    }
}

// ---------------------------------------------------------------------------
// ICNS PNG extraction
// ---------------------------------------------------------------------------

fn icns_chunk_priority(tag: &[u8]) -> u32 {
    match tag {
        b"ic10" => 10240, // 1024x1024 (512@2x)
        b"ic09" => 5120,  // 512x512
        b"ic14" => 5110,  // 512x512 (256@2x)
        b"ic08" => 2560,  // 256x256
        b"ic13" => 2550,  // 256x256 (128@2x)
        b"ic07" => 1280,  // 128x128
        b"ic12" => 640,   // 64x64 (32@2x)
        b"ic11" => 320,   // 32x32 (16@2x)
        b"icp6" => 64,
        b"icp5" => 32,
        b"icp4" => 16,
        _ => 1,
    }
}

/// Extract the largest embedded PNG image from an Apple `.icns` container.
///
/// Verifies both the `icns` container header and the `\x89PNG\r\n\x1a\n` magic
/// on each candidate chunk so JPEG2000 or legacy RLE icon chunks are skipped.
pub fn extract_icns_png(icns_bytes: &[u8]) -> Option<Vec<u8>> {
    if icns_bytes.len() < 8 || &icns_bytes[..4] != b"icns" {
        return None;
    }
    let declared_len = u32::from_be_bytes(icns_bytes[4..8].try_into().ok()?) as usize;
    let end = icns_bytes.len().min(declared_len);

    let mut pos = 8usize;
    let mut best: Option<(u32, &[u8])> = None;

    while pos + 8 <= end {
        let tag = &icns_bytes[pos..pos + 4];
        let chunk_len = u32::from_be_bytes(icns_bytes[pos + 4..pos + 8].try_into().ok()?) as usize;
        if chunk_len < 8 {
            break;
        }
        let Some(chunk_end) = pos.checked_add(chunk_len) else {
            break;
        };
        if chunk_end > end {
            break;
        }
        let data = &icns_bytes[pos + 8..chunk_end];
        pos = chunk_end;

        if data.len() < PNG_MAGIC.len() || &data[..PNG_MAGIC.len()] != PNG_MAGIC {
            continue;
        }
        let prio = icns_chunk_priority(tag);
        let replace = match best {
            None => true,
            Some((best_prio, best_data)) => {
                prio > best_prio || (prio == best_prio && data.len() > best_data.len())
            }
        };
        if replace {
            best = Some((prio, data));
        }
    }

    best.map(|(_, data)| data.to_vec())
}

fn find_app_icon_path(app: &MacAppInfo) -> Option<PathBuf> {
    if app.app_path.as_os_str().is_empty() {
        return None;
    }
    let resources = app.app_path.join("Contents").join("Resources");
    if !resources.is_dir() {
        return None;
    }
    let mut candidates = Vec::new();
    if let Some(ref icon_name) = app.icon_file {
        let p = resources.join(icon_name);
        candidates.push(p);
        if !icon_name.ends_with(".icns") {
            candidates.push(resources.join(format!("{icon_name}.icns")));
        }
        if !icon_name.ends_with(".png") {
            candidates.push(resources.join(format!("{icon_name}.png")));
        }
    }
    candidates.push(resources.join("AppIcon.icns"));
    candidates.into_iter().find(|p| p.is_file())
}

/// Extract a PNG icon for `app` from its bundle `Contents/Resources`.
///
/// Uses [`extract_icns_png`] directly on `.icns` files (or reads `.png` files
/// directly). On macOS, falls back to `/usr/bin/sips -s format png` when an
/// `.icns` contains only non-PNG chunks (e.g. JPEG2000/RLE).
pub fn extract_app_icon_png(app: &MacAppInfo) -> Option<Vec<u8>> {
    let icon_path = find_app_icon_path(app)?;
    let bytes = fs::read(&icon_path).ok()?;
    if bytes.starts_with(PNG_MAGIC) {
        return Some(bytes);
    }
    if let Some(png) = extract_icns_png(&bytes) {
        return Some(png);
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(png) = sips_convert_to_png(&icon_path) {
            return Some(png);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn sips_convert_to_png(src_path: &Path) -> Option<Vec<u8>> {
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let sips = Path::new("/usr/bin/sips");
    if !sips.is_file() {
        return None;
    }
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!(
        "wc-hl-icns-{}-{n}.png",
        std::process::id()
    ));
    let status = Command::new(sips)
        .args(["-s", "format", "png", "-Z", "256"])
        .arg(src_path)
        .arg("--out")
        .arg(&tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    let result = if status.success() {
        fs::read(&tmp)
            .ok()
            .filter(|b| b.starts_with(PNG_MAGIC))
    } else {
        None
    };
    let _ = fs::remove_file(&tmp);
    result
}

// ---------------------------------------------------------------------------
// App bundle directory scanning
// ---------------------------------------------------------------------------

const CRYPTEX_APPS: &str = "/System/Cryptexes/App/System/Applications";

fn sync_safari_entries(
    dir: &Path,
    apps: &[MacAppInfo],
    launcher: &str,
    icons: &BTreeSet<String>,
) -> io::Result<usize> {
    let path = apps
        .iter()
        .find(|app| app.bundle_id == "com.apple.Safari")
        .map(|app| app.app_path.clone())
        .unwrap_or_else(|| Path::new(CRYPTEX_APPS).join("Safari.app"));
    let icon = if icons.contains("macos-com.apple.Safari.png") {
        "macos-com.apple.Safari"
    } else {
        "web-browser"
    };
    let launcher = format_exec_bin(launcher);
    let mut written = 0;
    for (mode, name, comment, id, target) in [
        (
            "passthrough",
            "Safari (macOS Pass-Through)",
            "Native macOS Safari managed by Waycompose with 4K FairPlay DRM pass-through",
            "com.apple.Safari",
            quote_desktop_exec_arg(&path.to_string_lossy()),
        ),
        (
            "webkit",
            "Safari WebKit (Embedded)",
            "Embedded macOS WKWebView browser inside a native Wayland window",
            "org.waycompose.safari-webkit",
            "waycompose://webkit".to_owned(),
        ),
    ] {
        let entry = format!(
            "[Desktop Entry]\nType=Application\nName={name}\nComment={comment}\n\
            Exec={launcher} --bundle-id {id} --app-path {target} --mode {mode} -- %u\n\
            Icon={icon}\nStartupWMClass=macos-{id}\nTerminal=false\nCategories=Network;WebBrowser;\n\
            MimeType=text/html;application/xhtml+xml;x-scheme-handler/http;x-scheme-handler/https;\n"
        );
        let file = dir.join(format!("waycompose-safari-{mode}.desktop"));
        written += usize::from(atomic_write_if_changed(&file, entry.as_bytes())?);
    }
    Ok(written)
}

/// Default macOS application search directories in deduplication precedence
/// order (user, local, system, then Cryptex).
pub fn default_macos_app_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(4);
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        dirs.push(PathBuf::from(home).join("Applications"));
    }
    dirs.push(PathBuf::from("/Applications"));
    dirs.push(PathBuf::from("/System/Applications"));
    dirs.push(PathBuf::from(CRYPTEX_APPS));
    dirs
}

fn is_excluded_app_dir(path: &Path) -> bool {
    let mut prev_is_applications = false;
    for comp in path.components() {
        let Some(name) = comp.as_os_str().to_str() else {
            prev_is_applications = false;
            continue;
        };
        if name.eq_ignore_ascii_case("Waycompose Apps") {
            return true;
        }
        if prev_is_applications && name.eq_ignore_ascii_case("Linux") {
            return true;
        }
        prev_is_applications = name.eq_ignore_ascii_case("Applications");
    }
    false
}

fn is_excluded_bundle_name(name: &str) -> bool {
    let stem = name
        .strip_suffix(".app")
        .or_else(|| name.strip_suffix(".APP"))
        .unwrap_or(name);
    stem.eq_ignore_ascii_case("Waycompose")
        || stem.eq_ignore_ascii_case("wc-ui-agent")
        || stem.eq_ignore_ascii_case("wc-hl-face")
        || stem.eq_ignore_ascii_case("wc-hl-face-shim")
}

fn is_excluded_bundle_path(path: &Path) -> bool {
    if is_excluded_app_dir(path) {
        return true;
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && is_excluded_bundle_name(name)
    {
        return true;
    }
    false
}

/// Returns `true` when `app` is a Waycompose-generated or internal helper
/// bundle that must never be mirrored back into Linux XDG `.desktop` entries
/// (preventing Linux -> macOS `.app` -> Linux `.desktop` mirror loops).
pub fn is_excluded_macos_app(app: &MacAppInfo) -> bool {
    if !app.app_path.as_os_str().is_empty() && is_excluded_bundle_path(&app.app_path) {
        return true;
    }
    let bid = app.bundle_id.trim().to_ascii_lowercase();
    if bid == "org.waycompose"
        || bid.starts_with("org.waycompose.")
        || bid == "com.waycompose"
        || bid.starts_with("com.waycompose.")
    {
        return true;
    }
    if let Some(exec) = app.executable.as_deref() {
        let base = Path::new(exec)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(exec);
        if is_excluded_bundle_name(base) {
            return true;
        }
    }
    false
}

fn is_app_bundle_dir(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some("app") && path.is_dir()
}

fn load_app_bundle(bundle_path: &Path) -> Option<MacAppInfo> {
    if is_excluded_bundle_path(bundle_path) {
        return None;
    }
    let plist_path = bundle_path.join("Contents").join("Info.plist");
    let bytes = fs::read(&plist_path).ok()?;
    let root = if bytes.len() >= 6 && &bytes[..6] == b"bplist" {
        parse_bplist(&bytes).ok()?
    } else {
        let text = std::str::from_utf8(&bytes).ok()?;
        parse_xml_plist(text).ok()?
    };
    if let Some(dict) = root.as_dict()
        && dict_get(dict, "WaycomposeManaged").is_some_and(PlistValue::is_truthy)
    {
        return None;
    }
    let mut info = plist_value_to_app_info(root).ok()?;
    info.app_path = bundle_path.to_path_buf();
    if is_excluded_macos_app(&info) {
        return None;
    }
    Some(info)
}

fn sorted_dir_entries(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    paths
}

/// Scan `dirs` for `.app` bundles up to depth 2 (e.g.
/// `/System/Applications/Utilities/*.app` and `/Applications/Nix Apps/*.app`),
/// never recursing inside `.app/` bundles.
///
/// Deduplicates by `bundle_id`, keeping the first occurrence in `dirs` order
/// (so `~/Applications` takes precedence over `/Applications`, which takes
/// precedence over `/System/Applications`).
pub fn scan_app_dirs(dirs: &[PathBuf]) -> Vec<MacAppInfo> {
    let mut apps = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for root in dirs {
        if !root.is_dir() {
            continue;
        }
        // Depth 1
        for entry in sorted_dir_entries(root) {
            if is_app_bundle_dir(&entry) {
                if let Some(info) = load_app_bundle(&entry)
                    && seen_ids.insert(info.bundle_id.clone())
                {
                    apps.push(info);
                }
                continue;
            }
            // Depth 2 (only into non-.app, non-excluded subdirectories)
            if entry.is_dir() && !is_excluded_app_dir(&entry) {
                for sub in sorted_dir_entries(&entry) {
                    if is_app_bundle_dir(&sub)
                        && let Some(info) = load_app_bundle(&sub)
                        && seen_ids.insert(info.bundle_id.clone())
                    {
                        apps.push(info);
                    }
                }
            }
        }
    }

    apps
}

// ---------------------------------------------------------------------------
// Freedesktop XDG `.desktop` generation & synchronization
// ---------------------------------------------------------------------------

/// Sanitize a macOS bundle identifier into a safe filename component for
/// `macos-<id>.desktop` and `macos-<id>.png`.
pub fn sanitize_bundle_id(bundle_id: &str) -> String {
    let mut out = String::with_capacity(bundle_id.len());
    for ch in bundle_id.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_start_matches('.');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Escape a freedesktop `.desktop` `string` value per the Desktop Entry
/// Specification.
pub fn escape_desktop_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, ch) in input.chars().enumerate() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ' ' if idx == 0 => out.push_str("\\s"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {}
            c => out.push(c),
        }
    }
    out
}

/// Quote and escape a single argument for a `.desktop` `Exec=` line per the
/// freedesktop Desktop Entry Specification (handles both string-level escaping
/// and Exec double-quote escaping, plus `%%` for literal `%`).
pub fn quote_desktop_exec_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str("\\\\\\\\"),
            '"' => out.push_str("\\\\\""),
            '$' => out.push_str("\\\\$"),
            '`' => out.push_str("\\\\`"),
            '%' => out.push_str("%%"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_exec_bin(launcher_bin: &str) -> String {
    let needs_quoting = launcher_bin.is_empty()
        || launcher_bin.chars().any(|c| {
            c.is_ascii_whitespace()
                || matches!(
                    c,
                    '"' | '\''
                        | '\\'
                        | '>'
                        | '<'
                        | '~'
                        | '|'
                        | '&'
                        | ';'
                        | '$'
                        | '*'
                        | '?'
                        | '#'
                        | '('
                        | ')'
                        | '`'
                        | '='
                        | '%'
                )
        });
    if needs_quoting {
        quote_desktop_exec_arg(launcher_bin)
    } else {
        launcher_bin.to_string()
    }
}

/// Format a `.desktop` file for `app`.
pub fn format_desktop_entry(app: &MacAppInfo, launcher_bin: &str, icon_name: &str) -> String {
    let display = app.display_name.as_deref().unwrap_or(&app.name);
    let app_path_str = app.app_path.to_string_lossy();

    let mut out = String::with_capacity(512);
    out.push_str("[Desktop Entry]\n");
    out.push_str("Type=Application\n");
    out.push_str("Version=1.5\n");
    let _ = writeln!(out, "Name={}", escape_desktop_string(display));
    let _ = writeln!(
        out,
        "Comment=macOS application ({})",
        escape_desktop_string(&app.bundle_id)
    );
    let _ = writeln!(
        out,
        "Exec={} --bundle-id {} --app-path {} -- %U",
        format_exec_bin(launcher_bin),
        quote_desktop_exec_arg(&app.bundle_id),
        quote_desktop_exec_arg(&app_path_str),
    );
    let _ = writeln!(out, "Icon={}", escape_desktop_string(icon_name));
    let wm_class = format!("macos-{}", sanitize_bundle_id(&app.bundle_id));
    let _ = writeln!(
        out,
        "StartupWMClass={}",
        escape_desktop_string(&wm_class)
    );
    out.push_str("Terminal=false\n");

    let (categories, mime_types) = effective_app_metadata(app);

    let mut cats = String::new();
    for c in &categories {
        let escaped = escape_desktop_string(c);
        if !escaped.is_empty() {
            cats.push_str(&escaped);
            cats.push(';');
        }
    }
    cats.push_str("X-MacOS;");
    let _ = writeln!(out, "Categories={cats}");

    if !mime_types.is_empty() {
        let mut mimes = String::new();
        for m in &mime_types {
            let escaped = escape_desktop_string(m);
            if !escaped.is_empty() {
                mimes.push_str(&escaped);
                mimes.push(';');
            }
        }
        if !mimes.is_empty() {
            let _ = writeln!(out, "MimeType={mimes}");
        }
    }

    if app.no_display {
        out.push_str("NoDisplay=true\n");
    }

    out.push_str("X-Waycompose-MacOS-App=true\n");
    let _ = writeln!(
        out,
        "X-Waycompose-Bundle-Id={}",
        escape_desktop_string(&app.bundle_id)
    );
    out
}

fn atomic_write_if_changed(path: &Path, content: &[u8]) -> io::Result<bool> {
    if let Ok(existing) = fs::read(path)
        && existing == content
    {
        return Ok(false);
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("desktop");
    let tmp_name = format!(".{file_name}.tmp.{}", std::process::id());
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, content)?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(true)
}

/// Synchronize XDG `.desktop` entries and extracted PNG icons for `apps` into
/// `xdg_data_dir`, plus non-destructive default `mimeapps.list` seeding in both
/// `<xdg_data_dir>/applications/mimeapps.list` and the paired XDG config dir
/// (`$XDG_CONFIG_HOME/mimeapps.list`, defaulting to `$HOME/.config/mimeapps.list`).
/// - `<xdg_data_dir>/applications/macos-<sanitized_bundle_id>.desktop`
/// - `<xdg_data_dir>/icons/hicolor/256x256/apps/macos-<sanitized_bundle_id>.png`
///
/// Removes stale `macos-*.desktop` and `macos-*.png` files that are no longer
/// present in `apps`, leaving non-`macos-*` files untouched.
pub fn sync_desktop_entries(
    apps: &[MacAppInfo],
    xdg_data_dir: &Path,
    launcher_bin: &str,
) -> io::Result<SyncStats> {
    let config_dir = resolve_xdg_config_dir(xdg_data_dir);
    sync_desktop_entries_with_config(apps, xdg_data_dir, config_dir.as_deref(), launcher_bin)
}

/// Like [`sync_desktop_entries`], with an explicit optional `xdg_config_dir`
/// for writing non-destructive default scheme handlers into
/// `<xdg_config_dir>/mimeapps.list` alongside `<xdg_data_dir>/applications/mimeapps.list`.
pub fn sync_desktop_entries_with_config(
    apps: &[MacAppInfo],
    xdg_data_dir: &Path,
    xdg_config_dir: Option<&Path>,
    launcher_bin: &str,
) -> io::Result<SyncStats> {
    let apps_dir = xdg_data_dir.join("applications");
    let icons_dir = xdg_data_dir
        .join("icons")
        .join("hicolor")
        .join("256x256")
        .join("apps");
    fs::create_dir_all(&apps_dir)?;
    fs::create_dir_all(&icons_dir)?;

    let filtered_apps: Vec<&MacAppInfo> = apps
        .iter()
        .filter(|app| !is_excluded_macos_app(app))
        .collect();

    let mut stats = SyncStats {
        total_apps: filtered_apps.len(),
        ..SyncStats::default()
    };
    let mut keep_desktops = BTreeSet::new();
    let mut keep_icons = BTreeSet::new();

    for app in &filtered_apps {
        let stem = format!("macos-{}", sanitize_bundle_id(&app.bundle_id));
        let desktop_file = format!("{stem}.desktop");
        let icon_file = format!("{stem}.png");

        let icon_name = if let Some(png) = extract_app_icon_png(app) {
            let icon_path = icons_dir.join(&icon_file);
            if atomic_write_if_changed(&icon_path, &png)? {
                stats.written_icons += 1;
            }
            keep_icons.insert(icon_file);
            stem.as_str()
        } else {
            "application-x-executable"
        };

        let desktop_text = format_desktop_entry(app, launcher_bin, icon_name);
        let desktop_path = apps_dir.join(&desktop_file);
        if atomic_write_if_changed(&desktop_path, desktop_text.as_bytes())? {
            stats.written_desktop += 1;
        }
        keep_desktops.insert(desktop_file);
    }

    stats.written_desktop += sync_safari_entries(&apps_dir, apps, launcher_bin, &keep_icons)?;

    // Remove stale macos-*.desktop files.
    for entry in fs::read_dir(&apps_dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name.starts_with("macos-")
            && name.ends_with(".desktop")
            && !keep_desktops.contains(name)
            && fs::remove_file(entry.path()).is_ok()
        {
            stats.removed_desktop += 1;
        }
    }

    // Remove stale macos-*.png files.
    for entry in fs::read_dir(&icons_dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name.starts_with("macos-")
            && name.ends_with(".png")
            && !keep_icons.contains(name)
            && fs::remove_file(entry.path()).is_ok()
        {
            stats.removed_icons += 1;
        }
    }

    sync_mime_caches(&apps_dir, xdg_config_dir, &filtered_apps, &keep_desktops)?;

    Ok(stats)
}

// ---------------------------------------------------------------------------
// Freedesktop `mimeinfo.cache` & non-destructive default `mimeapps.list`
// ---------------------------------------------------------------------------

const SAFARI_SYNTHETIC_DESKTOPS: &[&str] = &[
    "waycompose-safari-passthrough.desktop",
    "waycompose-safari-webkit.desktop",
];

const SAFARI_SYNTHETIC_MIMES: &[&str] = &[
    "text/html",
    "application/xhtml+xml",
    "x-scheme-handler/http",
    "x-scheme-handler/https",
];

/// URL schemes seeded non-destructively in both `$XDG_CONFIG_HOME/mimeapps.list`
/// (default `$HOME/.config/mimeapps.list`) and `<xdg_data_dir>/applications/mimeapps.list`
/// so links like `mailto:`, `tel:`, `sms:`, `webcal:`, and `geo:` dispatch to the
/// user's macOS handler out of the box without clobbering user overrides.
const DEFAULT_SEEDED_SCHEMES: &[&str] = &[
    "mailto",
    "tel",
    "callto",
    "facetime",
    "facetime-audio",
    "sms",
    "smsto",
    "webcal",
    "geo",
    "maps",
];

const WAYCOMPOSE_MIMEAPPS_HEADER: &str =
    "# Generated by Waycompose (non-destructive macOS default scheme handlers)";

/// Query macOS LaunchServices (`LSCopyDefaultHandlerForURLScheme`) for the
/// bundle identifier of the default handler for `scheme` (e.g. `"mailto"`).
///
/// Returns `None` on non-macOS targets (Linux builds/tests) or when no default
/// handler is registered.
#[cfg(target_os = "macos")]
pub fn macos_default_url_scheme_handler(scheme: &str) -> Option<String> {
    use std::ffi::c_void;
    use wc_macos_abi::cf::CfString;

    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        fn LSCopyDefaultHandlerForURLScheme(scheme: *const c_void) -> *mut c_void;
    }

    let cf_scheme = CfString::new(scheme)?;
    // SAFETY: `cf_scheme` stays alive across the call; LaunchServices returns
    // NULL or a newly retained (+1) CFStringRef adopted by `CfString::from_owned`.
    let raw = unsafe { LSCopyDefaultHandlerForURLScheme(cf_scheme.as_ptr().cast()) };
    // SAFETY: `raw` is either null or a +1 CFStringRef returned by LaunchServices.
    let cf_bid = unsafe { CfString::from_owned(raw) }?;
    cf_bid
        .to_utf8()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Non-macOS stub returning `None` so callers fall back cleanly to installed
/// macOS bundle metadata in Linux unit tests.
#[cfg(not(target_os = "macos"))]
pub fn macos_default_url_scheme_handler(_scheme: &str) -> Option<String> {
    None
}

fn parse_desktop_file_mimes(contents: &str) -> Vec<String> {
    let mut in_desktop_entry = false;
    let mut hidden = false;
    let mut mimes = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_desktop_entry = trimmed == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "Hidden" && val.eq_ignore_ascii_case("true") {
                hidden = true;
            } else if key == "MimeType" {
                for item in val.split(';') {
                    let m = item.trim();
                    if !m.is_empty() && m.contains('/') {
                        mimes.push(m.to_string());
                    }
                }
            }
        }
    }
    if hidden { Vec::new() } else { mimes }
}

/// Format a freedesktop `[MIME Cache]` (`mimeinfo.cache`) payload from `apps`
/// and any extra `.desktop` entries present in `apps_dir`.
pub fn format_mimeinfo_cache(
    apps_dir: &Path,
    apps: &[&MacAppInfo],
) -> String {
    let mut by_mime: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut known_desktops: BTreeSet<String> = BTreeSet::new();

    for app in apps {
        if is_excluded_macos_app(app) {
            continue;
        }
        let desktop_file = format!("macos-{}.desktop", sanitize_bundle_id(&app.bundle_id));
        known_desktops.insert(desktop_file.clone());
        let (_, mime_types) = effective_app_metadata(app);
        for mime in mime_types {
            let trimmed = mime.trim();
            if !trimmed.is_empty() && trimmed.contains('/') {
                by_mime
                    .entry(trimmed.to_string())
                    .or_default()
                    .insert(desktop_file.clone());
            }
        }
    }

    for &desktop_file in SAFARI_SYNTHETIC_DESKTOPS {
        if apps_dir.join(desktop_file).is_file() {
            known_desktops.insert(desktop_file.to_string());
            for &mime in SAFARI_SYNTHETIC_MIMES {
                by_mime
                    .entry(mime.to_string())
                    .or_default()
                    .insert(desktop_file.to_string());
            }
        }
    }

    // Include any non-managed `.desktop` files co-located in `apps_dir`.
    if let Ok(rd) = fs::read_dir(apps_dir) {
        for entry in rd.flatten() {
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if !name.ends_with(".desktop") || known_desktops.contains(name) {
                continue;
            }
            if let Ok(text) = fs::read_to_string(entry.path()) {
                for mime in parse_desktop_file_mimes(&text) {
                    by_mime
                        .entry(mime)
                        .or_default()
                        .insert(name.to_string());
                }
            }
        }
    }

    let mut out = String::from("[MIME Cache]\n");
    for (mime, desktops) in &by_mime {
        let _ = write!(out, "{mime}=");
        for desktop in desktops {
            out.push_str(desktop);
            out.push(';');
        }
        out.push('\n');
    }
    out
}

fn fallback_bundle_ids_for_scheme(scheme: &str) -> &'static [&'static str] {
    match scheme {
        "mailto" => &["com.apple.mail"],
        "tel" | "callto" | "facetime" | "facetime-audio" => {
            &["com.apple.FaceTime", "com.apple.Phone"]
        }
        "sms" | "smsto" => &["com.apple.MobileSMS"],
        "webcal" => &["com.apple.iCal"],
        "geo" | "maps" => &["com.apple.Maps"],
        _ => &[],
    }
}

fn resolve_default_desktop_for_scheme<F>(
    scheme: &str,
    apps: &[&MacAppInfo],
    resolve_bundle: &mut F,
) -> Option<String>
where
    F: FnMut(&str) -> Option<String>,
{
    let visible: Vec<&MacAppInfo> = apps
        .iter()
        .copied()
        .filter(|app| !app.no_display && !is_excluded_macos_app(app))
        .collect();

    // 1. Honor macOS LaunchServices default handler if installed & synced.
    if let Some(default_bid) = resolve_bundle(scheme)
        && let Some(app) = visible
            .iter()
            .find(|app| app.bundle_id.eq_ignore_ascii_case(default_bid.trim()))
    {
        return Some(format!(
            "macos-{}.desktop",
            sanitize_bundle_id(&app.bundle_id)
        ));
    }

    // 2. Fallback to well-known macOS system bundle IDs for this scheme.
    for &known_bid in fallback_bundle_ids_for_scheme(scheme) {
        if let Some(app) = visible
            .iter()
            .find(|app| app.bundle_id.eq_ignore_ascii_case(known_bid))
        {
            return Some(format!(
                "macos-{}.desktop",
                sanitize_bundle_id(&app.bundle_id)
            ));
        }
    }

    // 3. Fallback to any synced visible macOS app advertising `x-scheme-handler/<scheme>`.
    let target_mime = format!("x-scheme-handler/{scheme}");
    let mut candidates: Vec<String> = visible
        .iter()
        .filter(|app| {
            let (_, mimes) = effective_app_metadata(app);
            mimes.iter().any(|m| m.eq_ignore_ascii_case(&target_mime))
        })
        .map(|app| format!("macos-{}.desktop", sanitize_bundle_id(&app.bundle_id)))
        .collect();
    candidates.sort();
    candidates.into_iter().next()
}

#[derive(Clone, Debug)]
enum MimeAppsLine {
    Entry { key: String, value: String },
    Raw(String),
}

fn is_single_macos_desktop_value(val: &str) -> bool {
    let entries: Vec<&str> = val
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    entries.len() == 1
        && entries[0].starts_with("macos-")
        && entries[0].ends_with(".desktop")
}

/// Non-destructively seed `<target_dir>/mimeapps.list` with default macOS URL
/// scheme handlers using `resolve_bundle` (which queries LaunchServices on
/// macOS and can be mocked in unit tests).
///
/// - If `<target_dir>/mimeapps.list` already exists without Waycompose's header,
///   all existing keys and sections are preserved untouched and only missing
///   scheme keys are added.
/// - Even in a Waycompose-generated `mimeapps.list`, any non-`macos-*.desktop`
///   entry or extra section is preserved untouched so user choices in KDE,
///   GNOME, COSMIC Settings, or `xdg-mime default` are never clobbered.
pub fn sync_default_mimeapps_with_resolver<F>(
    apps_dir: &Path,
    apps: &[&MacAppInfo],
    keep_desktops: &BTreeSet<String>,
    mut resolve_bundle: F,
) -> io::Result<bool>
where
    F: FnMut(&str) -> Option<String>,
{
    let mut desired: BTreeMap<String, String> = BTreeMap::new();
    for &scheme in DEFAULT_SEEDED_SCHEMES {
        if let Some(desktop) = resolve_default_desktop_for_scheme(scheme, apps, &mut resolve_bundle)
            && keep_desktops.contains(&desktop)
        {
            desired.insert(format!("x-scheme-handler/{scheme}"), format!("{desktop};"));
        }
    }

    let mimeapps_path = apps_dir.join("mimeapps.list");
    let existing = match fs::read_to_string(&mimeapps_path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    if existing.is_none() && desired.is_empty() {
        return Ok(false);
    }

    let existing_text = existing.unwrap_or_default();
    let is_waycompose_managed = existing_text.is_empty()
        || existing_text
            .lines()
            .next()
            .is_some_and(|l| l.trim() == WAYCOMPOSE_MIMEAPPS_HEADER);

    let mut preamble: Vec<String> = Vec::new();
    let mut sections: Vec<(String, Vec<MimeAppsLine>)> = Vec::new();
    let mut current_section: Option<usize> = None;

    for raw_line in existing_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let name = trimmed[1..trimmed.len() - 1].to_string();
            sections.push((name, Vec::new()));
            current_section = Some(sections.len() - 1);
            continue;
        }
        if let Some(idx) = current_section {
            if !trimmed.is_empty()
                && !trimmed.starts_with('#')
                && let Some((k, v)) = raw_line.split_once('=')
            {
                sections[idx].1.push(MimeAppsLine::Entry {
                    key: k.trim().to_string(),
                    value: v.trim().to_string(),
                });
            } else {
                sections[idx].1.push(MimeAppsLine::Raw(raw_line.to_string()));
            }
        } else {
            preamble.push(raw_line.to_string());
        }
    }

    if existing_text.is_empty() {
        preamble.push(WAYCOMPOSE_MIMEAPPS_HEADER.to_string());
    }

    let default_sec_idx = match sections
        .iter()
        .position(|(name, _)| name == "Default Applications")
    {
        Some(idx) => idx,
        None => {
            sections.insert(0, ("Default Applications".to_string(), Vec::new()));
            0
        }
    };

    let managed_keys: BTreeSet<String> = DEFAULT_SEEDED_SCHEMES
        .iter()
        .map(|s| format!("x-scheme-handler/{s}"))
        .collect();

    // Update or preserve existing entries in [Default Applications].
    let mut present_keys: BTreeSet<String> = BTreeSet::new();
    let lines = &mut sections[default_sec_idx].1;
    let mut updated_lines: Vec<MimeAppsLine> = Vec::with_capacity(lines.len() + desired.len());

    for line in lines.drain(..) {
        match line {
            MimeAppsLine::Entry { key, value } => {
                if is_waycompose_managed
                    && managed_keys.contains(&key)
                    && is_single_macos_desktop_value(&value)
                {
                    if let Some(new_val) = desired.get(&key) {
                        present_keys.insert(key.clone());
                        updated_lines.push(MimeAppsLine::Entry {
                            key,
                            value: new_val.clone(),
                        });
                    }
                    // Otherwise omit stale macOS default whose app was uninstalled.
                } else {
                    present_keys.insert(key.clone());
                    updated_lines.push(MimeAppsLine::Entry { key, value });
                }
            }
            MimeAppsLine::Raw(r) => updated_lines.push(MimeAppsLine::Raw(r)),
        }
    }

    // Seed any missing scheme keys in deterministic order.
    for (key, value) in &desired {
        if !present_keys.contains(key) {
            updated_lines.push(MimeAppsLine::Entry {
                key: key.clone(),
                value: value.clone(),
            });
        }
    }
    sections[default_sec_idx].1 = updated_lines;

    let mut out = String::new();
    for line in &preamble {
        out.push_str(line);
        out.push('\n');
    }
    for (sec_name, sec_lines) in &sections {
        let _ = writeln!(out, "[{sec_name}]");
        for line in sec_lines {
            match line {
                MimeAppsLine::Entry { key, value } => {
                    let _ = writeln!(out, "{key}={value}");
                }
                MimeAppsLine::Raw(r) => {
                    out.push_str(r);
                    out.push('\n');
                }
            }
        }
    }

    atomic_write_if_changed(&mimeapps_path, out.as_bytes())
}

fn resolve_xdg_config_dir(xdg_data_dir: &Path) -> Option<PathBuf> {
    let ends_with_local_share =
        xdg_data_dir.file_name().and_then(|n| n.to_str()) == Some("share")
            && xdg_data_dir
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some(".local");

    if ends_with_local_share
        && let Some(home) = xdg_data_dir.parent().and_then(Path::parent)
    {
        if let Some(xdg_cfg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg_cfg.is_empty()
            && std::env::var_os("HOME").map(PathBuf::from).as_deref() == Some(home)
        {
            return Some(PathBuf::from(xdg_cfg));
        }
        return Some(home.join(".config"));
    }

    if let Some(xdg_cfg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg_cfg.is_empty()
    {
        return Some(PathBuf::from(xdg_cfg));
    }

    #[cfg(not(test))]
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home).join(".config"));
    }

    None
}

fn sync_mime_caches(
    apps_dir: &Path,
    xdg_config_dir: Option<&Path>,
    apps: &[&MacAppInfo],
    keep_desktops: &BTreeSet<String>,
) -> io::Result<()> {
    let cache_text = format_mimeinfo_cache(apps_dir, apps);
    atomic_write_if_changed(&apps_dir.join("mimeinfo.cache"), cache_text.as_bytes())?;
    sync_default_mimeapps_with_resolver(
        apps_dir,
        apps,
        keep_desktops,
        macos_default_url_scheme_handler,
    )?;
    if let Some(cfg_dir) = xdg_config_dir {
        fs::create_dir_all(cfg_dir)?;
        sync_default_mimeapps_with_resolver(
            cfg_dir,
            apps,
            keep_desktops,
            macos_default_url_scheme_handler,
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Incremental cached sync & event-driven directory watcher (0% idle CPU)
// ---------------------------------------------------------------------------

/// Summary returned by [`MacAppSyncer::sync_if_changed`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CachedSyncStats {
    /// True when watched directory metadata was unchanged and sync was skipped
    /// completely (zero bundle reads, zero plist parses, zero icon extractions).
    pub skipped: bool,
    /// Number of `Contents/Info.plist` files read and parsed during this sync.
    pub parsed_bundles: usize,
    /// Number of app icons read/extracted during this sync.
    pub extracted_icons: usize,
    /// Underlying `.desktop`/icon write & removal counts.
    pub sync: SyncStats,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let md = fs::metadata(path).ok()?;
    Some(FileStamp {
        dev: md.dev(),
        ino: md.ino(),
        size: md.size(),
        mtime_sec: md.mtime(),
        mtime_nsec: md.mtime_nsec(),
        ctime_sec: md.ctime(),
        ctime_nsec: md.ctime_nsec(),
    })
}

fn collect_watched_dirs(roots: &[PathBuf], watch_depth2: bool) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = BTreeSet::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        if seen.insert(root.clone()) {
            dirs.push(root.clone());
        }
        if watch_depth2 {
            for entry in sorted_dir_entries(root) {
                if !is_app_bundle_dir(&entry)
                    && entry.is_dir()
                    && !is_excluded_app_dir(&entry)
                    && seen.insert(entry.clone())
                {
                    dirs.push(entry);
                }
            }
        }
    }
    dirs
}

fn snapshot_dirs(roots: &[PathBuf], watch_depth2: bool) -> Vec<(PathBuf, Option<FileStamp>)> {
    let mut snap = Vec::new();
    for root in roots {
        let root_stamp = file_stamp(root);
        let root_is_dir = root.is_dir();
        snap.push((root.clone(), if root_is_dir { root_stamp } else { None }));
        if watch_depth2 && root_is_dir {
            for entry in sorted_dir_entries(root) {
                if !is_app_bundle_dir(&entry) && entry.is_dir() && !is_excluded_app_dir(&entry) {
                    let st = file_stamp(&entry);
                    snap.push((entry, st));
                }
            }
        }
    }
    snap
}

#[derive(Clone, Debug)]
struct CachedBundle {
    plist_stamp: FileStamp,
    info: Option<MacAppInfo>,
}

#[derive(Clone, Debug)]
struct CachedIcon {
    icon_path: Option<PathBuf>,
    icon_stamp: Option<FileStamp>,
    has_png: bool,
}

/// Stateful, incremental macOS `.app` -> XDG `.desktop` synchronizer.
///
/// Tracks directory metadata snapshots and per-bundle `(plist_stamp, icon_stamp)`
/// caches so idle checks perform zero plist parses, zero `.icns` reads, zero
/// `sips` invocations, and zero file rewrites; and adding/removing a single app
/// only parses/extracts the changed bundle.
pub struct MacAppSyncer {
    app_dirs: Vec<PathBuf>,
    xdg_data_dir: PathBuf,
    xdg_config_dir: Option<PathBuf>,
    launcher_bin: String,
    last_dir_snapshot: Option<Vec<(PathBuf, Option<FileStamp>)>>,
    bundle_cache: BTreeMap<PathBuf, CachedBundle>,
    icon_cache: BTreeMap<String, CachedIcon>,
}

impl MacAppSyncer {
    pub fn new(app_dirs: Vec<PathBuf>, xdg_data_dir: PathBuf, launcher_bin: String) -> Self {
        let xdg_config_dir = resolve_xdg_config_dir(&xdg_data_dir);
        Self {
            app_dirs,
            xdg_data_dir,
            xdg_config_dir,
            launcher_bin,
            last_dir_snapshot: None,
            bundle_cache: BTreeMap::new(),
            icon_cache: BTreeMap::new(),
        }
    }

    pub fn app_dirs(&self) -> &[PathBuf] {
        &self.app_dirs
    }

    pub fn xdg_data_dir(&self) -> &Path {
        &self.xdg_data_dir
    }

    /// Synchronize macOS `.app` bundles into `xdg_data_dir` if any watched
    /// directory changed since the last sync (or on the initial sync).
    pub fn sync_if_changed(&mut self) -> io::Result<CachedSyncStats> {
        let dir_snap = snapshot_dirs(&self.app_dirs, true);
        let apps_dir = self.xdg_data_dir.join("applications");
        let icons_dir = self
            .xdg_data_dir
            .join("icons")
            .join("hicolor")
            .join("256x256")
            .join("apps");

        if self.last_dir_snapshot.as_ref() == Some(&dir_snap) && apps_dir.is_dir() {
            return Ok(CachedSyncStats {
                skipped: true,
                ..CachedSyncStats::default()
            });
        }

        // Discover .app bundles up to depth 2 in precedence order.
        let mut bundle_paths = Vec::new();
        for root in &self.app_dirs {
            if !root.is_dir() {
                continue;
            }
            for entry in sorted_dir_entries(root) {
                if is_app_bundle_dir(&entry) {
                    if !is_excluded_bundle_path(&entry) {
                        bundle_paths.push(entry);
                    }
                    continue;
                }
                if entry.is_dir() && !is_excluded_app_dir(&entry) {
                    for sub in sorted_dir_entries(&entry) {
                        if is_app_bundle_dir(&sub) && !is_excluded_bundle_path(&sub) {
                            bundle_paths.push(sub);
                        }
                    }
                }
            }
        }

        let live_paths: BTreeSet<PathBuf> = bundle_paths.iter().cloned().collect();
        self.bundle_cache.retain(|k, _| live_paths.contains(k));

        let mut parsed_bundles = 0usize;
        let mut apps = Vec::new();
        let mut seen_ids = BTreeSet::new();

        for bundle_path in bundle_paths {
            let plist_path = bundle_path.join("Contents").join("Info.plist");
            let Some(plist_stamp) = file_stamp(&plist_path) else {
                self.bundle_cache.remove(&bundle_path);
                continue;
            };
            let info = if let Some(cached) = self.bundle_cache.get(&bundle_path)
                && cached.plist_stamp == plist_stamp
            {
                cached.info.clone()
            } else {
                parsed_bundles += 1;
                let parsed = load_app_bundle(&bundle_path);
                self.bundle_cache.insert(
                    bundle_path.clone(),
                    CachedBundle {
                        plist_stamp,
                        info: parsed.clone(),
                    },
                );
                parsed
            };

            if let Some(info) = info
                && seen_ids.insert(info.bundle_id.clone())
            {
                apps.push(info);
            }
        }

        fs::create_dir_all(&apps_dir)?;
        fs::create_dir_all(&icons_dir)?;

        let mut sync_stats = SyncStats {
            total_apps: apps.len(),
            ..SyncStats::default()
        };
        let mut extracted_icons = 0usize;
        let mut keep_desktops = BTreeSet::new();
        let mut keep_icons = BTreeSet::new();
        let mut live_stems = BTreeSet::new();

        for app in &apps {
            let stem = format!("macos-{}", sanitize_bundle_id(&app.bundle_id));
            live_stems.insert(stem.clone());
            let desktop_file = format!("{stem}.desktop");
            let icon_file = format!("{stem}.png");
            let icon_dst = icons_dir.join(&icon_file);

            let src_icon_path = find_app_icon_path(app);
            let src_icon_stamp = src_icon_path.as_deref().and_then(file_stamp);

            let has_png = if let Some(cached) = self.icon_cache.get(&stem)
                && cached.icon_path == src_icon_path
                && cached.icon_stamp == src_icon_stamp
                && (!cached.has_png || icon_dst.is_file())
            {
                cached.has_png
            } else {
                let extracted = if src_icon_path.is_some() {
                    extracted_icons += 1;
                    extract_app_icon_png(app)
                } else {
                    None
                };
                let has_png = if let Some(png) = extracted {
                    if atomic_write_if_changed(&icon_dst, &png)? {
                        sync_stats.written_icons += 1;
                    }
                    true
                } else {
                    false
                };
                self.icon_cache.insert(
                    stem.clone(),
                    CachedIcon {
                        icon_path: src_icon_path,
                        icon_stamp: src_icon_stamp,
                        has_png,
                    },
                );
                has_png
            };

            let icon_name = if has_png {
                keep_icons.insert(icon_file);
                stem.as_str()
            } else {
                "application-x-executable"
            };

            let desktop_text = format_desktop_entry(app, &self.launcher_bin, icon_name);
            let desktop_path = apps_dir.join(&desktop_file);
            if atomic_write_if_changed(&desktop_path, desktop_text.as_bytes())? {
                sync_stats.written_desktop += 1;
            }
            keep_desktops.insert(desktop_file);
        }

        sync_stats.written_desktop +=
            sync_safari_entries(&apps_dir, &apps, &self.launcher_bin, &keep_icons)?;
        self.icon_cache.retain(|k, _| live_stems.contains(k));

        for entry in fs::read_dir(&apps_dir)? {
            let entry = entry?;
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if name.starts_with("macos-")
                && name.ends_with(".desktop")
                && !keep_desktops.contains(name)
                && fs::remove_file(entry.path()).is_ok()
            {
                sync_stats.removed_desktop += 1;
            }
        }

        for entry in fs::read_dir(&icons_dir)? {
            let entry = entry?;
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if name.starts_with("macos-")
                && name.ends_with(".png")
                && !keep_icons.contains(name)
                && fs::remove_file(entry.path()).is_ok()
            {
                sync_stats.removed_icons += 1;
            }
        }

        let app_refs: Vec<&MacAppInfo> = apps.iter().collect();
        sync_mime_caches(
            &apps_dir,
            self.xdg_config_dir.as_deref(),
            &app_refs,
            &keep_desktops,
        )?;

        self.last_dir_snapshot = Some(dir_snap);

        Ok(CachedSyncStats {
            skipped: false,
            parsed_bundles,
            extracted_icons,
            sync: sync_stats,
        })
    }
}

/// Handle to an event-driven directory watcher background thread.
///
/// Uses `kqueue(EVFILT_VNODE)` on macOS and `inotify` + `poll` on Linux with
/// an infinite wait timeout so idle CPU usage is 0.0% (zero wakeups/sec).
pub struct DirWatcherHandle {
    stop_flag: Arc<AtomicBool>,
    wake: Arc<wc_unix_ipc::WakePipe>,
    join: Option<JoinHandle<()>>,
}

impl DirWatcherHandle {
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        let _ = self.wake.wake();
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DirWatcherHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

const WATCH_COALESCE_MS: i32 = 150;

/// Spawn an event-driven watcher thread for `roots` (plus depth-2 non-`.app`
/// subdirectories when `watch_depth2` is true).
///
/// Calls `on_change` after filesystem modifications in any watched directory,
/// coalescing bursts over [`WATCH_COALESCE_MS`]. When idle, blocks inside the
/// OS event loop (`kevent` on macOS, `poll(inotify)` on Linux) with zero
/// periodic wakeups.
pub fn spawn_dir_watcher<F>(
    thread_name: &str,
    roots: Vec<PathBuf>,
    watch_depth2: bool,
    on_change: F,
) -> io::Result<DirWatcherHandle>
where
    F: FnMut() + Send + 'static,
{
    use std::os::fd::AsRawFd;
    let wake = Arc::new(wc_unix_ipc::WakePipe::new()?);
    let thread_wake = Arc::clone(&wake);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop_flag);
    let join = thread::Builder::new()
        .name(thread_name.to_string())
        .spawn(move || {
            run_dir_watcher_loop(
                &roots,
                watch_depth2,
                thread_wake.read_fd().as_raw_fd(),
                &thread_stop,
                on_change,
            );
        })?;
    Ok(DirWatcherHandle {
        stop_flag,
        wake,
        join: Some(join),
    })
}

#[cfg(target_os = "macos")]
fn run_dir_watcher_loop<F>(
    roots: &[PathBuf],
    watch_depth2: bool,
    stop_rd: libc::c_int,
    stop_flag: &AtomicBool,
    mut on_change: F,
) where
    F: FnMut(),
{
    // SAFETY: kqueue takes no arguments and returns a fresh descriptor on success.
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        park_until_stop(stop_rd, stop_flag);
        return;
    }
    // SAFETY: The descriptor is live and the command takes integer flags.
    unsafe {
        libc::fcntl(kq, libc::F_SETFD, libc::FD_CLOEXEC);
    }

    // Register stop_rd once so shutdown wakes kevent() immediately.
    let stop_ev = libc::kevent {
        ident: stop_rd as libc::uintptr_t,
        filter: libc::EVFILT_READ,
        flags: libc::EV_ADD | libc::EV_CLEAR,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    // SAFETY: The change and event counts match the supplied kevent storage.
    let _ = unsafe { libc::kevent(kq, &stop_ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };

    let open_and_register = |kq: libc::c_int| -> Vec<libc::c_int> {
        let mut fds = Vec::new();
        for dir in collect_watched_dirs(roots, watch_depth2) {
            let Ok(cpath) = CString::new(dir.as_os_str().as_bytes()) else {
                continue;
            };
            // SAFETY: cpath is NUL-terminated and O_EVTONLY does not require a mode.
            let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_EVTONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                continue;
            }
            let ev = libc::kevent {
                ident: fd as libc::uintptr_t,
                filter: libc::EVFILT_VNODE,
                flags: libc::EV_ADD | libc::EV_CLEAR,
                fflags: libc::NOTE_WRITE
                    | libc::NOTE_DELETE
                    | libc::NOTE_RENAME
                    | libc::NOTE_EXTEND
                    | libc::NOTE_ATTRIB
                    | libc::NOTE_REVOKE,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            // SAFETY: The change and event counts match the supplied kevent storage.
            if unsafe { libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) } == 0 {
                fds.push(fd);
            } else {
                // SAFETY: This scope owns the raw descriptor and does not use it after close.
                unsafe {
                    libc::close(fd);
                }
            }
        }
        fds
    };

    let close_all = |fds: Vec<libc::c_int>| {
        for fd in fds {
            // SAFETY: This scope owns the raw descriptor and does not use it after close.
            unsafe {
                libc::close(fd);
            }
        }
    };

    let mut watched_fds = open_and_register(kq);
    // SAFETY: All-zero integer and pointer fields form valid kevent output storage.
    let mut events = [unsafe { std::mem::zeroed::<libc::kevent>() }; 32];

    while !stop_flag.load(Ordering::Acquire) {
        // SAFETY: The change and event counts match the supplied kevent storage.
        let n = unsafe {
            libc::kevent(
                kq,
                std::ptr::null(),
                0,
                events.as_mut_ptr(),
                events.len() as libc::c_int,
                std::ptr::null(),
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if stop_flag.load(Ordering::Acquire) {
            break;
        }

        let mut got_stop = false;
        let mut got_vnode = false;
        for ev in &events[..n as usize] {
            if ev.filter == libc::EVFILT_READ && ev.ident == stop_rd as libc::uintptr_t {
                got_stop = true;
            } else if ev.filter == libc::EVFILT_VNODE {
                got_vnode = true;
            }
        }
        if got_stop {
            break;
        }
        if !got_vnode {
            continue;
        }

        // Coalesce rapid install/uninstall bursts before syncing.
        let coalesce = libc::timespec {
            tv_sec: 0,
            tv_nsec: i64::from(WATCH_COALESCE_MS) * 1_000_000,
        };
        // SAFETY: The change and event counts match the supplied kevent storage.
        let n2 = unsafe {
            libc::kevent(
                kq,
                std::ptr::null(),
                0,
                events.as_mut_ptr(),
                events.len() as libc::c_int,
                &coalesce,
            )
        };
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        if n2 > 0
            && events[..n2 as usize]
                .iter()
                .any(|e| e.filter == libc::EVFILT_READ && e.ident == stop_rd as libc::uintptr_t)
        {
            break;
        }

        on_change();

        // Refresh watched descriptors in case subdirectories were created/replaced.
        close_all(watched_fds);
        watched_fds = open_and_register(kq);
    }

    close_all(watched_fds);
    // SAFETY: This scope owns the raw descriptor and does not use it after close.
    unsafe {
        libc::close(kq);
    }
}

#[cfg(target_os = "linux")]
fn run_dir_watcher_loop<F>(
    roots: &[PathBuf],
    watch_depth2: bool,
    stop_rd: libc::c_int,
    stop_flag: &AtomicBool,
    mut on_change: F,
) where
    F: FnMut(),
{
    // SAFETY: Both flags are supported and no pointers are passed.
    let inotify_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if inotify_fd < 0 {
        park_until_stop(stop_rd, stop_flag);
        return;
    }

    let watch_mask = libc::IN_CREATE
        | libc::IN_DELETE
        | libc::IN_MOVED_TO
        | libc::IN_MOVED_FROM
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF
        | libc::IN_ATTRIB;

    let mut watched_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let sync_watches = |inotify_fd: libc::c_int, watched: &mut BTreeSet<PathBuf>| {
        for dir in collect_watched_dirs(roots, watch_depth2) {
            if watched.contains(&dir) {
                continue;
            }
            let Ok(cpath) = CString::new(dir.as_os_str().as_bytes()) else {
                continue;
            };
            // SAFETY: The inotify instance is live and cpath is NUL-terminated.
            let wd = unsafe { libc::inotify_add_watch(inotify_fd, cpath.as_ptr(), watch_mask) };
            if wd >= 0 {
                watched.insert(dir);
            }
        }
    };

    sync_watches(inotify_fd, &mut watched_paths);
    let mut drain_buf = [0u8; 4096];

    while !stop_flag.load(Ordering::Acquire) {
        let mut pfds = [
            libc::pollfd {
                fd: stop_rd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: inotify_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: The poll array is initialized and exclusively borrowed for the supplied count.
        let pr = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if pr < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if stop_flag.load(Ordering::Acquire) || (pfds[0].revents & libc::POLLIN) != 0 {
            break;
        }
        if (pfds[1].revents & libc::POLLIN) == 0 {
            continue;
        }

        // Drain pending inotify events and coalesce short bursts.
        loop {
            // SAFETY: The destination buffer is writable for the requested byte count.
            let r =
                unsafe { libc::read(inotify_fd, drain_buf.as_mut_ptr().cast(), drain_buf.len()) };
            if r <= 0 {
                break;
            }
        }

        let mut cpfd = libc::pollfd {
            fd: stop_rd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll receives one initialized, writable pollfd and a count of one.
        let _ = unsafe { libc::poll(&mut cpfd, 1, WATCH_COALESCE_MS) };
        if stop_flag.load(Ordering::Acquire) || (cpfd.revents & libc::POLLIN) != 0 {
            break;
        }
        loop {
            // SAFETY: The destination buffer is writable for the requested byte count.
            let r =
                unsafe { libc::read(inotify_fd, drain_buf.as_mut_ptr().cast(), drain_buf.len()) };
            if r <= 0 {
                break;
            }
        }

        on_change();
        watched_paths.retain(|p| p.is_dir());
        sync_watches(inotify_fd, &mut watched_paths);
    }

    // SAFETY: This scope owns the raw descriptor and does not use it after close.
    unsafe {
        libc::close(inotify_fd);
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn run_dir_watcher_loop<F>(
    _roots: &[PathBuf],
    _watch_depth2: bool,
    stop_rd: libc::c_int,
    stop_flag: &AtomicBool,
    _on_change: F,
) where
    F: FnMut(),
{
    park_until_stop(stop_rd, stop_flag);
}

fn park_until_stop(stop_rd: libc::c_int, stop_flag: &AtomicBool) {
    while !stop_flag.load(Ordering::Acquire) {
        let mut pfd = libc::pollfd {
            fd: stop_rd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll receives one initialized, writable pollfd and a count of one.
        let pr = unsafe { libc::poll(&mut pfd, 1, -1) };
        if pr < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wc-hl-macos-apps-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_fake_png(tag: &[u8]) -> Vec<u8> {
        let mut v = PNG_MAGIC.to_vec();
        v.extend_from_slice(tag);
        v
    }

    fn make_icns(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let total: usize = 8 + chunks.iter().map(|(_, d)| 8 + d.len()).sum::<usize>();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(b"icns");
        out.extend_from_slice(&(total as u32).to_be_bytes());
        for (tag, data) in chunks {
            out.extend_from_slice(*tag);
            out.extend_from_slice(&((8 + data.len()) as u32).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    /// Minimal `bplist00` writer for constructing binary plist test fixtures.
    struct BplistBuilder {
        objects: Vec<Vec<u8>>,
    }

    impl BplistBuilder {
        fn new() -> Self {
            Self {
                objects: Vec::new(),
            }
        }

        fn push_len(buf: &mut Vec<u8>, high_nibble: u8, len: usize) {
            if len < 0x0f {
                buf.push((high_nibble << 4) | (len as u8));
            } else if len <= 0xff {
                buf.push((high_nibble << 4) | 0x0f);
                buf.push(0x10);
                buf.push(len as u8);
            } else {
                buf.push((high_nibble << 4) | 0x0f);
                buf.push(0x11);
                buf.extend_from_slice(&(len as u16).to_be_bytes());
            }
        }

        fn add_ascii(&mut self, s: &str) -> u8 {
            let mut buf = Vec::new();
            Self::push_len(&mut buf, 0x5, s.len());
            buf.extend_from_slice(s.as_bytes());
            let idx = self.objects.len() as u8;
            self.objects.push(buf);
            idx
        }

        fn add_utf16(&mut self, s: &str) -> u8 {
            let units: Vec<u16> = s.encode_utf16().collect();
            let mut buf = Vec::new();
            Self::push_len(&mut buf, 0x6, units.len());
            for u in units {
                buf.extend_from_slice(&u.to_be_bytes());
            }
            let idx = self.objects.len() as u8;
            self.objects.push(buf);
            idx
        }

        fn add_bool(&mut self, b: bool) -> u8 {
            let idx = self.objects.len() as u8;
            self.objects.push(vec![if b { 0x09 } else { 0x08 }]);
            idx
        }

        fn add_array(&mut self, items: &[u8]) -> u8 {
            let mut buf = Vec::new();
            Self::push_len(&mut buf, 0xA, items.len());
            buf.extend_from_slice(items);
            let idx = self.objects.len() as u8;
            self.objects.push(buf);
            idx
        }

        fn add_dict(&mut self, pairs: &[(u8, u8)]) -> u8 {
            let mut buf = Vec::new();
            Self::push_len(&mut buf, 0xD, pairs.len());
            for (k, _) in pairs {
                buf.push(*k);
            }
            for (_, v) in pairs {
                buf.push(*v);
            }
            let idx = self.objects.len() as u8;
            self.objects.push(buf);
            idx
        }

        fn finish(self, top_object: u8) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"bplist00");
            let mut offsets = Vec::with_capacity(self.objects.len());
            for obj in &self.objects {
                offsets.push(out.len() as u16);
                out.extend_from_slice(obj);
            }
            let offset_table_offset = out.len() as u64;
            for off in &offsets {
                out.extend_from_slice(&off.to_be_bytes());
            }
            // 32-byte trailer: 6 unused, offset_int_size=2, object_ref_size=1,
            // num_objects, top_object, offset_table_offset.
            out.extend_from_slice(&[0u8; 6]);
            out.push(2);
            out.push(1);
            out.extend_from_slice(&(self.objects.len() as u64).to_be_bytes());
            out.extend_from_slice(&u64::from(top_object).to_be_bytes());
            out.extend_from_slice(&offset_table_offset.to_be_bytes());
            out
        }
    }

    #[test]
    fn parse_xml_plist_full_metadata() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<!-- sample Info.plist -->
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.example.CodeEdit</string>
    <key>CFBundleName</key>
    <string>CodeEdit</string>
    <key>CFBundleDisplayName</key>
    <string>Code &amp; Edit &#x27;Pro&#x27;</string>
    <key>CFBundleExecutable</key>
    <string>CodeEdit</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.developer-tools</string>
    <key>LSUIElement</key>
    <false/>
    <key>CFBundleDocumentTypes</key>
    <array>
        <dict>
            <key>CFBundleTypeMIMETypes</key>
            <array>
                <string>text/x-rust</string>
            </array>
            <key>LSItemContentTypes</key>
            <array>
                <string>public.plain-text</string>
                <string>public.json</string>
            </array>
        </dict>
    </array>
</dict>
</plist>"#;

        let info = parse_info_plist(xml.as_bytes()).unwrap();
        assert_eq!(info.bundle_id, "com.example.CodeEdit");
        assert_eq!(info.name, "CodeEdit");
        assert_eq!(info.display_name.as_deref(), Some("Code & Edit 'Pro'"));
        assert_eq!(info.executable.as_deref(), Some("CodeEdit"));
        assert_eq!(info.icon_file.as_deref(), Some("AppIcon"));
        assert_eq!(info.categories, vec!["Development"]);
        assert_eq!(
            info.mime_types,
            vec!["text/x-rust", "text/plain", "application/json"]
        );
        assert!(!info.no_display);
    }

    #[test]
    fn parse_xml_plist_no_display_flags() {
        let xml_ui = br#"<?xml version="1.0"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.Agent</string>
  <key>LSUIElement</key><string>1</string>
</dict></plist>"#;
        let info = parse_info_plist(xml_ui).unwrap();
        assert!(info.no_display);
        assert_eq!(info.name, "Agent");

        let xml_bg = br#"<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.Daemon</string>
  <key>LSBackgroundOnly</key><true/>
</dict></plist>"#;
        let info2 = parse_info_plist(xml_bg).unwrap();
        assert!(info2.no_display);
    }

    #[test]
    fn parse_bplist00_binary_plist() {
        let mut b = BplistBuilder::new();
        let k_id = b.add_ascii("CFBundleIdentifier");
        let v_id = b.add_ascii("com.apple.Safari");
        let k_name = b.add_ascii("CFBundleName");
        let v_name = b.add_ascii("Safari");
        let k_disp = b.add_ascii("CFBundleDisplayName");
        let v_disp = b.add_utf16("Safari — Web");
        let k_exec = b.add_ascii("CFBundleExecutable");
        let v_exec = b.add_ascii("Safari");
        let k_icon = b.add_ascii("CFBundleIconFile");
        let v_icon = b.add_ascii("compass.icns");
        let k_cat = b.add_ascii("LSApplicationCategoryType");
        let v_cat = b.add_ascii("public.app-category.social-networking");
        let k_bg = b.add_ascii("LSBackgroundOnly");
        let v_bg = b.add_bool(false);

        let k_utis = b.add_ascii("LSItemContentTypes");
        let u_html = b.add_ascii("public.html");
        let u_pdf = b.add_ascii("com.adobe.pdf");
        let uti_arr = b.add_array(&[u_html, u_pdf]);
        let doc_dict = b.add_dict(&[(k_utis, uti_arr)]);
        let docs_arr = b.add_array(&[doc_dict]);
        let k_docs = b.add_ascii("CFBundleDocumentTypes");

        let root = b.add_dict(&[
            (k_id, v_id),
            (k_name, v_name),
            (k_disp, v_disp),
            (k_exec, v_exec),
            (k_icon, v_icon),
            (k_cat, v_cat),
            (k_bg, v_bg),
            (k_docs, docs_arr),
        ]);
        let bytes = b.finish(root);

        let info = parse_info_plist(&bytes).unwrap();
        assert_eq!(info.bundle_id, "com.apple.Safari");
        assert_eq!(info.name, "Safari");
        assert_eq!(info.display_name.as_deref(), Some("Safari — Web"));
        assert_eq!(info.executable.as_deref(), Some("Safari"));
        assert_eq!(info.icon_file.as_deref(), Some("compass.icns"));
        assert_eq!(info.categories, vec!["Network", "WebBrowser"]);
        assert_eq!(
            info.mime_types,
            vec![
                "text/html",
                "application/pdf",
                "x-scheme-handler/http",
                "x-scheme-handler/https",
                "application/xhtml+xml",
            ]
        );
        assert!(!info.no_display);
    }

    #[test]
    fn parse_bplist00_rejects_malformed() {
        assert!(parse_info_plist(b"bplist00short").is_err());
        let mut garbage = b"bplist00".to_vec();
        garbage.resize(64, 0xff);
        assert!(parse_info_plist(&garbage).is_err());
    }

    #[test]
    fn extract_icns_png_picks_largest_valid_png_and_skips_non_png() {
        let png_128 = make_fake_png(b"128px-payload");
        let png_256 = make_fake_png(b"256px-payload");
        let png_512 = make_fake_png(b"512px-payload");
        let png_1024 = make_fake_png(b"1024px-payload");
        let jp2_not_png = b"\x00\x00\x00\x0cjP  not-a-png-chunk";
        let toc_chunk = b"ic07\x00\x00\x00\x20";

        // ic10 is JPEG2000 (invalid PNG magic) -> must be skipped in favor of ic09 (512px).
        let icns1 = make_icns(&[
            (b"TOC ", toc_chunk),
            (b"ic10", jp2_not_png),
            (b"ic07", &png_128),
            (b"ic09", &png_512),
            (b"ic08", &png_256),
        ]);
        assert_eq!(extract_icns_png(&icns1), Some(png_512.clone()));

        // Valid PNG ic10 beats ic09.
        let icns2 = make_icns(&[(b"ic09", &png_512), (b"ic10", &png_1024)]);
        assert_eq!(extract_icns_png(&icns2), Some(png_1024));

        // Non-icns data returns None.
        assert_eq!(extract_icns_png(b"not an icns file"), None);
    }

    #[test]
    fn cryptex_safari_and_browser_modes() {
        assert_eq!(
            default_macos_app_dirs().last().unwrap(),
            Path::new(CRYPTEX_APPS)
        );
        let root = tmp_dir("cryptex");
        let dir = root.join(&CRYPTEX_APPS[1..]);
        let contents = dir.join("Safari.app/Contents");
        fs::create_dir_all(&contents).unwrap();
        fs::write(contents.join("Info.plist"), "<plist><dict><key>CFBundleIdentifier</key><string>com.apple.Safari</string><key>CFBundleName</key><string>Safari</string></dict></plist>").unwrap();
        let apps = scan_app_dirs(std::slice::from_ref(&dir));
        sync_desktop_entries(&apps, &root, "/usr/bin/wc-macos-app-launch").unwrap();
        let read = |name| fs::read_to_string(root.join("applications").join(name)).unwrap();
        assert!(
            read("macos-com.apple.Safari.desktop")
                .contains("StartupWMClass=macos-com.apple.Safari\n")
        );
        let native = read("waycompose-safari-passthrough.desktop");
        assert!(native.contains(&format!(
            "\"{}/Safari.app\" --mode passthrough -- %u",
            dir.display()
        )));
        assert!(native.contains("StartupWMClass=macos-com.apple.Safari\n"));
        let web = read("waycompose-safari-webkit.desktop");
        assert!(web.contains("waycompose://webkit --mode webkit -- %u"));
        assert!(web.contains("StartupWMClass=macos-org.waycompose.safari-webkit\n"));
        assert!(web.contains("Icon=web-browser\n"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scan_app_dirs_handles_depth_2_no_bundle_recursion_and_precedence() {
        let root = tmp_dir("scan");
        let user_apps = root.join("user_apps");
        let sys_apps = root.join("sys_apps");

        let write_bundle = |path: &Path, bundle_id: &str, name: &str| {
            let contents = path.join("Contents");
            fs::create_dir_all(&contents).unwrap();
            let plist = format!(
                "<plist version=\"1.0\"><dict>\
                 <key>CFBundleIdentifier</key><string>{bundle_id}</string>\
                 <key>CFBundleName</key><string>{name}</string>\
                 </dict></plist>"
            );
            fs::write(contents.join("Info.plist"), plist).unwrap();
        };

        // User override of com.example.Dup
        write_bundle(
            &user_apps.join("Dup.app"),
            "com.example.Dup",
            "User Dup",
        );
        // System copy of com.example.Dup (should be shadowed by user_apps)
        write_bundle(
            &sys_apps.join("Dup.app"),
            "com.example.Dup",
            "System Dup",
        );
        // Depth-2 app under Utilities/
        write_bundle(
            &sys_apps.join("Utilities").join("Terminal.app"),
            "com.apple.Terminal",
            "Terminal",
        );
        // Nested helper app inside another .app bundle (must NOT be discovered)
        write_bundle(
            &sys_apps
                .join("Dup.app")
                .join("Contents")
                .join("Helpers")
                .join("Helper.app"),
            "com.example.Helper",
            "Helper",
        );

        let found = scan_app_dirs(&[user_apps.clone(), sys_apps.clone()]);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].bundle_id, "com.example.Dup");
        assert_eq!(found[0].name, "User Dup");
        assert_eq!(found[0].app_path, user_apps.join("Dup.app"));
        assert_eq!(found[1].bundle_id, "com.apple.Terminal");
        assert_eq!(
            found[1].app_path,
            sys_apps.join("Utilities").join("Terminal.app")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_desktop_entries_escaping_icons_nodisplay_and_stale_cleanup() {
        let root = tmp_dir("sync");
        let app_dir = root.join("Nix Apps").join("My $App \"100%\".app");
        let res_dir = app_dir.join("Contents").join("Resources");
        fs::create_dir_all(&res_dir).unwrap();
        let png = make_fake_png(b"icon-256");
        let icns = make_icns(&[(b"ic08", &png)]);
        fs::write(res_dir.join("AppIcon.icns"), &icns).unwrap();

        let xdg = root.join("xdg");
        let apps_dir = xdg.join("applications");
        let icons_dir = xdg.join("icons/hicolor/256x256/apps");
        fs::create_dir_all(&apps_dir).unwrap();
        fs::create_dir_all(&icons_dir).unwrap();

        // Pre-seed a stale macos-* entry and an unrelated Linux .desktop entry.
        fs::write(apps_dir.join("macos-com.old.Stale.desktop"), "stale").unwrap();
        fs::write(icons_dir.join("macos-com.old.Stale.png"), "stale").unwrap();
        fs::write(apps_dir.join("firefox.desktop"), "[Desktop Entry]\n").unwrap();

        let apps = vec![
            MacAppInfo {
                bundle_id: "com.example.MyApp".into(),
                name: "MyApp".into(),
                display_name: Some("My App\\Name".into()),
                app_path: app_dir.clone(),
                executable: Some("MyApp".into()),
                icon_file: Some("AppIcon".into()),
                categories: vec!["Utility".into()],
                mime_types: vec!["text/plain".into()],
                no_display: false,
            },
            MacAppInfo {
                bundle_id: "com.example.BgHelper".into(),
                name: "BgHelper".into(),
                display_name: None,
                app_path: PathBuf::from("/Applications/BgHelper.app"),
                executable: None,
                icon_file: None,
                categories: vec![],
                mime_types: vec![],
                no_display: true,
            },
        ];

        let stats = sync_desktop_entries(&apps, &xdg, "wc-macos-app-launch").unwrap();
        assert_eq!(stats.total_apps, 2);
        assert_eq!(stats.written_desktop, 4);
        assert_eq!(stats.removed_desktop, 1);
        assert_eq!(stats.written_icons, 1);
        assert_eq!(stats.removed_icons, 1);

        // Stale removed, non-macos preserved.
        assert!(!apps_dir.join("macos-com.old.Stale.desktop").exists());
        assert!(!icons_dir.join("macos-com.old.Stale.png").exists());
        assert!(apps_dir.join("firefox.desktop").exists());

        // Icon written.
        let written_png = fs::read(icons_dir.join("macos-com.example.MyApp.png")).unwrap();
        assert_eq!(written_png, png);

        // Primary .desktop entry checks.
        let desktop1 = fs::read_to_string(apps_dir.join("macos-com.example.MyApp.desktop")).unwrap();
        assert!(desktop1.contains("Name=My App\\\\Name\n"));
        assert!(desktop1.contains("Icon=macos-com.example.MyApp\n"));
        assert!(desktop1.contains("StartupWMClass=macos-com.example.MyApp\n"));
        assert!(desktop1.contains("Categories=Utility;X-MacOS;\n"));
        assert!(desktop1.contains("MimeType=text/plain;\n"));
        assert!(!desktop1.contains("NoDisplay=true"));
        assert!(desktop1.contains("X-Waycompose-MacOS-App=true\n"));
        assert!(desktop1.contains("X-Waycompose-Bundle-Id=com.example.MyApp\n"));
        // Verify Exec quoting/escaping for $, ", %
        assert!(desktop1.contains("Exec=wc-macos-app-launch --bundle-id \"com.example.MyApp\" --app-path \""));
        assert!(desktop1.contains("My \\\\$App \\\\\"100%%\\\\\".app\" -- %U\n"));

        // Hidden background helper checks.
        let desktop2 =
            fs::read_to_string(apps_dir.join("macos-com.example.BgHelper.desktop")).unwrap();
        assert!(desktop2.contains("Icon=application-x-executable\n"));
        assert!(desktop2.contains("Categories=X-MacOS;\n"));
        assert!(desktop2.contains("NoDisplay=true\n"));

        // Second sync with identical apps is a no-op (no unnecessary disk churn).
        let stats2 = sync_desktop_entries(&apps, &xdg, "wc-macos-app-launch").unwrap();
        assert_eq!(stats2.written_desktop, 0);
        assert_eq!(stats2.written_icons, 0);
        assert_eq!(stats2.removed_desktop, 0);
        assert_eq!(stats2.removed_icons, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cached_syncer_skips_unchanged_dirs_and_reuses_unchanged_bundles_on_add_remove() {
        let root = tmp_dir("cached-sync");
        let apps_root = root.join("Applications");
        let xdg = root.join("xdg");
        fs::create_dir_all(&apps_root).unwrap();

        let make_app = |bundle_dir: &Path, bundle_id: &str, name: &str, icon_tag: &[u8]| {
            let contents = bundle_dir.join("Contents");
            let resources = contents.join("Resources");
            fs::create_dir_all(&resources).unwrap();
            let plist = format!(
                "<plist version=\"1.0\"><dict>\
                 <key>CFBundleIdentifier</key><string>{bundle_id}</string>\
                 <key>CFBundleName</key><string>{name}</string>\
                 <key>CFBundleIconFile</key><string>AppIcon</string>\
                 </dict></plist>"
            );
            fs::write(contents.join("Info.plist"), plist).unwrap();
            let png = make_fake_png(icon_tag);
            let icns = make_icns(&[(b"ic08", &png)]);
            fs::write(resources.join("AppIcon.icns"), icns).unwrap();
        };

        let app1 = apps_root.join("App1.app");
        make_app(&app1, "com.example.App1", "App One", b"app1-icon");

        let mut syncer = MacAppSyncer::new(
            vec![apps_root.clone()],
            xdg.clone(),
            "wc-macos-app-launch".into(),
        );

        // Initial sync parses App1 and extracts its icon.
        let s1 = syncer.sync_if_changed().unwrap();
        assert!(!s1.skipped);
        assert_eq!(s1.parsed_bundles, 1);
        assert_eq!(s1.extracted_icons, 1);
        assert_eq!(s1.sync.total_apps, 1);
        assert_eq!(s1.sync.written_desktop, 3);
        assert_eq!(s1.sync.written_icons, 1);

        // Unchanged directories skip completely: zero parses, zero icon extractions, zero writes.
        let s2 = syncer.sync_if_changed().unwrap();
        assert!(s2.skipped);
        assert_eq!(s2.parsed_bundles, 0);
        assert_eq!(s2.extracted_icons, 0);
        assert_eq!(s2.sync.written_desktop, 0);
        assert_eq!(s2.sync.written_icons, 0);

        // Adding a depth-2 app only parses/extracts the new app; App1 comes from cache.
        let app2 = apps_root.join("Utilities").join("App2.app");
        make_app(&app2, "com.example.App2", "App Two", b"app2-icon");
        let s3 = syncer.sync_if_changed().unwrap();
        assert!(!s3.skipped);
        assert_eq!(s3.parsed_bundles, 1);
        assert_eq!(s3.extracted_icons, 1);
        assert_eq!(s3.sync.total_apps, 2);
        assert_eq!(s3.sync.written_desktop, 1);
        assert_eq!(s3.sync.written_icons, 1);

        // Removing App1 removes only its .desktop/.png with zero bundle re-parses.
        fs::remove_dir_all(&app1).unwrap();
        let s4 = syncer.sync_if_changed().unwrap();
        assert!(!s4.skipped);
        assert_eq!(s4.parsed_bundles, 0);
        assert_eq!(s4.extracted_icons, 0);
        assert_eq!(s4.sync.total_apps, 1);
        assert_eq!(s4.sync.removed_desktop, 1);
        assert_eq!(s4.sync.removed_icons, 1);
        assert!(
            !xdg.join("applications/macos-com.example.App1.desktop")
                .exists()
        );
        assert!(
            xdg.join("applications/macos-com.example.App2.desktop")
                .exists()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn event_driven_dir_watcher_is_idle_without_changes_and_syncs_on_add_remove() {
        use std::sync::atomic::AtomicUsize;
        use std::time::{Duration, Instant};

        let root = tmp_dir("watcher");
        let apps_root = root.join("Applications");
        let xdg = root.join("xdg");
        fs::create_dir_all(&apps_root).unwrap();

        let make_app = |bundle_dir: &Path, bundle_id: &str, name: &str| {
            let contents = bundle_dir.join("Contents");
            fs::create_dir_all(&contents).unwrap();
            let plist = format!(
                "<plist version=\"1.0\"><dict>\
                 <key>CFBundleIdentifier</key><string>{bundle_id}</string>\
                 <key>CFBundleName</key><string>{name}</string>\
                 </dict></plist>"
            );
            fs::write(contents.join("Info.plist"), plist).unwrap();
        };

        let app1 = apps_root.join("App1.app");
        make_app(&app1, "com.example.WatchOne", "Watch One");

        let mut syncer = MacAppSyncer::new(
            vec![apps_root.clone()],
            xdg.clone(),
            "wc-macos-app-launch".into(),
        );
        let init = syncer.sync_if_changed().unwrap();
        assert_eq!(init.sync.written_desktop, 3);

        let wakeups = Arc::new(AtomicUsize::new(0));
        let wakeups_cb = Arc::clone(&wakeups);
        let watcher = spawn_dir_watcher(
            "test-macos-app-watch",
            vec![apps_root.clone()],
            true,
            move || {
                wakeups_cb.fetch_add(1, Ordering::AcqRel);
                let _ = syncer.sync_if_changed();
            },
        )
        .unwrap();

        // While idle, zero wakeups occur.
        thread::sleep(Duration::from_millis(250));
        assert_eq!(
            wakeups.load(Ordering::Acquire),
            0,
            "idle watcher must not wake without filesystem changes"
        );

        // Adding App2 triggers event-driven sync promptly.
        let app2 = apps_root.join("App2.app");
        make_app(&app2, "com.example.WatchTwo", "Watch Two");
        let desktop2 = xdg.join("applications/macos-com.example.WatchTwo.desktop");
        let deadline = Instant::now() + Duration::from_secs(3);
        while !desktop2.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(desktop2.exists(), "watcher did not sync newly added app");

        // Removing App1 removes its .desktop file promptly.
        fs::remove_dir_all(&app1).unwrap();
        let desktop1 = xdg.join("applications/macos-com.example.WatchOne.desktop");
        let deadline = Instant::now() + Duration::from_secs(3);
        while desktop1.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(!desktop1.exists(), "watcher did not prune removed app");

        watcher.stop();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn excludes_waycompose_mirror_loop_bundles_and_prunes_stale_desktops() {
        let root = tmp_dir("mirror-loop");
        let user_apps = root.join("home").join("Applications");
        let sys_apps = root.join("SystemApplications");
        let xdg = root.join("xdg");
        fs::create_dir_all(&user_apps).unwrap();
        fs::create_dir_all(&sys_apps).unwrap();

        let write_bundle = |path: &Path, bundle_id: &str, name: &str, exec: &str, managed: bool| {
            let contents = path.join("Contents");
            fs::create_dir_all(&contents).unwrap();
            let managed_tag = if managed {
                "<key>WaycomposeManaged</key><true/>"
            } else {
                ""
            };
            let plist = format!(
                "<plist version=\"1.0\"><dict>\
                 <key>CFBundleIdentifier</key><string>{bundle_id}</string>\
                 <key>CFBundleName</key><string>{name}</string>\
                 <key>CFBundleExecutable</key><string>{exec}</string>\
                 {managed_tag}\
                 </dict></plist>"
            );
            fs::write(contents.join("Info.plist"), plist).unwrap();
        };

        // Mirrored Linux apps & Waycompose internals that MUST be excluded:
        write_bundle(
            &user_apps.join("Waycompose Apps").join("Firefox.app"),
            "org.mozilla.firefox",
            "Firefox",
            "wc-hl-face",
            true,
        );
        write_bundle(
            &user_apps.join("Linux").join("CopyQ.app"),
            "com.github.hluk.copyq",
            "CopyQ",
            "CopyQ",
            false,
        );
        write_bundle(
            &user_apps.join("wc-ui-agent.app"),
            "com.example.UiAgent",
            "wc-ui-agent",
            "wc-ui-agent",
            false,
        );
        write_bundle(
            &user_apps.join("Waycompose.app"),
            "org.waycompose.app",
            "Waycompose",
            "sv-guest",
            false,
        );
        write_bundle(
            &user_apps.join("CustomHelper.app"),
            "com.waycompose.helper",
            "CustomHelper",
            "CustomHelper",
            false,
        );
        write_bundle(
            &user_apps.join("FaceProxy.app"),
            "org.example.face",
            "FaceProxy",
            "wc-hl-face",
            false,
        );
        // Real macOS apps that MUST be kept:
        write_bundle(
            &sys_apps.join("Safari.app"),
            "com.apple.Safari",
            "Safari",
            "Safari",
            false,
        );
        write_bundle(
            &sys_apps.join("Notes.app"),
            "com.apple.Notes",
            "Notes",
            "Notes",
            false,
        );
        write_bundle(
            &sys_apps.join("Calculator.app"),
            "com.apple.calculator",
            "Calculator",
            "Calculator",
            false,
        );

        let found = scan_app_dirs(&[user_apps.clone(), sys_apps.clone()]);
        let ids: Vec<&str> = found.iter().map(|a| a.bundle_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["com.apple.calculator", "com.apple.Notes", "com.apple.Safari"],
            "only genuine macOS apps must survive scan_app_dirs"
        );

        // Pre-seed stale macos-org.waycompose.*.desktop + icon files from earlier runs.
        let apps_dir = xdg.join("applications");
        let icons_dir = xdg.join("icons/hicolor/256x256/apps");
        fs::create_dir_all(&apps_dir).unwrap();
        fs::create_dir_all(&icons_dir).unwrap();
        fs::write(
            apps_dir.join("macos-org.waycompose.hl-app.firefox.desktop"),
            "stale",
        )
        .unwrap();
        fs::write(
            apps_dir.join("macos-com.waycompose.helper.desktop"),
            "stale",
        )
        .unwrap();
        fs::write(
            icons_dir.join("macos-org.waycompose.hl-app.firefox.png"),
            "stale",
        )
        .unwrap();

        let mut syncer = MacAppSyncer::new(
            vec![user_apps, sys_apps],
            xdg.clone(),
            "/usr/bin/wc-macos-app-launch".into(),
        );
        let stats = syncer.sync_if_changed().unwrap();
        assert!(!stats.skipped);
        assert_eq!(stats.sync.total_apps, 3);
        assert_eq!(stats.sync.removed_desktop, 2);
        assert_eq!(stats.sync.removed_icons, 1);

        // Stale waycompose mirror entries are pruned.
        assert!(!apps_dir.join("macos-org.waycompose.hl-app.firefox.desktop").exists());
        assert!(!apps_dir.join("macos-com.waycompose.helper.desktop").exists());
        assert!(!icons_dir.join("macos-org.waycompose.hl-app.firefox.png").exists());

        // Real macOS apps + synthetic Safari entries are present.
        assert!(apps_dir.join("macos-com.apple.Safari.desktop").exists());
        assert!(apps_dir.join("macos-com.apple.Notes.desktop").exists());
        assert!(apps_dir.join("macos-com.apple.calculator.desktop").exists());
        assert!(apps_dir.join("waycompose-safari-passthrough.desktop").exists());
        assert!(apps_dir.join("waycompose-safari-webkit.desktop").exists());

        // Direct sync_desktop_entries also rejects org.waycompose.* if passed manually.
        let bogus = vec![MacAppInfo {
            bundle_id: "org.waycompose.hl-app.copyq".into(),
            name: "CopyQ".into(),
            display_name: None,
            app_path: PathBuf::from("/Users/test/Applications/Waycompose Apps/CopyQ.app"),
            executable: Some("wc-hl-face".into()),
            icon_file: None,
            categories: vec![],
            mime_types: vec![],
            no_display: false,
        }];
        let direct_stats =
            sync_desktop_entries(&bogus, &xdg, "/usr/bin/wc-macos-app-launch").unwrap();
        assert_eq!(direct_stats.total_apps, 0);
        assert!(!apps_dir.join("macos-org.waycompose.hl-app.copyq.desktop").exists());
        assert!(apps_dir.join("waycompose-safari-webkit.desktop").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_cfbundle_url_types_and_expanded_document_types() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleIdentifier</key><string>org.mozilla.Thunderbird</string>
    <key>CFBundleName</key><string>Thunderbird</string>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleTypeRole</key><string>Editor</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>MAILTO</string>
                <string>tel</string>
                <string>sms</string>
                <string>webcal+ssl</string>
                <string>123bad</string>
                <string>bad scheme</string>
                <string>javascript</string>
                <string>file</string>
                <string>data</string>
            </array>
        </dict>
        <dict>
            <key>CFBundleTypeRole</key><string>None</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>ignoredscheme</string>
            </array>
        </dict>
    </array>
    <key>CFBundleDocumentTypes</key>
    <array>
        <dict>
            <key>LSItemContentTypes</key>
            <array>
                <string>com.apple.mail.email</string>
                <string>com.apple.ical.ics</string>
                <string>public.vcard</string>
                <string>org.webmproject.webm</string>
                <string>org.matroska.mkv</string>
                <string>org.xiph.ogg-audio</string>
            </array>
            <key>CFBundleTypeExtensions</key>
            <array>
                <string>xhtml</string>
                <string>flac</string>
                <string>m4a</string>
            </array>
        </dict>
    </array>
</dict></plist>"#;

        let info = parse_info_plist(xml.as_bytes()).unwrap();
        assert!(info.mime_types.contains(&"x-scheme-handler/mailto".to_string()));
        assert!(info.mime_types.contains(&"x-scheme-handler/tel".to_string()));
        assert!(info.mime_types.contains(&"x-scheme-handler/sms".to_string()));
        assert!(info.mime_types.contains(&"x-scheme-handler/webcal+ssl".to_string()));
        assert!(!info.mime_types.iter().any(|m| m.contains("123bad")));
        assert!(!info.mime_types.iter().any(|m| m.contains("bad scheme")));
        assert!(!info.mime_types.iter().any(|m| m.contains("javascript")));
        assert!(!info.mime_types.iter().any(|m| m.contains("x-scheme-handler/file")));
        assert!(!info.mime_types.iter().any(|m| m.contains("x-scheme-handler/data")));
        assert!(!info.mime_types.iter().any(|m| m.contains("ignoredscheme")));

        // Expanded document UTIs and extensions.
        for expected in [
            "message/rfc822",
            "text/calendar",
            "text/vcard",
            "video/webm",
            "video/x-matroska",
            "audio/ogg",
            "application/xhtml+xml",
            "audio/flac",
            "audio/mp4",
        ] {
            assert!(
                info.mime_types.iter().any(|m| m == expected),
                "missing expected MIME type {expected} in {:?}",
                info.mime_types
            );
        }

        // Inferred KDE/GNOME Default Applications categories from URL schemes & MIME types.
        for cat in [
            "Network",
            "Email",
            "Telephony",
            "InstantMessaging",
            "Office",
            "Calendar",
            "ContactManagement",
        ] {
            assert!(
                info.categories.iter().any(|c| c == cat),
                "missing inferred category {cat} in {:?}",
                info.categories
            );
        }

        // Also verify third-party browser gets WebBrowser inferred from http+https.
        let browser_xml = br#"<plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>org.mozilla.firefox</string>
            <key>CFBundleName</key><string>Firefox</string>
            <key>CFBundleURLTypes</key><array><dict>
                <key>CFBundleURLSchemes</key><array>
                    <string>http</string><string>https</string>
                </array>
            </dict></array>
        </dict></plist>"#;
        let browser = parse_info_plist(browser_xml).unwrap();
        assert!(browser.mime_types.contains(&"x-scheme-handler/http".to_string()));
        assert!(browser.mime_types.contains(&"x-scheme-handler/https".to_string()));
        assert!(browser.categories.contains(&"Network".to_string()));
        assert!(browser.categories.contains(&"WebBrowser".to_string()));
    }

    #[test]
    fn builtin_macos_system_app_enrichment_for_kde_and_gnome_pickers() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            (
                "com.apple.mail",
                &["x-scheme-handler/mailto", "message/rfc822"],
                &["Network", "Email"],
            ),
            (
                "com.apple.FaceTime",
                &[
                    "x-scheme-handler/tel",
                    "x-scheme-handler/callto",
                    "x-scheme-handler/facetime",
                    "x-scheme-handler/facetime-audio",
                ],
                &["Network", "Telephony"],
            ),
            (
                "com.apple.Phone",
                &["x-scheme-handler/tel", "x-scheme-handler/callto"],
                &["Network", "Telephony"],
            ),
            (
                "com.apple.MobileSMS",
                &[
                    "x-scheme-handler/sms",
                    "x-scheme-handler/smsto",
                    "x-scheme-handler/imessage",
                ],
                &["Network", "InstantMessaging"],
            ),
            (
                "com.apple.Safari",
                &[
                    "x-scheme-handler/http",
                    "x-scheme-handler/https",
                    "text/html",
                    "application/xhtml+xml",
                ],
                &["Network", "WebBrowser"],
            ),
            (
                "com.apple.iCal",
                &["x-scheme-handler/webcal", "text/calendar"],
                &["Office", "Calendar"],
            ),
            (
                "com.apple.AddressBook",
                &["text/vcard", "text/x-vcard"],
                &["Office", "ContactManagement"],
            ),
            (
                "com.apple.Maps",
                &["x-scheme-handler/geo", "x-scheme-handler/maps"],
                &["Utility", "Maps"],
            ),
        ];

        for &(bundle_id, expected_mimes, expected_cats) in cases {
            let plist = format!(
                "<plist version=\"1.0\"><dict>\
                 <key>CFBundleIdentifier</key><string>{bundle_id}</string>\
                 <key>CFBundleName</key><string>{bundle_id}</string>\
                 </dict></plist>"
            );
            let info = parse_info_plist(plist.as_bytes()).unwrap();
            for &m in expected_mimes {
                assert!(
                    info.mime_types.iter().any(|x| x == m),
                    "{bundle_id} missing MIME {m}: {:?}",
                    info.mime_types
                );
            }
            for &c in expected_cats {
                assert!(
                    info.categories.iter().any(|x| x == c),
                    "{bundle_id} missing category {c}: {:?}",
                    info.categories
                );
            }
            let desktop = format_desktop_entry(&info, "wc-macos-app-launch", "icon");
            for &m in expected_mimes {
                assert!(desktop.contains(&format!("{m};")), "{bundle_id} desktop missing {m}");
            }
            for &c in expected_cats {
                assert!(desktop.contains(&format!("{c};")), "{bundle_id} desktop missing {c}");
            }
        }
    }

    #[test]
    fn generates_mimeinfo_cache_and_non_destructive_mimeapps_list() {
        let root = tmp_dir("mime-bridge");
        let xdg = root.join("xdg");
        let apps_dir = xdg.join("applications");

        let make_app = |bundle_id: &str, name: &str| MacAppInfo {
            bundle_id: bundle_id.to_string(),
            name: name.to_string(),
            display_name: None,
            app_path: PathBuf::from(format!("/System/Applications/{name}.app")),
            executable: Some(name.to_string()),
            icon_file: None,
            categories: Vec::new(),
            mime_types: Vec::new(),
            no_display: false,
        };

        let apps = vec![
            make_app("com.apple.mail", "Mail"),
            make_app("com.apple.FaceTime", "FaceTime"),
            make_app("com.apple.MobileSMS", "Messages"),
            make_app("com.apple.iCal", "Calendar"),
            make_app("com.apple.Maps", "Maps"),
            make_app("com.apple.Safari", "Safari"),
            MacAppInfo {
                bundle_id: "com.readdle.smartemail-Mac".to_string(),
                name: "Spark".to_string(),
                display_name: None,
                app_path: PathBuf::from("/Applications/Spark.app"),
                executable: Some("Spark".to_string()),
                icon_file: None,
                categories: Vec::new(),
                mime_types: vec!["x-scheme-handler/mailto".to_string()],
                no_display: false,
            },
        ];

        sync_desktop_entries(&apps, &xdg, "/usr/bin/wc-macos-app-launch").unwrap();

        // 1. Verify exact freedesktop [MIME Cache] format in mimeinfo.cache.
        let cache = fs::read_to_string(apps_dir.join("mimeinfo.cache")).unwrap();
        assert!(cache.starts_with("[MIME Cache]\n"));
        assert!(cache.contains(
            "x-scheme-handler/mailto=macos-com.apple.mail.desktop;macos-com.readdle.smartemail-Mac.desktop;\n"
        ));
        assert!(cache.contains("x-scheme-handler/tel=macos-com.apple.FaceTime.desktop;\n"));
        assert!(cache.contains("x-scheme-handler/callto=macos-com.apple.FaceTime.desktop;\n"));
        assert!(cache.contains("x-scheme-handler/facetime=macos-com.apple.FaceTime.desktop;\n"));
        assert!(cache.contains("x-scheme-handler/sms=macos-com.apple.MobileSMS.desktop;\n"));
        assert!(cache.contains("x-scheme-handler/webcal=macos-com.apple.iCal.desktop;\n"));
        assert!(cache.contains("x-scheme-handler/geo=macos-com.apple.Maps.desktop;\n"));
        assert!(cache.contains(
            "x-scheme-handler/http=macos-com.apple.Safari.desktop;waycompose-safari-passthrough.desktop;waycompose-safari-webkit.desktop;\n"
        ));

        // 2. Verify default mimeapps.list seeded fallback macOS handlers.
        let mimeapps = fs::read_to_string(apps_dir.join("mimeapps.list")).unwrap();
        assert!(mimeapps.contains("[Default Applications]\n"));
        assert!(mimeapps.contains("x-scheme-handler/mailto=macos-com.apple.mail.desktop;\n"));
        assert!(mimeapps.contains("x-scheme-handler/tel=macos-com.apple.FaceTime.desktop;\n"));
        assert!(mimeapps.contains("x-scheme-handler/callto=macos-com.apple.FaceTime.desktop;\n"));
        assert!(mimeapps.contains("x-scheme-handler/facetime=macos-com.apple.FaceTime.desktop;\n"));
        assert!(mimeapps.contains("x-scheme-handler/sms=macos-com.apple.MobileSMS.desktop;\n"));
        assert!(mimeapps.contains("x-scheme-handler/webcal=macos-com.apple.iCal.desktop;\n"));
        assert!(mimeapps.contains("x-scheme-handler/geo=macos-com.apple.Maps.desktop;\n"));
        assert!(!mimeapps.contains("x-scheme-handler/http="));

        // 3. Verify LaunchServices resolver picks user's macOS default mail app (Spark).
        let app_refs: Vec<&MacAppInfo> = apps.iter().collect();
        let keep: BTreeSet<String> = apps
            .iter()
            .map(|a| format!("macos-{}.desktop", sanitize_bundle_id(&a.bundle_id)))
            .collect();
        let changed = sync_default_mimeapps_with_resolver(&apps_dir, &app_refs, &keep, |scheme| {
            if scheme == "mailto" {
                Some("com.readdle.smartemail-Mac".to_string())
            } else {
                None
            }
        })
        .unwrap();
        assert!(changed);
        let mimeapps_spark = fs::read_to_string(apps_dir.join("mimeapps.list")).unwrap();
        assert!(mimeapps_spark
            .contains("x-scheme-handler/mailto=macos-com.readdle.smartemail-Mac.desktop;\n"));
        assert!(mimeapps_spark.contains("x-scheme-handler/tel=macos-com.apple.FaceTime.desktop;\n"));

        // 4. Non-destructive check: pre-existing user/admin mimeapps.list entries are NEVER overwritten.
        let user_dir = root.join("user-mimeapps");
        fs::create_dir_all(&user_dir).unwrap();
        fs::write(
            user_dir.join("mimeapps.list"),
            "[Default Applications]\n\
             x-scheme-handler/mailto=org.mozilla.Thunderbird.desktop;\n\
             x-scheme-handler/tel=org.kde.kdeconnect.handler.desktop;\n\
             \n\
             [Added Associations]\n\
             application/pdf=okular.desktop;\n",
        )
        .unwrap();
        sync_default_mimeapps_with_resolver(&user_dir, &app_refs, &keep, |scheme| match scheme {
            "mailto" => Some("com.apple.mail".to_string()),
            "tel" => Some("com.apple.FaceTime".to_string()),
            _ => None,
        })
        .unwrap();
        let preserved = fs::read_to_string(user_dir.join("mimeapps.list")).unwrap();
        assert!(preserved.contains("x-scheme-handler/mailto=org.mozilla.Thunderbird.desktop;\n"));
        assert!(preserved.contains("x-scheme-handler/tel=org.kde.kdeconnect.handler.desktop;\n"));
        assert!(!preserved.contains("x-scheme-handler/mailto=macos-"));
        assert!(!preserved.contains("x-scheme-handler/tel=macos-"));
        // Missing schemes ARE seeded cleanly alongside preserved user entries & sections.
        assert!(preserved.contains("x-scheme-handler/sms=macos-com.apple.MobileSMS.desktop;\n"));
        assert!(preserved.contains("x-scheme-handler/webcal=macos-com.apple.iCal.desktop;\n"));
        assert!(preserved.contains("x-scheme-handler/geo=macos-com.apple.Maps.desktop;\n"));
        assert!(preserved.contains("[Added Associations]\napplication/pdf=okular.desktop;\n"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_desktop_entries_writes_both_config_and_data_mimeapps_without_clobbering_user_overrides()
    {
        let root = tmp_dir("mime-both-locations");
        let fake_home = root.join("home");
        let xdg_data = fake_home.join(".local").join("share");
        let xdg_config = fake_home.join(".config");

        let make_app = |bundle_id: &str, name: &str| MacAppInfo {
            bundle_id: bundle_id.to_string(),
            name: name.to_string(),
            display_name: None,
            app_path: PathBuf::from(format!("/System/Applications/{name}.app")),
            executable: Some(name.to_string()),
            icon_file: None,
            categories: Vec::new(),
            mime_types: Vec::new(),
            no_display: false,
        };

        let apps = vec![
            make_app("com.apple.mail", "Mail"),
            make_app("com.apple.FaceTime", "FaceTime"),
            make_app("com.apple.MobileSMS", "Messages"),
        ];

        // 1. Fresh home (~/.local/share): writes BOTH ~/.config/mimeapps.list and
        //    ~/.local/share/applications/mimeapps.list.
        sync_desktop_entries(&apps, &xdg_data, "/usr/bin/wc-macos-app-launch").unwrap();

        let data_mimeapps =
            fs::read_to_string(xdg_data.join("applications").join("mimeapps.list")).unwrap();
        let cfg_mimeapps = fs::read_to_string(xdg_config.join("mimeapps.list")).unwrap();
        for (label, content) in [("data", &data_mimeapps), ("config", &cfg_mimeapps)] {
            assert!(
                content.contains("x-scheme-handler/mailto=macos-com.apple.mail.desktop;\n"),
                "{label} missing mailto: {content}"
            );
            assert!(
                content.contains("x-scheme-handler/tel=macos-com.apple.FaceTime.desktop;\n"),
                "{label} missing tel: {content}"
            );
            assert!(
                content.contains("x-scheme-handler/sms=macos-com.apple.MobileSMS.desktop;\n"),
                "{label} missing sms: {content}"
            );
        }

        // 2. Explicit custom XDG_CONFIG_HOME with an existing user override for mailto:
        //    preserves user's Thunderbird override while seeding missing tel/sms handlers.
        let custom_cfg = root.join("custom-xdg-config");
        fs::create_dir_all(&custom_cfg).unwrap();
        fs::write(
            custom_cfg.join("mimeapps.list"),
            "[Default Applications]\n\
             x-scheme-handler/mailto=org.mozilla.Thunderbird.desktop;\n",
        )
        .unwrap();
        sync_desktop_entries_with_config(
            &apps,
            &xdg_data,
            Some(&custom_cfg),
            "/usr/bin/wc-macos-app-launch",
        )
        .unwrap();
        let updated_cfg = fs::read_to_string(custom_cfg.join("mimeapps.list")).unwrap();
        assert!(
            updated_cfg.contains("x-scheme-handler/mailto=org.mozilla.Thunderbird.desktop;\n"),
            "user override must not be clobbered: {updated_cfg}"
        );
        assert!(
            !updated_cfg.contains("x-scheme-handler/mailto=macos-com.apple.mail.desktop;"),
            "must not overwrite user mailto: {updated_cfg}"
        );
        assert!(
            updated_cfg.contains("x-scheme-handler/tel=macos-com.apple.FaceTime.desktop;\n"),
            "missing tel should be seeded: {updated_cfg}"
        );
        assert!(
            updated_cfg.contains("x-scheme-handler/sms=macos-com.apple.MobileSMS.desktop;\n"),
            "missing sms should be seeded: {updated_cfg}"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
