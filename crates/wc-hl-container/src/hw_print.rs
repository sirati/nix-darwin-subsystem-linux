//! Native "Print via macOS" IPP 1.1/2.0 / CUPS Unix-socket print bridge.
//!
//! Exposes a single virtual CUPS printer (URL slug `Print-via-macOS`,
//! localized display name e.g. `"Print via macOS"` with zero underscores) over
//! an `AF_UNIX` stream socket (`0600`, peer-UID authenticated via `getpeereid`
//! / `SO_PEERCRED`).
//!
//! Design goals:
//! - Pure Rust HTTP/1.1 + IPP 1.1/2.0 encoder/decoder (no external crates).
//! - Supports `Content-Length`, `Transfer-Encoding: chunked`, `Expect: 100-continue`,
//!   HTTP keep-alive, and `GET /printers/<slug>.ppd` (including percent-encoded
//!   spaces and legacy `Print_via_macOS`).
//! - Zero idle polling (`0.0%` idle CPU): the accept loop sleeps in `poll(2)`
//!   with an infinite timeout until a client connects or shutdown is signaled.
//! - Spools print jobs with `0600` permissions and, on macOS, opens the native
//!   macOS Print dialog via a short-lived `--print-dialog` subprocess (or falls
//!   back to Preview for non-PDF documents).

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wc_unix_ipc::{PollEntry, i18n, poll_fds};

use crate::protocol::peer_uid;

pub const PRINTER_SLUG: &str = "Print-via-macOS";
pub const PRINTER_NAME: &str = "Print via macOS";
pub const PRINTER_INFO: &str = "Print via macOS";
pub const PRINTER_LOCATION: &str = "macOS";
pub const PRINTER_MAKE_AND_MODEL: &str = "Print via macOS";
pub const PRINTER_URI: &str = "ipp://localhost/printers/Print-via-macOS";
pub const PRINTER_UUID: &str = "urn:uuid:77617963-6f6d-706f-7365-7072696e7401";
pub const PRINTER_DEVICE_URI: &str = "macos-print://localhost";
pub const PRINTER_PPD_PATH: &str = "/printers/Print-via-macOS.ppd";

/// Return the localized printer display name (zero underscores across all 50
/// supported locales, e.g. `"Print via macOS"`, `"Über macOS drucken"`,
/// `"通过 macOS 打印"`).
pub fn localized_printer_name() -> &'static str {
    i18n::tr("print.printer_name")
}

/// Render a valid CUPS PDF PPD using `display_name` for `*Product`,
/// `*ModelName`, `*ShortNickName`, and `*NickName`.
pub fn render_ppd_for_name(display_name: &str) -> String {
    let safe: String = display_name
        .chars()
        .filter(|&c| c != '"' && c != '\r' && c != '\n')
        .collect();
    let name = if safe.is_empty() {
        PRINTER_NAME
    } else {
        safe.as_str()
    };
    format!(
        "*PPD-Adobe: \"4.3\"\n\
         *FormatVersion: \"4.3\"\n\
         *FileVersion: \"1.0\"\n\
         *LanguageVersion: English\n\
         *LanguageEncoding: UTF-8\n\
         *PCFileName: \"MACOSPDF.PPD\"\n\
         *Manufacturer: \"Waycompose\"\n\
         *Product: \"({name})\"\n\
         *ModelName: \"{name}\"\n\
         *ShortNickName: \"{name}\"\n\
         *NickName: \"{name}\"\n\
         *PSVersion: \"(3010.000) 0\"\n\
         *LanguageLevel: \"3\"\n\
         *ColorDevice: True\n\
         *DefaultColorSpace: RGB\n\
         *FileSystem: False\n\
         *Throughput: \"1\"\n\
         *TTRasterizer: Type42\n\
         *cupsVersion: 2.4\n\
         *cupsModelNumber: 0\n\
         *cupsManualCopies: False\n\
         *cupsFilter2: \"application/pdf application/pdf 0 -\"\n\
         \n\
         *OpenUI *PageSize/Media Size: PickOne\n\
         *OrderDependency: 10 AnySetup *PageSize\n\
         *DefaultPageSize: A4\n\
         *PageSize Letter/US Letter: \"<</PageSize[612 792]/ImagingBBox null>>setpagedevice\"\n\
         *PageSize A4/A4: \"<</PageSize[595 842]/ImagingBBox null>>setpagedevice\"\n\
         *PageSize Legal/US Legal: \"<</PageSize[612 1008]/ImagingBBox null>>setpagedevice\"\n\
         *CloseUI: *PageSize\n\
         \n\
         *OpenUI *PageRegion/Media Size: PickOne\n\
         *OrderDependency: 10 AnySetup *PageRegion\n\
         *DefaultPageRegion: A4\n\
         *PageRegion Letter/US Letter: \"<</PageSize[612 792]/ImagingBBox null>>setpagedevice\"\n\
         *PageRegion A4/A4: \"<</PageSize[595 842]/ImagingBBox null>>setpagedevice\"\n\
         *PageRegion Legal/US Legal: \"<</PageSize[612 1008]/ImagingBBox null>>setpagedevice\"\n\
         *CloseUI: *PageRegion\n\
         \n\
         *DefaultImageableArea: A4\n\
         *ImageableArea Letter/US Letter: \"0 0 612 792\"\n\
         *ImageableArea A4/A4: \"0 0 595 842\"\n\
         *ImageableArea Legal/US Legal: \"0 0 612 1008\"\n\
         \n\
         *DefaultPaperDimension: A4\n\
         *PaperDimension Letter/US Letter: \"612 792\"\n\
         *PaperDimension A4/A4: \"595 842\"\n\
         *PaperDimension Legal/US Legal: \"612 1008\"\n\
         \n\
         *OpenUI *Duplex/Two-Sided: PickOne\n\
         *OrderDependency: 10 AnySetup *Duplex\n\
         *DefaultDuplex: None\n\
         *Duplex None/Off: \"<</Duplex false>>setpagedevice\"\n\
         *Duplex DuplexNoTumble/Long-Edge Binding: \"<</Duplex true/Tumble false>>setpagedevice\"\n\
         *Duplex DuplexTumble/Short-Edge Binding: \"<</Duplex true/Tumble true>>setpagedevice\"\n\
         *CloseUI: *Duplex\n\
         \n\
         *OpenUI *ColorModel/Color Mode: PickOne\n\
         *OrderDependency: 10 AnySetup *ColorModel\n\
         *DefaultColorModel: RGB\n\
         *ColorModel RGB/Color: \"<</ProcessColorModel /DeviceRGB>>setpagedevice\"\n\
         *ColorModel Gray/Grayscale: \"<</ProcessColorModel /DeviceGray>>setpagedevice\"\n\
         *CloseUI: *ColorModel\n"
    )
}

/// Render the CUPS PDF PPD localized to the active process locale.
pub fn render_localized_ppd() -> String {
    render_ppd_for_name(localized_printer_name())
}

/// CUPS `printer-type` bitmask: local + B&W + color + duplex + copies + collate.
/// Deliberately excludes remote/discovered flags so GTK/Qt/Firefox treat it as a
/// ready local queue.
pub const PRINTER_TYPE_FLAGS: i32 = 0x0000_901C;

// IPP operation IDs (RFC 8011 + CUPS extensions).
pub const OP_PRINT_JOB: u16 = 0x0002;
pub const OP_VALIDATE_JOB: u16 = 0x0004;
pub const OP_CREATE_JOB: u16 = 0x0005;
pub const OP_SEND_DOCUMENT: u16 = 0x0006;
pub const OP_CANCEL_JOB: u16 = 0x0008;
pub const OP_GET_JOB_ATTRIBUTES: u16 = 0x0009;
pub const OP_GET_JOBS: u16 = 0x000A;
pub const OP_GET_PRINTER_ATTRIBUTES: u16 = 0x000B;
pub const OP_CUPS_GET_DEFAULT: u16 = 0x4001;
pub const OP_CUPS_GET_PRINTERS: u16 = 0x4002;
pub const OP_CUPS_GET_CLASSES: u16 = 0x4005;

// IPP status codes (RFC 8011).
pub const STATUS_OK: u16 = 0x0000;
pub const STATUS_CLIENT_ERROR_BAD_REQUEST: u16 = 0x0400;
pub const STATUS_CLIENT_ERROR_NOT_FOUND: u16 = 0x0406;
pub const STATUS_CLIENT_ERROR_NOT_POSSIBLE: u16 = 0x040E;
pub const STATUS_SERVER_ERROR_INTERNAL_ERROR: u16 = 0x0500;
pub const STATUS_SERVER_ERROR_OPERATION_NOT_SUPPORTED: u16 = 0x0501;

// IPP delimiter tags (RFC 8010).
pub const TAG_OPERATION_ATTRIBUTES: u8 = 0x01;
pub const TAG_JOB_ATTRIBUTES: u8 = 0x02;
pub const TAG_END_OF_ATTRIBUTES: u8 = 0x03;
pub const TAG_PRINTER_ATTRIBUTES: u8 = 0x04;
pub const TAG_UNSUPPORTED_ATTRIBUTES: u8 = 0x05;

// IPP value tags (RFC 8010).
pub const TAG_INTEGER: u8 = 0x21;
pub const TAG_BOOLEAN: u8 = 0x22;
pub const TAG_ENUM: u8 = 0x23;
pub const TAG_OCTET_STRING: u8 = 0x30;
pub const TAG_RANGE_OF_INTEGER: u8 = 0x33;
pub const TAG_TEXT_WITH_LANGUAGE: u8 = 0x35;
pub const TAG_NAME_WITH_LANGUAGE: u8 = 0x36;
pub const TAG_TEXT_WITHOUT_LANGUAGE: u8 = 0x41;
pub const TAG_NAME_WITHOUT_LANGUAGE: u8 = 0x42;
pub const TAG_KEYWORD: u8 = 0x44;
pub const TAG_URI: u8 = 0x45;
pub const TAG_CHARSET: u8 = 0x47;
pub const TAG_NATURAL_LANGUAGE: u8 = 0x48;
pub const TAG_MIME_MEDIA_TYPE: u8 = 0x49;

// IPP printer and job states (RFC 8011).
pub const PRINTER_STATE_IDLE: i32 = 3;
pub const JOB_STATE_PENDING: i32 = 3;
pub const JOB_STATE_PENDING_HELD: i32 = 4;
pub const JOB_STATE_PROCESSING: i32 = 5;
pub const JOB_STATE_CANCELED: i32 = 7;
pub const JOB_STATE_ABORTED: i32 = 8;
pub const JOB_STATE_COMPLETED: i32 = 9;

const SUPPORTED_OPERATIONS: &[i32] = &[
    OP_PRINT_JOB as i32,
    OP_VALIDATE_JOB as i32,
    OP_CREATE_JOB as i32,
    OP_SEND_DOCUMENT as i32,
    OP_CANCEL_JOB as i32,
    OP_GET_JOB_ATTRIBUTES as i32,
    OP_GET_JOBS as i32,
    OP_GET_PRINTER_ATTRIBUTES as i32,
    OP_CUPS_GET_DEFAULT as i32,
    OP_CUPS_GET_PRINTERS as i32,
];

const SUPPORTED_FORMATS: &[&str] = &[
    "application/pdf",
    "application/postscript",
    "image/png",
    "image/jpeg",
    "text/plain",
    "application/octet-stream",
];

const SUPPORTED_MEDIA: &[&str] = &[
    "iso_a4_210x297mm",
    "na_letter_8.5x11in",
    "na_legal_8.5x14in",
];

const SUPPORTED_SIDES: &[&str] = &[
    "one-sided",
    "two-sided-long-edge",
    "two-sided-short-edge",
];

const MAX_HTTP_HEADER_LINE: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_HTTP_BODY_BYTES: usize = 256 * 1024 * 1024;
const MAX_IPP_ATTRS_BYTES: usize = 4 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
pub const DEFAULT_SPOOL_QUOTA_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_CONCURRENT_PRINT_DIALOGS: usize = 1;
pub const MAX_PRINT_DIALOGS_PER_WINDOW: usize = 3;
pub const PRINT_DIALOG_RATE_WINDOW: Duration = Duration::from_secs(30);
pub const PREVIEW_CLEANUP_TTL: Duration = Duration::from_secs(10 * 60);
pub const STALE_SPOOL_MAX_AGE: Duration = Duration::from_secs(60 * 60);
const MAX_ACTIVE_CONNECTIONS: usize = 32;
const MAX_RETAINED_JOBS: usize = 256;
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(30);

static SPOOL_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Minimal valid PDF PPD advertised at `/printers/Print_via_macOS.ppd`.
pub const MINIMAL_PDF_PPD: &str = "\
*PPD-Adobe: \"4.3\"
*FormatVersion: \"4.3\"
*FileVersion: \"1.0\"
*LanguageVersion: English
*LanguageEncoding: ISOLatin1
*PCFileName: \"MACOSPDF.PPD\"
*Manufacturer: \"Waycompose\"
*Product: \"(Print via macOS)\"
*ModelName: \"Print via macOS\"
*ShortNickName: \"Print via macOS\"
*NickName: \"Print via macOS\"
*PSVersion: \"(3010.000) 0\"
*LanguageLevel: \"3\"
*ColorDevice: True
*DefaultColorSpace: RGB
*FileSystem: False
*Throughput: \"1\"
*TTRasterizer: Type42
*cupsVersion: 2.4
*cupsModelNumber: 0
*cupsManualCopies: False
*cupsFilter2: \"application/pdf application/pdf 0 -\"

*OpenUI *PageSize/Media Size: PickOne
*OrderDependency: 10 AnySetup *PageSize
*DefaultPageSize: A4
*PageSize Letter/US Letter: \"<</PageSize[612 792]/ImagingBBox null>>setpagedevice\"
*PageSize A4/A4: \"<</PageSize[595 842]/ImagingBBox null>>setpagedevice\"
*PageSize Legal/US Legal: \"<</PageSize[612 1008]/ImagingBBox null>>setpagedevice\"
*CloseUI: *PageSize

*OpenUI *PageRegion/Media Size: PickOne
*OrderDependency: 10 AnySetup *PageRegion
*DefaultPageRegion: A4
*PageRegion Letter/US Letter: \"<</PageSize[612 792]/ImagingBBox null>>setpagedevice\"
*PageRegion A4/A4: \"<</PageSize[595 842]/ImagingBBox null>>setpagedevice\"
*PageRegion Legal/US Legal: \"<</PageSize[612 1008]/ImagingBBox null>>setpagedevice\"
*CloseUI: *PageRegion

*DefaultImageableArea: A4
*ImageableArea Letter/US Letter: \"0 0 612 792\"
*ImageableArea A4/A4: \"0 0 595 842\"
*ImageableArea Legal/US Legal: \"0 0 612 1008\"

*DefaultPaperDimension: A4
*PaperDimension Letter/US Letter: \"612 792\"
*PaperDimension A4/A4: \"595 842\"
*PaperDimension Legal/US Legal: \"612 1008\"

*OpenUI *Duplex/Two-Sided: PickOne
*OrderDependency: 10 AnySetup *Duplex
*DefaultDuplex: None
*Duplex None/Off: \"<</Duplex false>>setpagedevice\"
*Duplex DuplexNoTumble/Long-Edge Binding: \"<</Duplex true/Tumble false>>setpagedevice\"
*Duplex DuplexTumble/Short-Edge Binding: \"<</Duplex true/Tumble true>>setpagedevice\"
*CloseUI: *Duplex

*OpenUI *ColorModel/Color Mode: PickOne
*OrderDependency: 10 AnySetup *ColorModel
*DefaultColorModel: RGB
*ColorModel RGB/Color: \"<</ProcessColorModel /DeviceRGB>>setpagedevice\"
*ColorModel Gray/Grayscale: \"<</ProcessColorModel /DeviceGray>>setpagedevice\"
*CloseUI: *ColorModel
";

/// Completed document handed off to a [`PrintBackend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrintJobDocument {
    pub job_id: i32,
    pub job_name: String,
    pub document_format: String,
    pub document_name: Option<String>,
    pub requesting_user: Option<String>,
    pub copies: i32,
    pub sides: Option<String>,
    pub media: Option<String>,
    pub data: Vec<u8>,
}

/// Completed print job whose document payload has already been streamed to a
/// `0600` spool file on disk (avoiding full-document heap buffering).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpooledPrintJob {
    pub job_id: i32,
    pub job_name: String,
    pub document_format: String,
    pub document_name: Option<String>,
    pub requesting_user: Option<String>,
    pub copies: i32,
    pub sides: Option<String>,
    pub media: Option<String>,
    pub spool_path: PathBuf,
    pub bytes_len: u64,
    pub header_prefix: [u8; 16],
    pub header_prefix_len: usize,
}

/// Error returned when submitting a finalized print job to a [`PrintBackend`].
#[derive(Debug)]
pub enum PrintSubmitError {
    /// Print UI rate limiter rejected the launch (maps to `STATUS_CLIENT_ERROR_NOT_POSSIBLE`).
    RateLimited,
    /// Spool directory disk quota exceeded (maps to `STATUS_CLIENT_ERROR_NOT_POSSIBLE`).
    QuotaExceeded,
    /// Underlying host I/O error.
    Io(io::Error),
}

impl fmt::Display for PrintSubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RateLimited => f.write_str("Print dialog rate limit exceeded"),
            Self::QuotaExceeded => f.write_str("Print spool disk quota exceeded"),
            Self::Io(err) => err.fmt(f),
        }
    }
}

impl From<io::Error> for PrintSubmitError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Platform-neutral sink for finalized IPP print jobs.
pub trait PrintBackend: Send + Sync {
    fn submit_job(&self, job: &PrintJobDocument) -> io::Result<()>;

    /// Optional spool directory where incoming IPP document payloads should be
    /// streamed directly in 64 KiB chunks.
    fn spool_dir_hint(&self) -> Option<&Path> {
        None
    }

    /// Maximum total bytes allowed in the spool directory across active jobs.
    fn spool_quota_bytes(&self) -> u64 {
        DEFAULT_SPOOL_QUOTA_BYTES
    }

    /// Prune orphaned stale spool files at server startup.
    fn sweep_stale_spool(&self) {}

    /// Submit a job whose document payload was streamed directly to disk.
    /// Default implementation reads the file for backwards compatibility with
    /// in-memory test backends like [`MockPrintBackend`] and removes the temp file.
    fn submit_spooled_job(&self, job: &SpooledPrintJob) -> Result<(), PrintSubmitError> {
        let data = fs::read(&job.spool_path)?;
        let _ = fs::remove_file(&job.spool_path);
        let doc = PrintJobDocument {
            job_id: job.job_id,
            job_name: job.job_name.clone(),
            document_format: job.document_format.clone(),
            document_name: job.document_name.clone(),
            requesting_user: job.requesting_user.clone(),
            copies: job.copies,
            sides: job.sides.clone(),
            media: job.media.clone(),
            data,
        };
        self.submit_job(&doc).map_err(PrintSubmitError::Io)
    }
}

/// Deterministic in-memory backend for unit and integration tests.
#[derive(Default)]
pub struct MockPrintBackend {
    jobs: Mutex<Vec<PrintJobDocument>>,
}

impl MockPrintBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn jobs(&self) -> Vec<PrintJobDocument> {
        self.jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn job_count(&self) -> usize {
        self.jobs.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn clear(&self) {
        self.jobs.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

impl PrintBackend for MockPrintBackend {
    fn submit_job(&self, job: &PrintJobDocument) -> io::Result<()> {
        self.jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(job.clone());
        Ok(())
    }
}

/// Optional environment variable pointing to the active desktop window bridge
/// Unix socket (`kwin-window-bridge.sock` or `gnome-window-bridge.sock`).
/// When unset or missing, printing runs in standalone native macOS mode.
pub const PRINT_BRIDGE_SOCKET_ENV: &str = "WC_PRINT_BRIDGE_SOCKET";

/// Optional environment variable pointing to `WaycomposeHardwareHelper.app`'s
/// `hw-sidecar.sock` for querying live macOS TCC permissions.
pub const HW_HELPER_SOCKET_ENV: &str = "WC_HW_HELPER_SOCKET";

const BRIDGE_RPC_TIMEOUT: Duration = Duration::from_millis(500);

/// Routing decision for launching the native macOS Print dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrintDialogRoute {
    /// Standalone mode (`WC_PRINT_BRIDGE_SOCKET` unset or socket absent):
    /// launch `--print-dialog` directly as a normal macOS window.
    StandaloneNative,
    /// Desktop compositor mode with both Accessibility and Screen Recording
    /// granted: launch `--print-dialog` and register its child PID with the
    /// window bridge so it appears inside KWin/GNOME as a managed Wayland window.
    CompositorManaged { bridge_socket: PathBuf },
    /// Desktop compositor mode with Accessibility and/or Screen Recording
    /// missing: launch `--print-dialog` natively on macOS (never proxy a blank
    /// window) and notify the window bridge to post a localized desktop
    /// notification with `[Open Settings]` actions.
    CompositorFallbackNative {
        bridge_socket: PathBuf,
        missing_permissions: Vec<String>,
    },
}

fn extract_json_string_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search = json;
    while let Some(idx) = search.find(&needle) {
        let after_key = &search[idx + needle.len()..];
        let trimmed = after_key.trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            let val_part = after_colon.trim_start();
            if let Some(rest) = val_part.strip_prefix('"')
                && let Some(end_quote) = rest.find('"')
            {
                return Some(&rest[..end_quote]);
            }
        }
        search = &search[idx + needle.len()..];
    }
    None
}

fn parse_print_permissions_reply(reply: &str) -> Option<(bool, bool)> {
    let acc = extract_json_string_field(reply, "accessibility")?;
    let scr = extract_json_string_field(reply, "screen_recording")?;
    Some((acc == "granted", scr == "granted"))
}

fn send_json_rpc_line(socket_path: &Path, line: &str) -> io::Result<String> {
    let mut stream = UnixStream::connect(socket_path)?;
    let _ = stream.set_read_timeout(Some(BRIDGE_RPC_TIMEOUT));
    let _ = stream.set_write_timeout(Some(BRIDGE_RPC_TIMEOUT));
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    let _ = reader.read_line(&mut reply)?;
    Ok(reply)
}

fn query_print_permissions(
    bridge_socket: &Path,
    hw_helper_socket: Option<&Path>,
) -> Option<(bool, bool)> {
    if let Ok(reply) = send_json_rpc_line(bridge_socket, "{\"cmd\":\"get_permissions\"}\n")
        && let Some(pair) = parse_print_permissions_reply(&reply)
    {
        return Some(pair);
    }
    if let Some(helper) = hw_helper_socket
        && helper.exists()
        && let Ok(reply) = send_json_rpc_line(helper, "{\"op\":\"tcc_permissions_status\"}\n")
        && let Some(pair) = parse_print_permissions_reply(&reply)
    {
        return Some(pair);
    }
    None
}

/// Decide how to route the macOS Print dialog based on whether a desktop
/// compositor window bridge socket exists and whether both Accessibility and
/// Screen Recording TCC permissions are granted.
pub fn resolve_print_dialog_route(
    bridge_socket: Option<&Path>,
    hw_helper_socket: Option<&Path>,
) -> PrintDialogRoute {
    let Some(sock) = bridge_socket.filter(|p| p.exists()) else {
        return PrintDialogRoute::StandaloneNative;
    };
    match query_print_permissions(sock, hw_helper_socket) {
        Some((true, true)) => PrintDialogRoute::CompositorManaged {
            bridge_socket: sock.to_path_buf(),
        },
        Some((acc_granted, scr_granted)) => {
            let mut missing = Vec::with_capacity(2);
            if !acc_granted {
                missing.push("accessibility".to_string());
            }
            if !scr_granted {
                missing.push("screen_recording".to_string());
            }
            PrintDialogRoute::CompositorFallbackNative {
                bridge_socket: sock.to_path_buf(),
                missing_permissions: missing,
            }
        }
        None => PrintDialogRoute::CompositorFallbackNative {
            bridge_socket: sock.to_path_buf(),
            missing_permissions: vec![
                "accessibility".to_string(),
                "screen_recording".to_string(),
            ],
        },
    }
}

/// Ask the desktop window bridge to watch and proxy a short-lived
/// `--print-dialog` child process inside KWin/GNOME.
pub fn notify_bridge_register_print_dialog(
    bridge_socket: &Path,
    child_pid: u32,
) -> io::Result<()> {
    let req = format!("{{\"cmd\":\"register_print_dialog\",\"host_pid\":{child_pid}}}\n");
    let _ = send_json_rpc_line(bridge_socket, &req)?;
    Ok(())
}

/// Ask the desktop window bridge to post a localized desktop notification
/// explaining that the Print dialog was opened natively on macOS because
/// required permissions are missing.
pub fn notify_bridge_print_fallback(bridge_socket: &Path, missing: &[String]) -> io::Result<()> {
    let escaped: Vec<String> = missing.iter().map(|m| json_escape(m)).collect();
    let req = format!(
        "{{\"cmd\":\"notify_print_fallback\",\"missing\":[{}]}}\n",
        escaped.join(",")
    );
    let _ = send_json_rpc_line(bridge_socket, &req)?;
    Ok(())
}

/// Perform the post-spawn bridge notification for a resolved [`PrintDialogRoute`].
pub fn apply_print_dialog_route_post_spawn(
    route: &PrintDialogRoute,
    print_dialog_pid: Option<u32>,
) -> io::Result<()> {
    match route {
        PrintDialogRoute::StandaloneNative => Ok(()),
        PrintDialogRoute::CompositorManaged { bridge_socket } => {
            if let Some(pid) = print_dialog_pid {
                notify_bridge_register_print_dialog(bridge_socket, pid)
            } else {
                Ok(())
            }
        }
        PrintDialogRoute::CompositorFallbackNative {
            bridge_socket,
            missing_permissions,
        } => notify_bridge_print_fallback(bridge_socket, missing_permissions),
    }
}

struct RateLimiterState {
    active_dialogs: usize,
    recent_launches: VecDeque<Instant>,
}

#[derive(Clone)]
struct PrintUiRateLimiter {
    inner: Arc<Mutex<RateLimiterState>>,
    max_concurrent: usize,
    max_per_window: usize,
    window: Duration,
}

impl PrintUiRateLimiter {
    fn new(max_concurrent: usize, max_per_window: usize, window: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RateLimiterState {
                active_dialogs: 0,
                recent_launches: VecDeque::new(),
            })),
            max_concurrent,
            max_per_window,
            window,
        }
    }

    fn try_acquire(&self) -> Option<PrintDialogPermit> {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        while let Some(&front) = st.recent_launches.front() {
            if now.saturating_duration_since(front) >= self.window {
                st.recent_launches.pop_front();
            } else {
                break;
            }
        }
        if st.active_dialogs >= self.max_concurrent || st.recent_launches.len() >= self.max_per_window {
            return None;
        }
        st.active_dialogs += 1;
        st.recent_launches.push_back(now);
        Some(PrintDialogPermit {
            limiter: self.clone(),
        })
    }
}

struct PrintDialogPermit {
    limiter: PrintUiRateLimiter,
}

impl Drop for PrintDialogPermit {
    fn drop(&mut self) {
        let mut st = self.limiter.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.active_dialogs = st.active_dialogs.saturating_sub(1);
    }
}

/// Sum the on-disk size (in bytes) of regular files directly inside `spool_dir`.
pub fn spool_dir_used_bytes(spool_dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(spool_dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Delete orphaned regular spool files in `spool_dir` whose modification time
/// is older than `max_age`. Returns the number of removed files.
pub fn sweep_stale_spool_files(spool_dir: &Path, max_age: Duration) -> usize {
    let Ok(entries) = fs::read_dir(spool_dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age >= max_age && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Production backend: spools the document (`0600`) + JSON metadata into
/// `spool_dir` and, on macOS (unless `WC_PRINT_NO_DIALOG=1`), opens the native
/// macOS Print dialog in a detached short-lived child process, cleaning up the
/// spool files once the dialog finishes.
pub struct SpoolAndMacOsPrintBackend {
    spool_dir: PathBuf,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    dialog_exe: Option<PathBuf>,
    force_no_dialog: bool,
    bridge_socket: Option<PathBuf>,
    hw_helper_socket: Option<PathBuf>,
    spool_quota_bytes: u64,
    rate_limiter: PrintUiRateLimiter,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    preview_cleanup_ttl: Duration,
    #[cfg(test)]
    test_dialog_cmd: Option<PathBuf>,
}

impl SpoolAndMacOsPrintBackend {
    pub fn new(spool_dir: PathBuf) -> Self {
        Self {
            spool_dir,
            dialog_exe: std::env::current_exe().ok(),
            force_no_dialog: false,
            bridge_socket: None,
            hw_helper_socket: None,
            spool_quota_bytes: DEFAULT_SPOOL_QUOTA_BYTES,
            rate_limiter: PrintUiRateLimiter::new(
                MAX_CONCURRENT_PRINT_DIALOGS,
                MAX_PRINT_DIALOGS_PER_WINDOW,
                PRINT_DIALOG_RATE_WINDOW,
            ),
            preview_cleanup_ttl: PREVIEW_CLEANUP_TTL,
            #[cfg(test)]
            test_dialog_cmd: None,
        }
    }

    pub fn with_dialog_exe(spool_dir: PathBuf, dialog_exe: PathBuf) -> Self {
        Self {
            spool_dir,
            dialog_exe: Some(dialog_exe),
            force_no_dialog: false,
            bridge_socket: None,
            hw_helper_socket: None,
            spool_quota_bytes: DEFAULT_SPOOL_QUOTA_BYTES,
            rate_limiter: PrintUiRateLimiter::new(
                MAX_CONCURRENT_PRINT_DIALOGS,
                MAX_PRINT_DIALOGS_PER_WINDOW,
                PRINT_DIALOG_RATE_WINDOW,
            ),
            preview_cleanup_ttl: PREVIEW_CLEANUP_TTL,
            #[cfg(test)]
            test_dialog_cmd: None,
        }
    }

    pub fn with_no_dialog(spool_dir: PathBuf) -> Self {
        Self {
            spool_dir,
            dialog_exe: None,
            force_no_dialog: true,
            bridge_socket: None,
            hw_helper_socket: None,
            spool_quota_bytes: DEFAULT_SPOOL_QUOTA_BYTES,
            rate_limiter: PrintUiRateLimiter::new(
                MAX_CONCURRENT_PRINT_DIALOGS,
                MAX_PRINT_DIALOGS_PER_WINDOW,
                PRINT_DIALOG_RATE_WINDOW,
            ),
            preview_cleanup_ttl: PREVIEW_CLEANUP_TTL,
            #[cfg(test)]
            test_dialog_cmd: None,
        }
    }

    pub fn with_spool_quota(mut self, quota_bytes: u64) -> Self {
        self.spool_quota_bytes = quota_bytes;
        self
    }

    #[cfg(test)]
    fn with_test_dialog_cmd(mut self, cmd_path: PathBuf) -> Self {
        self.test_dialog_cmd = Some(cmd_path);
        self.force_no_dialog = false;
        self
    }

    pub fn with_sockets(
        mut self,
        bridge_socket: Option<PathBuf>,
        hw_helper_socket: Option<PathBuf>,
    ) -> Self {
        self.bridge_socket = bridge_socket;
        self.hw_helper_socket = hw_helper_socket;
        self
    }

    pub fn spool_dir(&self) -> &Path {
        &self.spool_dir
    }

    pub fn resolve_route(&self) -> PrintDialogRoute {
        let bridge_sock = self.bridge_socket.clone().or_else(|| {
            std::env::var_os(PRINT_BRIDGE_SOCKET_ENV)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let helper_sock = self.hw_helper_socket.clone().or_else(|| {
            std::env::var_os(HW_HELPER_SOCKET_ENV)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        resolve_print_dialog_route(bridge_sock.as_deref(), helper_sock.as_deref())
    }

    fn suppress_dialog(&self) -> bool {
        #[cfg(test)]
        if self.test_dialog_cmd.is_some() {
            return false;
        }
        if self.force_no_dialog {
            return true;
        }
        std::env::var_os("WC_PRINT_NO_DIALOG").is_some_and(|v| {
            v == "1" || v.to_string_lossy().eq_ignore_ascii_case("true")
        })
    }

    fn ensure_spool_dir(&self) -> io::Result<()> {
        if !self.spool_dir.is_dir() {
            fs::create_dir_all(&self.spool_dir)?;
            let _ = fs::set_permissions(&self.spool_dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    fn launch_ui_with_cleanup(
        &self,
        spool_path: PathBuf,
        meta_path: PathBuf,
        is_pdf: bool,
        permit: PrintDialogPermit,
    ) -> io::Result<()> {
        #[cfg(test)]
        if let Some(ref cmd_path) = self.test_dialog_cmd {
            let mut cmd = std::process::Command::new(cmd_path);
            cmd.arg(&spool_path);
            let _ = spawn_and_reap_with_cleanup(
                cmd,
                "wc-print-test-reap",
                spool_path,
                meta_path,
                permit,
                None,
            )?;
            return Ok(());
        }

        #[cfg(target_os = "macos")]
        {
            let route = self.resolve_route();
            spawn_macos_print_ui(
                spool_path,
                meta_path,
                is_pdf,
                self.dialog_exe.as_deref(),
                &route,
                permit,
                self.preview_cleanup_ttl,
            )?;
            return Ok(());
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (spool_path, meta_path, is_pdf, permit);
            Ok(())
        }
    }
}

impl PrintBackend for SpoolAndMacOsPrintBackend {
    fn spool_dir_hint(&self) -> Option<&Path> {
        Some(&self.spool_dir)
    }

    fn spool_quota_bytes(&self) -> u64 {
        self.spool_quota_bytes
    }

    fn sweep_stale_spool(&self) {
        let _ = sweep_stale_spool_files(&self.spool_dir, STALE_SPOOL_MAX_AGE);
    }

    fn submit_spooled_job(&self, job: &SpooledPrintJob) -> Result<(), PrintSubmitError> {
        self.ensure_spool_dir()?;
        let permit = if self.suppress_dialog() {
            None
        } else {
            match self.rate_limiter.try_acquire() {
                Some(p) => Some(p),
                None => {
                    let _ = fs::remove_file(&job.spool_path);
                    return Err(PrintSubmitError::RateLimited);
                }
            }
        };

        let sanitized = sanitize_filename(&job.job_name);
        let prefix = &job.header_prefix[..job.header_prefix_len];
        let ext = detect_extension(&job.document_format, prefix);
        let stem = format!("job-{}-{sanitized}", job.job_id);
        let spool_path = self.spool_dir.join(format!("{stem}.{ext}"));
        let meta_path = self.spool_dir.join(format!("{stem}.json"));

        move_or_copy_0600(&job.spool_path, &spool_path)?;
        let meta_json = format_spooled_metadata_json(job, &spool_path);
        if let Err(err) = write_file_0600(&meta_path, meta_json.as_bytes()) {
            if !self.suppress_dialog() {
                let _ = fs::remove_file(&spool_path);
            }
            return Err(PrintSubmitError::Io(err));
        }

        if let Some(permit) = permit {
            let is_pdf = ext == "pdf" || prefix.starts_with(b"%PDF-");
            if let Err(err) =
                self.launch_ui_with_cleanup(spool_path.clone(), meta_path.clone(), is_pdf, permit)
            {
                let _ = fs::remove_file(&spool_path);
                let _ = fs::remove_file(&meta_path);
                return Err(PrintSubmitError::Io(err));
            }
        }
        Ok(())
    }

    fn submit_job(&self, job: &PrintJobDocument) -> io::Result<()> {
        self.ensure_spool_dir()?;
        let permit = if self.suppress_dialog() {
            None
        } else {
            Some(self.rate_limiter.try_acquire().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "print dialog rate limit exceeded",
                )
            })?)
        };

        let sanitized = sanitize_filename(&job.job_name);
        let ext = detect_extension(&job.document_format, &job.data);
        let stem = format!("job-{}-{sanitized}", job.job_id);
        let spool_path = self.spool_dir.join(format!("{stem}.{ext}"));
        let meta_path = self.spool_dir.join(format!("{stem}.json"));

        write_file_0600(&spool_path, &job.data)?;
        let meta_json = format_job_metadata_json(job, &spool_path);
        write_file_0600(&meta_path, meta_json.as_bytes())?;

        if let Some(permit) = permit {
            let is_pdf = ext == "pdf" || job.data.starts_with(b"%PDF-");
            if let Err(err) =
                self.launch_ui_with_cleanup(spool_path.clone(), meta_path.clone(), is_pdf, permit)
            {
                let _ = fs::remove_file(&spool_path);
                let _ = fs::remove_file(&meta_path);
                return Err(err);
            }
        }

        Ok(())
    }
}

fn move_or_copy_0600(src: &Path, dst: &Path) -> io::Result<()> {
    if fs::rename(src, dst).is_ok() {
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o600));
        return Ok(());
    }
    let mut reader = File::open(src)?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)?;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o600));
    let _ = fs::remove_file(src);
    Ok(())
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    // Enforce 0600 even if the file already existed with wider permissions.
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

pub fn sanitize_filename(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut last_underscore = false;
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '.' {
            out.push(ch);
            last_underscore = false;
        } else if !last_underscore && !out.is_empty() {
            out.push('_');
            last_underscore = true;
        }
    }
    let trimmed = out.trim_matches(|c| c == '.' || c == '_' || c == '-');
    if trimmed.is_empty() {
        "document".to_string()
    } else {
        trimmed.to_string()
    }
}

fn detect_extension(mime: &str, data: &[u8]) -> &'static str {
    let mime_lower = mime.trim().to_ascii_lowercase();
    if data.starts_with(b"%PDF-") || mime_lower == "application/pdf" {
        "pdf"
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") || mime_lower == "image/png" {
        "png"
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) || mime_lower == "image/jpeg" {
        "jpg"
    } else if data.starts_with(b"%!PS") || mime_lower == "application/postscript" {
        "ps"
    } else if mime_lower.starts_with("text/") {
        "txt"
    } else {
        "bin"
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_opt_json(v: Option<&str>) -> String {
    match v {
        Some(s) => json_escape(s),
        None => "null".to_string(),
    }
}

fn format_job_metadata_json(job: &PrintJobDocument, spool_path: &Path) -> String {
    let spool_str = spool_path.to_string_lossy();
    format!(
        "{{\n  \"job_id\": {},\n  \"job_name\": {},\n  \"document_format\": {},\n  \"document_name\": {},\n  \"requesting_user\": {},\n  \"copies\": {},\n  \"sides\": {},\n  \"media\": {},\n  \"bytes_len\": {},\n  \"spool_path\": {}\n}}\n",
        job.job_id,
        json_escape(&job.job_name),
        json_escape(&job.document_format),
        format_opt_json(job.document_name.as_deref()),
        format_opt_json(job.requesting_user.as_deref()),
        job.copies,
        format_opt_json(job.sides.as_deref()),
        format_opt_json(job.media.as_deref()),
        job.data.len(),
        json_escape(&spool_str),
    )
}

fn format_spooled_metadata_json(job: &SpooledPrintJob, spool_path: &Path) -> String {
    let spool_str = spool_path.to_string_lossy();
    format!(
        "{{\n  \"job_id\": {},\n  \"job_name\": {},\n  \"document_format\": {},\n  \"document_name\": {},\n  \"requesting_user\": {},\n  \"copies\": {},\n  \"sides\": {},\n  \"media\": {},\n  \"bytes_len\": {},\n  \"spool_path\": {}\n}}\n",
        job.job_id,
        json_escape(&job.job_name),
        json_escape(&job.document_format),
        format_opt_json(job.document_name.as_deref()),
        format_opt_json(job.requesting_user.as_deref()),
        job.copies,
        format_opt_json(job.sides.as_deref()),
        format_opt_json(job.media.as_deref()),
        job.bytes_len,
        json_escape(&spool_str),
    )
}

#[cfg(any(target_os = "macos", test))]
fn spawn_and_reap_with_cleanup(
    mut cmd: std::process::Command,
    thread_name: &str,
    spool_path: PathBuf,
    meta_path: PathBuf,
    permit: PrintDialogPermit,
    delayed_cleanup: Option<Duration>,
) -> io::Result<u32> {
    use std::process::Stdio;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    let pid = child.id();
    let _ = thread::Builder::new()
        .name(thread_name.to_string())
        .spawn(move || {
            let _ = child.wait();
            drop(permit);
            if let Some(delay) = delayed_cleanup {
                thread::sleep(delay);
            }
            let _ = fs::remove_file(&spool_path);
            let _ = fs::remove_file(&meta_path);
        });
    Ok(pid)
}

#[cfg(target_os = "macos")]
fn spawn_macos_print_ui(
    spool_path: PathBuf,
    meta_path: PathBuf,
    is_pdf: bool,
    dialog_exe: Option<&Path>,
    route: &PrintDialogRoute,
    permit: PrintDialogPermit,
    preview_cleanup_ttl: Duration,
) -> io::Result<()> {
    let dialog_pid = if is_pdf && let Some(exe) = dialog_exe {
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("--print-dialog").arg(&spool_path);
        Some(spawn_and_reap_with_cleanup(
            cmd,
            "wc-print-dialog-reap",
            spool_path,
            meta_path,
            permit,
            None,
        )?)
    } else {
        let mut cmd = std::process::Command::new("/usr/bin/open");
        cmd.arg("-a").arg("Preview").arg(&spool_path);
        let _ = spawn_and_reap_with_cleanup(
            cmd,
            "wc-print-preview-reap",
            spool_path,
            meta_path,
            permit,
            Some(preview_cleanup_ttl),
        )?;
        None
    };
    let _ = apply_print_dialog_route_post_spawn(route, dialog_pid);
    Ok(())
}

/// Short-lived macOS helper entrypoint (`wc-macos-hw-dbus --print-dialog <path>`).
///
/// Loads `AppKit.framework` and `PDFKit.framework` dynamically so the long-lived
/// `wc-macos-hw-dbus` daemon carries zero AppKit state at idle. Runs
/// `NSPrintOperation` modally on the main thread and exits cleanly once the user
/// clicks Print or Cancel. Falls back to Preview if the file cannot be opened as
/// a PDF document.
#[cfg(target_os = "macos")]
pub fn run_macos_print_dialog(path: &Path) -> io::Result<()> {
    use objc2::msg_send;
    use objc2::rc::{Allocated, Retained, autoreleasepool};
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2_foundation::NSString;

    if !path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("print spool file not found: {}", path.display()),
        ));
    }

    // SAFETY: Loading Apple system frameworks from fixed system paths.
    unsafe {
        let _ = libc::dlopen(
            c"/System/Library/Frameworks/AppKit.framework/AppKit".as_ptr(),
            libc::RTLD_NOW | libc::RTLD_GLOBAL,
        );
        let _ = libc::dlopen(
            c"/System/Library/Frameworks/PDFKit.framework/PDFKit".as_ptr(),
            libc::RTLD_NOW | libc::RTLD_GLOBAL,
        );
    }

    let fallback_preview = || -> io::Result<()> {
        let status = std::process::Command::new("/usr/bin/open")
            .arg("-a")
            .arg("Preview")
            .arg(path)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "open -a Preview exited with status {status}"
            )))
        }
    };

    let path_str = path.to_string_lossy();
    autoreleasepool(|_| {
        let Some(app_cls) = AnyClass::get(c"NSApplication") else {
            return fallback_preview();
        };
        let Some(url_cls) = AnyClass::get(c"NSURL") else {
            return fallback_preview();
        };
        let Some(pdf_cls) = AnyClass::get(c"PDFDocument") else {
            return fallback_preview();
        };
        let Some(print_info_cls) = AnyClass::get(c"NSPrintInfo") else {
            return fallback_preview();
        };

        // SAFETY: Invoking standard AppKit / PDFKit Objective-C selectors on the
        // main thread with valid arguments and matching return types.
        unsafe {
            let app: Option<Retained<AnyObject>> = msg_send![app_cls, sharedApplication];
            let Some(app) = app else {
                return fallback_preview();
            };
            // NSApplicationActivationPolicyAccessory = 1: activates dialog in front
            // without creating a persistent Dock icon.
            let _: bool = msg_send![&*app, setActivationPolicy: 1isize];
            let _: () = msg_send![&*app, finishLaunching];
            let _: () = msg_send![&*app, activateIgnoringOtherApps: true];

            let ns_path = NSString::from_str(&path_str);
            let url: Option<Retained<AnyObject>> = msg_send![url_cls, fileURLWithPath: &*ns_path];
            let Some(url) = url else {
                return fallback_preview();
            };

            let alloc: Allocated<AnyObject> = msg_send![pdf_cls, alloc];
            let pdf_doc: Option<Retained<AnyObject>> = msg_send![alloc, initWithURL: &*url];
            let Some(pdf_doc) = pdf_doc else {
                return fallback_preview();
            };

            let print_info: Option<Retained<AnyObject>> =
                msg_send![print_info_cls, sharedPrintInfo];
            let Some(print_info) = print_info else {
                return fallback_preview();
            };

            // kPDFPrintPageScaleDownToFit = 2 (PDFPrintScalingMode / NSInteger).
            let print_op: Option<Retained<AnyObject>> = msg_send![
                &*pdf_doc,
                printOperationForPrintInfo: &*print_info,
                scalingMode: 2isize,
                autoRotate: true
            ];
            let Some(print_op) = print_op else {
                return fallback_preview();
            };

            let _: () = msg_send![&*print_op, setShowsPrintPanel: true];
            let _: () = msg_send![&*print_op, setShowsProgressPanel: true];
            let _ran: bool = msg_send![&*print_op, runOperation];
            Ok(())
        }
    })
}

// ============================================================================
// Pure-Rust IPP 1.1 / 2.0 binary codec
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IppAttribute {
    pub group: u8,
    pub tag: u8,
    pub name: String,
    pub values: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IppMessage {
    pub version_major: u8,
    pub version_minor: u8,
    /// `operation_id` for requests, `status_code` for responses.
    pub code: u16,
    pub request_id: u32,
    pub attributes: Vec<IppAttribute>,
    pub data: Vec<u8>,
}

impl IppMessage {
    pub fn decode(raw: &[u8]) -> io::Result<Self> {
        if raw.len() < 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPP message shorter than 8-byte header",
            ));
        }
        let version_major = raw[0];
        let version_minor = raw[1];
        let code = u16::from_be_bytes([raw[2], raw[3]]);
        let request_id = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);

        let mut pos = 8usize;
        let mut current_group = 0u8;
        let mut attributes: Vec<IppAttribute> = Vec::new();
        let mut found_end = false;

        while pos < raw.len() {
            let tag = raw[pos];
            pos += 1;
            if tag == TAG_END_OF_ATTRIBUTES {
                found_end = true;
                break;
            }
            if tag < 0x10 {
                current_group = tag;
                continue;
            }
            if pos + 2 > raw.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated IPP attribute name length",
                ));
            }
            let name_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
            pos += 2;
            if pos + name_len + 2 > raw.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated IPP attribute name or value length",
                ));
            }
            let name_bytes = &raw[pos..pos + name_len];
            pos += name_len;
            let val_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
            pos += 2;
            if pos + val_len > raw.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated IPP attribute value",
                ));
            }
            let val_bytes = raw[pos..pos + val_len].to_vec();
            pos += val_len;

            if name_len == 0 {
                if let Some(last) = attributes.last_mut()
                    && last.group == current_group
                {
                    last.values.push(val_bytes);
                }
            } else {
                let name = String::from_utf8_lossy(name_bytes).into_owned();
                attributes.push(IppAttribute {
                    group: current_group,
                    tag,
                    name,
                    values: vec![val_bytes],
                });
            }
        }

        if !found_end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing IPP end-of-attributes tag",
            ));
        }

        let data = raw[pos..].to_vec();
        Ok(Self {
            version_major,
            version_minor,
            code,
            request_id,
            attributes,
            data,
        })
    }

    /// Decode only the IPP 8-byte header and attribute groups from a stream,
    /// leaving `reader` positioned immediately after `TAG_END_OF_ATTRIBUTES`
    /// so document bytes can be streamed straight to disk without heap buffering.
    pub fn decode_header_from_reader<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut hdr = [0u8; 8];
        reader.read_exact(&mut hdr)?;
        let version_major = hdr[0];
        let version_minor = hdr[1];
        let code = u16::from_be_bytes([hdr[2], hdr[3]]);
        let request_id = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

        let mut bytes_read = 8usize;
        let mut current_group = 0u8;
        let mut attributes: Vec<IppAttribute> = Vec::new();
        let mut found_end = false;

        let mut one = [0u8; 1];
        let mut two = [0u8; 2];
        while bytes_read < MAX_IPP_ATTRS_BYTES {
            match reader.read(&mut one) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
            bytes_read += 1;
            let tag = one[0];
            if tag == TAG_END_OF_ATTRIBUTES {
                found_end = true;
                break;
            }
            if tag < 0x10 {
                current_group = tag;
                continue;
            }
            reader.read_exact(&mut two)?;
            bytes_read += 2;
            let name_len = u16::from_be_bytes(two) as usize;
            if bytes_read.saturating_add(name_len).saturating_add(2) > MAX_IPP_ATTRS_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPP attributes exceed maximum size",
                ));
            }
            let mut name_bytes = vec![0u8; name_len];
            if name_len > 0 {
                reader.read_exact(&mut name_bytes)?;
                bytes_read += name_len;
            }
            reader.read_exact(&mut two)?;
            bytes_read += 2;
            let val_len = u16::from_be_bytes(two) as usize;
            if bytes_read.saturating_add(val_len) > MAX_IPP_ATTRS_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPP attributes exceed maximum size",
                ));
            }
            let mut val_bytes = vec![0u8; val_len];
            if val_len > 0 {
                reader.read_exact(&mut val_bytes)?;
                bytes_read += val_len;
            }

            if name_len == 0 {
                if let Some(last) = attributes.last_mut()
                    && last.group == current_group
                {
                    last.values.push(val_bytes);
                }
            } else {
                let name = String::from_utf8_lossy(&name_bytes).into_owned();
                attributes.push(IppAttribute {
                    group: current_group,
                    tag,
                    name,
                    values: vec![val_bytes],
                });
            }
        }

        if !found_end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing IPP end-of-attributes tag",
            ));
        }

        Ok(Self {
            version_major,
            version_minor,
            code,
            request_id,
            attributes,
            data: Vec::new(),
        })
    }

    pub fn get_attr(&self, group: Option<u8>, name: &str) -> Option<&IppAttribute> {
        self.attributes
            .iter()
            .find(|a| group.is_none_or(|g| a.group == g) && a.name == name)
    }

    pub fn get_str(&self, group: Option<u8>, name: &str) -> Option<String> {
        let attr = self.get_attr(group, name)?;
        let first = attr.values.first()?;
        decode_ipp_string(attr.tag, first)
    }

    pub fn get_strs(&self, group: Option<u8>, name: &str) -> Vec<String> {
        let mut out = Vec::new();
        for attr in &self.attributes {
            if group.is_none_or(|g| attr.group == g) && attr.name == name {
                for val in &attr.values {
                    if let Some(s) = decode_ipp_string(attr.tag, val) {
                        out.push(s);
                    }
                }
            }
        }
        out
    }

    pub fn get_i32(&self, group: Option<u8>, name: &str) -> Option<i32> {
        let attr = self.get_attr(group, name)?;
        let first = attr.values.first()?;
        if first.len() == 4 {
            Some(i32::from_be_bytes([first[0], first[1], first[2], first[3]]))
        } else {
            None
        }
    }

    pub fn get_bool(&self, group: Option<u8>, name: &str) -> Option<bool> {
        let attr = self.get_attr(group, name)?;
        let first = attr.values.first()?;
        first.first().map(|&b| b != 0)
    }
}

fn decode_ipp_string(tag: u8, bytes: &[u8]) -> Option<String> {
    if tag == TAG_TEXT_WITH_LANGUAGE || tag == TAG_NAME_WITH_LANGUAGE {
        if bytes.len() < 4 {
            return None;
        }
        let lang_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
        let text_len_off = 2 + lang_len;
        if text_len_off + 2 > bytes.len() {
            return None;
        }
        let text_len =
            u16::from_be_bytes([bytes[text_len_off], bytes[text_len_off + 1]]) as usize;
        let text_start = text_len_off + 2;
        if text_start + text_len > bytes.len() {
            return None;
        }
        return Some(
            String::from_utf8_lossy(&bytes[text_start..text_start + text_len]).into_owned(),
        );
    }
    Some(String::from_utf8_lossy(bytes).into_owned())
}

/// Builder for IPP binary requests and responses.
pub struct IppEncoder {
    buf: Vec<u8>,
}

impl IppEncoder {
    pub fn new(version_major: u8, version_minor: u8, code: u16, request_id: u32) -> Self {
        let mut buf = Vec::with_capacity(512);
        buf.push(version_major);
        buf.push(version_minor);
        buf.extend_from_slice(&code.to_be_bytes());
        buf.extend_from_slice(&request_id.to_be_bytes());
        Self { buf }
    }

    pub fn begin_group(&mut self, group_tag: u8) {
        self.buf.push(group_tag);
    }

    fn put_raw(&mut self, tag: u8, name: &str, value: &[u8]) {
        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len().min(u16::MAX as usize);
        let val_len = value.len().min(u16::MAX as usize);
        self.buf.push(tag);
        self.buf.extend_from_slice(&(name_len as u16).to_be_bytes());
        self.buf.extend_from_slice(&name_bytes[..name_len]);
        self.buf.extend_from_slice(&(val_len as u16).to_be_bytes());
        self.buf.extend_from_slice(&value[..val_len]);
    }

    pub fn put_str(&mut self, tag: u8, name: &str, value: &str) {
        self.put_raw(tag, name, value.as_bytes());
    }

    pub fn put_strs(&mut self, tag: u8, name: &str, values: &[&str]) {
        for (idx, val) in values.iter().enumerate() {
            let attr_name = if idx == 0 { name } else { "" };
            self.put_raw(tag, attr_name, val.as_bytes());
        }
    }

    pub fn put_i32(&mut self, tag: u8, name: &str, value: i32) {
        self.put_raw(tag, name, &value.to_be_bytes());
    }

    pub fn put_i32s(&mut self, tag: u8, name: &str, values: &[i32]) {
        for (idx, &val) in values.iter().enumerate() {
            let attr_name = if idx == 0 { name } else { "" };
            self.put_raw(tag, attr_name, &val.to_be_bytes());
        }
    }

    pub fn put_bool(&mut self, name: &str, value: bool) {
        self.put_raw(TAG_BOOLEAN, name, &[u8::from(value)]);
    }

    pub fn put_range(&mut self, name: &str, lower: i32, upper: i32) {
        let mut raw = [0u8; 8];
        raw[..4].copy_from_slice(&lower.to_be_bytes());
        raw[4..].copy_from_slice(&upper.to_be_bytes());
        self.put_raw(TAG_RANGE_OF_INTEGER, name, &raw);
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.buf.push(TAG_END_OF_ATTRIBUTES);
        self.buf
    }

    pub fn finish_with_data(mut self, data: &[u8]) -> Vec<u8> {
        self.buf.push(TAG_END_OF_ATTRIBUTES);
        self.buf.extend_from_slice(data);
        self.buf
    }
}

// ============================================================================
// IPP Service State Machine
// ============================================================================

#[derive(Clone, Debug)]
struct JobRecord {
    job_id: i32,
    job_name: String,
    document_format: String,
    document_name: Option<String>,
    requesting_user: String,
    copies: i32,
    sides: Option<String>,
    media: Option<String>,
    state: i32,
    state_reason: String,
    spool_path: Option<PathBuf>,
    header_prefix: [u8; 16],
    header_prefix_len: usize,
    bytes_total: u64,
    created_at: i32,
    completed_at: Option<i32>,
}

enum StreamPayloadError {
    BodyTooLarge,
    QuotaExceeded,
    Io(io::Error),
}

fn stream_payload_into_file<R: Read>(
    reader: &mut R,
    dst: &mut File,
    max_additional_bytes: u64,
    quota_remaining: u64,
    prefix: &mut [u8; 16],
    prefix_len: &mut usize,
) -> Result<u64, StreamPayloadError> {
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut written = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StreamPayloadError::Io(e)),
        };
        let next = written.saturating_add(n as u64);
        if next > max_additional_bytes {
            return Err(StreamPayloadError::BodyTooLarge);
        }
        if next > quota_remaining {
            return Err(StreamPayloadError::QuotaExceeded);
        }
        if *prefix_len < prefix.len() {
            let take = (prefix.len() - *prefix_len).min(n);
            prefix[*prefix_len..*prefix_len + take].copy_from_slice(&buf[..take]);
            *prefix_len += take;
        }
        dst.write_all(&buf[..n]).map_err(StreamPayloadError::Io)?;
        written = next;
    }
    dst.flush().map_err(StreamPayloadError::Io)?;
    Ok(written)
}

fn drain_reader<R: Read>(reader: &mut R) {
    let mut buf = [0u8; 4096];
    for _ in 0..16 {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

struct IppState {
    next_job_id: i32,
    jobs: BTreeMap<i32, JobRecord>,
}

pub struct IppPrintService {
    backend: Arc<dyn PrintBackend>,
    state: Mutex<IppState>,
    started_at: Instant,
    started_unix: i32,
}

impl IppPrintService {
    pub fn new(backend: Arc<dyn PrintBackend>) -> Self {
        let started_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs().min(i32::MAX as u64) as i32)
            .unwrap_or(1);
        Self {
            backend,
            state: Mutex::new(IppState {
                next_job_id: 1,
                jobs: BTreeMap::new(),
            }),
            started_at: Instant::now(),
            started_unix,
        }
    }

    fn up_time_secs(&self) -> i32 {
        (self.started_at.elapsed().as_secs().min(i32::MAX as u64) as i32).max(1)
    }

    fn staging_spool_dir(&self) -> io::Result<PathBuf> {
        let dir = match self.backend.spool_dir_hint() {
            Some(p) => p.to_path_buf(),
            None => std::env::temp_dir().join(format!("wc-print-staging-{}", std::process::id())),
        };
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Ok(dir)
    }

    fn open_new_staging_file(&self) -> io::Result<(PathBuf, File, u64)> {
        let dir = self.staging_spool_dir()?;
        let quota = self.backend.spool_quota_bytes();
        let used = spool_dir_used_bytes(&dir);
        let remaining = quota.saturating_sub(used);
        let seq = SPOOL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = dir.join(format!("incoming-{pid}-{seq}.tmp"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        Ok((path, file, remaining))
    }

    pub fn handle_ipp(&self, raw: &[u8]) -> Vec<u8> {
        let mut cursor = io::Cursor::new(raw);
        self.handle_ipp_stream(&mut cursor).0
    }

    /// Decode an IPP request from `reader` and stream any document payload
    /// directly to disk in 64 KiB chunks. Returns `(ipp_response, body_consumed)`.
    pub fn handle_ipp_stream<R: Read>(&self, reader: &mut R) -> (Vec<u8>, bool) {
        let req = match IppMessage::decode_header_from_reader(reader) {
            Ok(req) => req,
            Err(err) => {
                return (
                    self.error_response(
                        2,
                        0,
                        0,
                        STATUS_CLIENT_ERROR_BAD_REQUEST,
                        &err.to_string(),
                    ),
                    false,
                );
            }
        };
        let (ver_maj, ver_min) = negotiate_ipp_version(req.version_major, req.version_minor);
        match req.code {
            OP_CUPS_GET_PRINTERS | OP_CUPS_GET_DEFAULT | OP_GET_PRINTER_ATTRIBUTES => {
                drain_reader(reader);
                (self.handle_get_printer(&req, ver_maj, ver_min), true)
            }
            OP_CUPS_GET_CLASSES => {
                drain_reader(reader);
                (
                    self.error_response(
                        ver_maj,
                        ver_min,
                        req.request_id,
                        STATUS_CLIENT_ERROR_NOT_FOUND,
                        "No classes added",
                    ),
                    true,
                )
            }
            OP_VALIDATE_JOB => {
                drain_reader(reader);
                (self.handle_validate_job(&req, ver_maj, ver_min), true)
            }
            OP_CREATE_JOB => {
                drain_reader(reader);
                (self.handle_create_job(&req, ver_maj, ver_min), true)
            }
            OP_SEND_DOCUMENT => self.handle_send_document_stream(&req, reader, ver_maj, ver_min),
            OP_PRINT_JOB => self.handle_print_job_stream(&req, reader, ver_maj, ver_min),
            OP_GET_JOBS => {
                drain_reader(reader);
                (self.handle_get_jobs(&req, ver_maj, ver_min), true)
            }
            OP_GET_JOB_ATTRIBUTES => {
                drain_reader(reader);
                (self.handle_get_job_attributes(&req, ver_maj, ver_min), true)
            }
            OP_CANCEL_JOB => {
                drain_reader(reader);
                (self.handle_cancel_job(&req, ver_maj, ver_min), true)
            }
            _ => {
                drain_reader(reader);
                (
                    self.error_response(
                        ver_maj,
                        ver_min,
                        req.request_id,
                        STATUS_SERVER_ERROR_OPERATION_NOT_SUPPORTED,
                        "Operation not supported",
                    ),
                    true,
                )
            }
        }
    }

    fn begin_response(
        &self,
        ver_maj: u8,
        ver_min: u8,
        status: u16,
        request_id: u32,
        status_message: Option<&str>,
    ) -> IppEncoder {
        let mut enc = IppEncoder::new(ver_maj, ver_min, status, request_id);
        enc.begin_group(TAG_OPERATION_ATTRIBUTES);
        enc.put_str(TAG_CHARSET, "attributes-charset", "utf-8");
        enc.put_str(TAG_NATURAL_LANGUAGE, "attributes-natural-language", "en");
        if let Some(msg) = status_message {
            enc.put_str(TAG_TEXT_WITHOUT_LANGUAGE, "status-message", msg);
        }
        enc
    }

    fn error_response(
        &self,
        ver_maj: u8,
        ver_min: u8,
        request_id: u32,
        status: u16,
        message: &str,
    ) -> Vec<u8> {
        self.begin_response(ver_maj, ver_min, status, request_id, Some(message))
            .finish()
    }

    fn handle_get_printer(&self, req: &IppMessage, ver_maj: u8, ver_min: u8) -> Vec<u8> {
        if req.code == OP_GET_PRINTER_ATTRIBUTES
            && let Some(uri) = req.get_str(Some(TAG_OPERATION_ATTRIBUTES), "printer-uri")
            && !printer_uri_matches(&uri)
        {
            return self.error_response(
                ver_maj,
                ver_min,
                req.request_id,
                STATUS_CLIENT_ERROR_NOT_FOUND,
                "Printer not found",
            );
        }

        let requested = req.get_strs(Some(TAG_OPERATION_ATTRIBUTES), "requested-attributes");
        let filter = build_attr_filter(&requested);

        let queued_job_count = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.jobs
                .values()
                .filter(|j| {
                    matches!(
                        j.state,
                        JOB_STATE_PENDING | JOB_STATE_PENDING_HELD | JOB_STATE_PROCESSING
                    )
                })
                .count()
                .min(i32::MAX as usize) as i32
        };

        let mut enc = self.begin_response(ver_maj, ver_min, STATUS_OK, req.request_id, None);
        enc.begin_group(TAG_PRINTER_ATTRIBUTES);

        let wants = |name: &str| filter.as_ref().is_none_or(|set| set.contains(name));
        let display_name = localized_printer_name();

        if wants("printer-name") {
            enc.put_str(TAG_NAME_WITHOUT_LANGUAGE, "printer-name", display_name);
        }
        if wants("printer-info") {
            enc.put_str(TAG_TEXT_WITHOUT_LANGUAGE, "printer-info", display_name);
        }
        if wants("printer-location") {
            enc.put_str(
                TAG_TEXT_WITHOUT_LANGUAGE,
                "printer-location",
                PRINTER_LOCATION,
            );
        }
        if wants("printer-make-and-model") {
            enc.put_str(
                TAG_TEXT_WITHOUT_LANGUAGE,
                "printer-make-and-model",
                display_name,
            );
        }
        if wants("printer-uri-supported") {
            enc.put_str(TAG_URI, "printer-uri-supported", PRINTER_URI);
        }
        if wants("printer-uuid") {
            enc.put_str(TAG_URI, "printer-uuid", PRINTER_UUID);
        }
        if wants("device-uri") {
            enc.put_str(TAG_URI, "device-uri", PRINTER_DEVICE_URI);
        }
        if wants("uri-authentication-supported") {
            enc.put_str(TAG_KEYWORD, "uri-authentication-supported", "none");
        }
        if wants("uri-security-supported") {
            enc.put_str(TAG_KEYWORD, "uri-security-supported", "none");
        }
        if wants("printer-state") {
            enc.put_i32(TAG_ENUM, "printer-state", PRINTER_STATE_IDLE);
        }
        if wants("printer-state-reasons") {
            enc.put_str(TAG_KEYWORD, "printer-state-reasons", "none");
        }
        if wants("printer-state-message") {
            enc.put_str(TAG_TEXT_WITHOUT_LANGUAGE, "printer-state-message", "");
        }
        if wants("printer-is-accepting-jobs") {
            enc.put_bool("printer-is-accepting-jobs", true);
        }
        if wants("printer-is-shared") {
            enc.put_bool("printer-is-shared", false);
        }
        if wants("printer-type") {
            enc.put_i32(TAG_ENUM, "printer-type", PRINTER_TYPE_FLAGS);
        }
        if wants("operations-supported") {
            enc.put_i32s(TAG_ENUM, "operations-supported", SUPPORTED_OPERATIONS);
        }
        if wants("document-format-default") {
            enc.put_str(
                TAG_MIME_MEDIA_TYPE,
                "document-format-default",
                "application/pdf",
            );
        }
        if wants("document-format-supported") {
            enc.put_strs(
                TAG_MIME_MEDIA_TYPE,
                "document-format-supported",
                SUPPORTED_FORMATS,
            );
        }
        if wants("media-default") {
            enc.put_str(TAG_KEYWORD, "media-default", "iso_a4_210x297mm");
        }
        if wants("media-supported") {
            enc.put_strs(TAG_KEYWORD, "media-supported", SUPPORTED_MEDIA);
        }
        if wants("color-supported") {
            enc.put_bool("color-supported", true);
        }
        if wants("copies-default") {
            enc.put_i32(TAG_INTEGER, "copies-default", 1);
        }
        if wants("copies-supported") {
            enc.put_range("copies-supported", 1, 99);
        }
        if wants("sides-default") {
            enc.put_str(TAG_KEYWORD, "sides-default", "one-sided");
        }
        if wants("sides-supported") {
            enc.put_strs(TAG_KEYWORD, "sides-supported", SUPPORTED_SIDES);
        }
        if wants("charset-configured") {
            enc.put_str(TAG_CHARSET, "charset-configured", "utf-8");
        }
        if wants("charset-supported") {
            enc.put_str(TAG_CHARSET, "charset-supported", "utf-8");
        }
        if wants("natural-language-configured") {
            enc.put_str(TAG_NATURAL_LANGUAGE, "natural-language-configured", "en");
        }
        if wants("generated-natural-language-supported") {
            enc.put_str(
                TAG_NATURAL_LANGUAGE,
                "generated-natural-language-supported",
                "en",
            );
        }
        if wants("ipp-versions-supported") {
            enc.put_strs(TAG_KEYWORD, "ipp-versions-supported", &["1.1", "2.0"]);
        }
        if wants("pdl-override-supported") {
            enc.put_str(TAG_KEYWORD, "pdl-override-supported", "attempted");
        }
        if wants("queued-job-count") {
            enc.put_i32(TAG_INTEGER, "queued-job-count", queued_job_count);
        }
        if wants("printer-up-time") {
            enc.put_i32(TAG_INTEGER, "printer-up-time", self.up_time_secs());
        }
        if wants("printer-state-change-time") {
            enc.put_i32(TAG_INTEGER, "printer-state-change-time", self.started_unix);
        }

        enc.finish()
    }

    fn handle_validate_job(&self, req: &IppMessage, ver_maj: u8, ver_min: u8) -> Vec<u8> {
        if let Some(uri) = req.get_str(Some(TAG_OPERATION_ATTRIBUTES), "printer-uri")
            && !printer_uri_matches(&uri)
        {
            return self.error_response(
                ver_maj,
                ver_min,
                req.request_id,
                STATUS_CLIENT_ERROR_NOT_FOUND,
                "Printer not found",
            );
        }
        self.begin_response(ver_maj, ver_min, STATUS_OK, req.request_id, None)
            .finish()
    }

    fn handle_create_job(&self, req: &IppMessage, ver_maj: u8, ver_min: u8) -> Vec<u8> {
        if let Some(uri) = req.get_str(Some(TAG_OPERATION_ATTRIBUTES), "printer-uri")
            && !printer_uri_matches(&uri)
        {
            return self.error_response(
                ver_maj,
                ver_min,
                req.request_id,
                STATUS_CLIENT_ERROR_NOT_FOUND,
                "Printer not found",
            );
        }

        let job = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let job_id = st.next_job_id;
            st.next_job_id = st.next_job_id.saturating_add(1);
            let record = build_job_record(job_id, req, self.up_time_secs(), JOB_STATE_PENDING_HELD, "job-incoming");
            st.jobs.insert(job_id, record.clone());
            prune_old_jobs(&mut st.jobs);
            record
        };

        let mut enc = self.begin_response(ver_maj, ver_min, STATUS_OK, req.request_id, None);
        enc.begin_group(TAG_JOB_ATTRIBUTES);
        write_job_summary_attrs(&mut enc, &job);
        enc.finish()
    }

    fn handle_send_document_stream<R: Read>(
        &self,
        req: &IppMessage,
        reader: &mut R,
        ver_maj: u8,
        ver_min: u8,
    ) -> (Vec<u8>, bool) {
        let Some(job_id) = extract_job_id(req) else {
            return (
                self.error_response(
                    ver_maj,
                    ver_min,
                    req.request_id,
                    STATUS_CLIENT_ERROR_BAD_REQUEST,
                    "Missing job-id or job-uri",
                ),
                false,
            );
        };
        let last_document = req
            .get_bool(Some(TAG_OPERATION_ATTRIBUTES), "last-document")
            .unwrap_or(true);

        // Validate job state and prepare (or reuse) its on-disk staging spool file.
        let (spool_path, existing_bytes, mut prefix, mut prefix_len, created_new) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(job) = st.jobs.get_mut(&job_id) else {
                return (
                    self.error_response(
                        ver_maj,
                        ver_min,
                        req.request_id,
                        STATUS_CLIENT_ERROR_NOT_FOUND,
                        "Job not found",
                    ),
                    false,
                );
            };
            if matches!(
                job.state,
                JOB_STATE_CANCELED | JOB_STATE_ABORTED | JOB_STATE_COMPLETED
            ) {
                return (
                    self.error_response(
                        ver_maj,
                        ver_min,
                        req.request_id,
                        STATUS_CLIENT_ERROR_NOT_POSSIBLE,
                        "Job is no longer accepting documents",
                    ),
                    false,
                );
            }
            if let Some(existing) = job.spool_path.clone() {
                (existing, job.bytes_total, job.header_prefix, job.header_prefix_len, false)
            } else {
                let (path, _file, _rem) = match self.open_new_staging_file() {
                    Ok(v) => v,
                    Err(err) => {
                        return (
                            self.error_response(
                                ver_maj,
                                ver_min,
                                req.request_id,
                                STATUS_SERVER_ERROR_INTERNAL_ERROR,
                                &err.to_string(),
                            ),
                            false,
                        );
                    }
                };
                job.spool_path = Some(path.clone());
                (path, job.bytes_total, job.header_prefix, job.header_prefix_len, true)
            }
        };

        let quota_remaining = match self.staging_spool_dir() {
            Ok(dir) => self
                .backend
                .spool_quota_bytes()
                .saturating_sub(spool_dir_used_bytes(&dir)),
            Err(_) => 0,
        };
        let max_additional = (MAX_HTTP_BODY_BYTES as u64).saturating_sub(existing_bytes);

        let mut dst = match OpenOptions::new()
            .append(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&spool_path)
        {
            Ok(f) => f,
            Err(err) => {
                return (
                    self.error_response(
                        ver_maj,
                        ver_min,
                        req.request_id,
                        STATUS_SERVER_ERROR_INTERNAL_ERROR,
                        &err.to_string(),
                    ),
                    false,
                );
            }
        };

        let appended = match stream_payload_into_file(
            reader,
            &mut dst,
            max_additional,
            quota_remaining,
            &mut prefix,
            &mut prefix_len,
        ) {
            Ok(n) => n,
            Err(err) => {
                drop(dst);
                if created_new {
                    let _ = fs::remove_file(&spool_path);
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(job) = st.jobs.get_mut(&job_id) {
                        job.spool_path = None;
                    }
                }
                let (status, msg) = match err {
                    StreamPayloadError::BodyTooLarge => (
                        STATUS_CLIENT_ERROR_BAD_REQUEST,
                        "Document exceeds maximum size".to_string(),
                    ),
                    StreamPayloadError::QuotaExceeded => (
                        STATUS_CLIENT_ERROR_NOT_POSSIBLE,
                        "Print spool disk quota exceeded".to_string(),
                    ),
                    StreamPayloadError::Io(e) => (STATUS_SERVER_ERROR_INTERNAL_ERROR, e.to_string()),
                };
                return (
                    self.error_response(ver_maj, ver_min, req.request_id, status, &msg),
                    false,
                );
            }
        };
        drop(dst);

        let submission = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(job) = st.jobs.get_mut(&job_id) else {
                let _ = fs::remove_file(&spool_path);
                return (
                    self.error_response(
                        ver_maj,
                        ver_min,
                        req.request_id,
                        STATUS_CLIENT_ERROR_NOT_FOUND,
                        "Job not found",
                    ),
                    true,
                );
            };
            if let Some(fmt) = req.get_str(Some(TAG_OPERATION_ATTRIBUTES), "document-format") {
                job.document_format = fmt;
            }
            if let Some(doc_name) = req.get_str(Some(TAG_OPERATION_ATTRIBUTES), "document-name") {
                job.document_name = Some(doc_name);
            }
            job.bytes_total = job.bytes_total.saturating_add(appended);
            job.header_prefix = prefix;
            job.header_prefix_len = prefix_len;

            if !last_document {
                let snapshot = job.clone();
                drop(st);
                let mut enc =
                    self.begin_response(ver_maj, ver_min, STATUS_OK, req.request_id, None);
                enc.begin_group(TAG_JOB_ATTRIBUTES);
                write_job_summary_attrs(&mut enc, &snapshot);
                return (enc.finish(), true);
            }

            job.state = JOB_STATE_PROCESSING;
            job.state_reason = "job-printing".to_string();
            let final_spool = job.spool_path.take().unwrap_or(spool_path);
            SpooledPrintJob {
                job_id: job.job_id,
                job_name: job.job_name.clone(),
                document_format: job.document_format.clone(),
                document_name: job.document_name.clone(),
                requesting_user: Some(job.requesting_user.clone()),
                copies: job.copies,
                sides: job.sides.clone(),
                media: job.media.clone(),
                spool_path: final_spool,
                bytes_len: job.bytes_total,
                header_prefix: job.header_prefix,
                header_prefix_len: job.header_prefix_len,
            }
        };

        let result = self.backend.submit_spooled_job(&submission);
        let completed_at = self.up_time_secs();

        let (status, msg, snapshot) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let (status, msg) = match result {
                Ok(()) => {
                    if let Some(job) = st.jobs.get_mut(&job_id) {
                        job.state = JOB_STATE_COMPLETED;
                        job.state_reason = "job-completed-successfully".to_string();
                        job.completed_at = Some(completed_at);
                    }
                    (STATUS_OK, None)
                }
                Err(err) => {
                    if let Some(job) = st.jobs.get_mut(&job_id) {
                        job.state = JOB_STATE_ABORTED;
                        job.state_reason = "aborted-by-system".to_string();
                        job.completed_at = Some(completed_at);
                    }
                    let code = match err {
                        PrintSubmitError::RateLimited | PrintSubmitError::QuotaExceeded => {
                            STATUS_CLIENT_ERROR_NOT_POSSIBLE
                        }
                        PrintSubmitError::Io(_) => STATUS_SERVER_ERROR_INTERNAL_ERROR,
                    };
                    (code, Some(err.to_string()))
                }
            };
            let snap = st.jobs.get(&job_id).cloned();
            (status, msg, snap)
        };

        let mut enc =
            self.begin_response(ver_maj, ver_min, status, req.request_id, msg.as_deref());
        if let Some(job) = snapshot {
            enc.begin_group(TAG_JOB_ATTRIBUTES);
            write_job_summary_attrs(&mut enc, &job);
        }
        (enc.finish(), true)
    }

    fn handle_print_job_stream<R: Read>(
        &self,
        req: &IppMessage,
        reader: &mut R,
        ver_maj: u8,
        ver_min: u8,
    ) -> (Vec<u8>, bool) {
        if let Some(uri) = req.get_str(Some(TAG_OPERATION_ATTRIBUTES), "printer-uri")
            && !printer_uri_matches(&uri)
        {
            return (
                self.error_response(
                    ver_maj,
                    ver_min,
                    req.request_id,
                    STATUS_CLIENT_ERROR_NOT_FOUND,
                    "Printer not found",
                ),
                false,
            );
        }

        let (spool_path, mut dst, quota_remaining) = match self.open_new_staging_file() {
            Ok(v) => v,
            Err(err) => {
                return (
                    self.error_response(
                        ver_maj,
                        ver_min,
                        req.request_id,
                        STATUS_SERVER_ERROR_INTERNAL_ERROR,
                        &err.to_string(),
                    ),
                    false,
                );
            }
        };
        let mut prefix = [0u8; 16];
        let mut prefix_len = 0usize;
        let bytes_len = match stream_payload_into_file(
            reader,
            &mut dst,
            MAX_HTTP_BODY_BYTES as u64,
            quota_remaining,
            &mut prefix,
            &mut prefix_len,
        ) {
            Ok(n) => n,
            Err(err) => {
                drop(dst);
                let _ = fs::remove_file(&spool_path);
                let (status, msg) = match err {
                    StreamPayloadError::BodyTooLarge => (
                        STATUS_CLIENT_ERROR_BAD_REQUEST,
                        "Document exceeds maximum size".to_string(),
                    ),
                    StreamPayloadError::QuotaExceeded => (
                        STATUS_CLIENT_ERROR_NOT_POSSIBLE,
                        "Print spool disk quota exceeded".to_string(),
                    ),
                    StreamPayloadError::Io(e) => (STATUS_SERVER_ERROR_INTERNAL_ERROR, e.to_string()),
                };
                return (
                    self.error_response(ver_maj, ver_min, req.request_id, status, &msg),
                    false,
                );
            }
        };
        drop(dst);

        let (job_id, doc) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let job_id = st.next_job_id;
            st.next_job_id = st.next_job_id.saturating_add(1);
            let mut record = build_job_record(
                job_id,
                req,
                self.up_time_secs(),
                JOB_STATE_PROCESSING,
                "job-printing",
            );
            record.bytes_total = bytes_len;
            record.header_prefix = prefix;
            record.header_prefix_len = prefix_len;
            let doc = SpooledPrintJob {
                job_id,
                job_name: record.job_name.clone(),
                document_format: record.document_format.clone(),
                document_name: record.document_name.clone(),
                requesting_user: Some(record.requesting_user.clone()),
                copies: record.copies,
                sides: record.sides.clone(),
                media: record.media.clone(),
                spool_path,
                bytes_len,
                header_prefix: prefix,
                header_prefix_len: prefix_len,
            };
            st.jobs.insert(job_id, record);
            prune_old_jobs(&mut st.jobs);
            (job_id, doc)
        };

        let result = self.backend.submit_spooled_job(&doc);
        let completed_at = self.up_time_secs();

        let (status, msg, snapshot) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let (status, msg) = match result {
                Ok(()) => {
                    if let Some(job) = st.jobs.get_mut(&job_id) {
                        job.state = JOB_STATE_COMPLETED;
                        job.state_reason = "job-completed-successfully".to_string();
                        job.completed_at = Some(completed_at);
                    }
                    (STATUS_OK, None)
                }
                Err(err) => {
                    if let Some(job) = st.jobs.get_mut(&job_id) {
                        job.state = JOB_STATE_ABORTED;
                        job.state_reason = "aborted-by-system".to_string();
                        job.completed_at = Some(completed_at);
                    }
                    let code = match err {
                        PrintSubmitError::RateLimited | PrintSubmitError::QuotaExceeded => {
                            STATUS_CLIENT_ERROR_NOT_POSSIBLE
                        }
                        PrintSubmitError::Io(_) => STATUS_SERVER_ERROR_INTERNAL_ERROR,
                    };
                    (code, Some(err.to_string()))
                }
            };
            let snap = st.jobs.get(&job_id).cloned();
            (status, msg, snap)
        };

        let mut enc =
            self.begin_response(ver_maj, ver_min, status, req.request_id, msg.as_deref());
        if let Some(job) = snapshot {
            enc.begin_group(TAG_JOB_ATTRIBUTES);
            write_job_summary_attrs(&mut enc, &job);
        }
        (enc.finish(), true)
    }

    fn handle_get_jobs(&self, req: &IppMessage, ver_maj: u8, ver_min: u8) -> Vec<u8> {
        let which = req
            .get_str(Some(TAG_OPERATION_ATTRIBUTES), "which-jobs")
            .unwrap_or_else(|| "not-completed".to_string());
        let my_jobs = req
            .get_bool(Some(TAG_OPERATION_ATTRIBUTES), "my-jobs")
            .unwrap_or(false);
        let requesting_user =
            req.get_str(Some(TAG_OPERATION_ATTRIBUTES), "requesting-user-name");
        let limit = req
            .get_i32(Some(TAG_OPERATION_ATTRIBUTES), "limit")
            .filter(|&l| l > 0)
            .map(|l| l as usize);

        let matching: Vec<JobRecord> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let iter = st.jobs.values().filter(|job| {
                let state_ok = match which.as_str() {
                    "completed" => matches!(
                        job.state,
                        JOB_STATE_CANCELED | JOB_STATE_ABORTED | JOB_STATE_COMPLETED
                    ),
                    "all" => true,
                    _ => matches!(
                        job.state,
                        JOB_STATE_PENDING | JOB_STATE_PENDING_HELD | JOB_STATE_PROCESSING
                    ),
                };
                if !state_ok {
                    return false;
                }
                if my_jobs && let Some(ref user) = requesting_user {
                    return job.requesting_user == *user;
                }
                true
            });
            match limit {
                Some(n) => iter.take(n).cloned().collect(),
                None => iter.cloned().collect(),
            }
        };

        let mut enc = self.begin_response(ver_maj, ver_min, STATUS_OK, req.request_id, None);
        for job in &matching {
            enc.begin_group(TAG_JOB_ATTRIBUTES);
            write_job_full_attrs(&mut enc, job);
        }
        enc.finish()
    }

    fn handle_get_job_attributes(&self, req: &IppMessage, ver_maj: u8, ver_min: u8) -> Vec<u8> {
        let Some(job_id) = extract_job_id(req) else {
            return self.error_response(
                ver_maj,
                ver_min,
                req.request_id,
                STATUS_CLIENT_ERROR_BAD_REQUEST,
                "Missing job-id or job-uri",
            );
        };
        let snapshot = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.jobs.get(&job_id).cloned()
        };
        let Some(job) = snapshot else {
            return self.error_response(
                ver_maj,
                ver_min,
                req.request_id,
                STATUS_CLIENT_ERROR_NOT_FOUND,
                "Job not found",
            );
        };
        let mut enc = self.begin_response(ver_maj, ver_min, STATUS_OK, req.request_id, None);
        enc.begin_group(TAG_JOB_ATTRIBUTES);
        write_job_full_attrs(&mut enc, &job);
        enc.finish()
    }

    fn handle_cancel_job(&self, req: &IppMessage, ver_maj: u8, ver_min: u8) -> Vec<u8> {
        let Some(job_id) = extract_job_id(req) else {
            return self.error_response(
                ver_maj,
                ver_min,
                req.request_id,
                STATUS_CLIENT_ERROR_BAD_REQUEST,
                "Missing job-id or job-uri",
            );
        };
        let now = self.up_time_secs();
        let outcome = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match st.jobs.get_mut(&job_id) {
                None => Err((STATUS_CLIENT_ERROR_NOT_FOUND, "Job not found")),
                Some(job)
                    if matches!(
                        job.state,
                        JOB_STATE_CANCELED | JOB_STATE_ABORTED | JOB_STATE_COMPLETED
                    ) =>
                {
                    Err((
                        STATUS_CLIENT_ERROR_NOT_POSSIBLE,
                        "Job is already finished",
                    ))
                }
                Some(job) => {
                    job.state = JOB_STATE_CANCELED;
                    job.state_reason = "job-canceled-by-user".to_string();
                    if let Some(path) = job.spool_path.take() {
                        let _ = fs::remove_file(path);
                    }
                    job.completed_at = Some(now);
                    Ok(())
                }
            }
        };
        match outcome {
            Ok(()) => self
                .begin_response(ver_maj, ver_min, STATUS_OK, req.request_id, None)
                .finish(),
            Err((status, msg)) => self.error_response(ver_maj, ver_min, req.request_id, status, msg),
        }
    }
}

fn negotiate_ipp_version(major: u8, minor: u8) -> (u8, u8) {
    match (major, minor) {
        (1, 0) | (1, 1) => (1, 1),
        (2, 0) => (2, 0),
        _ => (2, 0),
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn printer_uri_matches(uri: &str) -> bool {
    let trimmed = uri.trim_end_matches('/');
    if let Some((_, tail)) = trimmed.rsplit_once("/printers/") {
        let decoded = percent_decode(tail);
        if decoded == PRINTER_SLUG
            || decoded == "Print_via_macOS"
            || decoded == PRINTER_NAME
            || decoded == localized_printer_name()
        {
            return true;
        }
        return i18n::available_locales()
            .iter()
            .any(|&loc| i18n::tr_for(loc, "print.printer_name") == decoded);
    }
    true
}

fn is_printer_ppd_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/printers/") else {
        return false;
    };
    let Some(slug) = rest.strip_suffix(".ppd") else {
        return false;
    };
    !slug.is_empty() && !slug.contains('/')
}

fn is_printer_path(path: &str) -> bool {
    let Some(slug) = path.strip_prefix("/printers/") else {
        return false;
    };
    !slug.is_empty() && !slug.contains('/') && !slug.ends_with(".ppd")
}

fn build_attr_filter(requested: &[String]) -> Option<HashSet<String>> {
    if requested.is_empty() {
        return None;
    }
    if requested.iter().any(|s| {
        s == "all" || s == "printer-description" || s == "job-template"
    }) {
        return None;
    }
    Some(requested.iter().cloned().collect())
}

fn extract_job_id(req: &IppMessage) -> Option<i32> {
    if let Some(id) = req.get_i32(Some(TAG_OPERATION_ATTRIBUTES), "job-id") {
        return Some(id);
    }
    if let Some(uri) = req.get_str(Some(TAG_OPERATION_ATTRIBUTES), "job-uri")
        && let Some((_, tail)) = uri.trim_end_matches('/').rsplit_once('/')
        && let Ok(id) = tail.parse::<i32>()
    {
        return Some(id);
    }
    None
}

fn build_job_record(
    job_id: i32,
    req: &IppMessage,
    created_at: i32,
    state: i32,
    reason: &str,
) -> JobRecord {
    let job_name = req
        .get_str(Some(TAG_OPERATION_ATTRIBUTES), "job-name")
        .or_else(|| req.get_str(Some(TAG_JOB_ATTRIBUTES), "job-name"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Job {job_id}"));
    let document_format = req
        .get_str(Some(TAG_OPERATION_ATTRIBUTES), "document-format")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "application/pdf".to_string());
    let document_name = req.get_str(Some(TAG_OPERATION_ATTRIBUTES), "document-name");
    let requesting_user = req
        .get_str(Some(TAG_OPERATION_ATTRIBUTES), "requesting-user-name")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "user".to_string());
    let copies = req
        .get_i32(Some(TAG_JOB_ATTRIBUTES), "copies")
        .or_else(|| req.get_i32(Some(TAG_OPERATION_ATTRIBUTES), "copies"))
        .unwrap_or(1)
        .clamp(1, 99);
    let sides = req
        .get_str(Some(TAG_JOB_ATTRIBUTES), "sides")
        .or_else(|| req.get_str(Some(TAG_OPERATION_ATTRIBUTES), "sides"));
    let media = req
        .get_str(Some(TAG_JOB_ATTRIBUTES), "media")
        .or_else(|| req.get_str(Some(TAG_OPERATION_ATTRIBUTES), "media"));

    JobRecord {
        job_id,
        job_name,
        document_format,
        document_name,
        requesting_user,
        copies,
        sides,
        media,
        state,
        state_reason: reason.to_string(),
        spool_path: None,
        header_prefix: [0u8; 16],
        header_prefix_len: 0,
        bytes_total: 0,
        created_at,
        completed_at: None,
    }
}

fn prune_old_jobs(jobs: &mut BTreeMap<i32, JobRecord>) {
    while jobs.len() > MAX_RETAINED_JOBS {
        let oldest_done = jobs
            .iter()
            .find(|(_, j)| {
                matches!(
                    j.state,
                    JOB_STATE_CANCELED | JOB_STATE_ABORTED | JOB_STATE_COMPLETED
                )
            })
            .map(|(&id, _)| id);
        if let Some(id) = oldest_done {
            if let Some(mut removed) = jobs.remove(&id)
                && let Some(path) = removed.spool_path.take()
            {
                let _ = fs::remove_file(path);
            }
        } else {
            break;
        }
    }
}

fn write_job_summary_attrs(enc: &mut IppEncoder, job: &JobRecord) {
    let uri = format!("ipp://localhost/jobs/{}", job.job_id);
    enc.put_str(TAG_URI, "job-uri", &uri);
    enc.put_i32(TAG_INTEGER, "job-id", job.job_id);
    enc.put_i32(TAG_ENUM, "job-state", job.state);
    enc.put_str(TAG_KEYWORD, "job-state-reasons", &job.state_reason);
}

fn write_job_full_attrs(enc: &mut IppEncoder, job: &JobRecord) {
    write_job_summary_attrs(enc, job);
    enc.put_str(TAG_URI, "job-printer-uri", PRINTER_URI);
    enc.put_str(TAG_NAME_WITHOUT_LANGUAGE, "job-name", &job.job_name);
    enc.put_str(
        TAG_NAME_WITHOUT_LANGUAGE,
        "job-originating-user-name",
        &job.requesting_user,
    );
    enc.put_str(TAG_MIME_MEDIA_TYPE, "document-format", &job.document_format);
    enc.put_i32(TAG_INTEGER, "copies", job.copies);
    let k_octets = job.bytes_total.div_ceil(1024).min(i32::MAX as u64) as i32;
    enc.put_i32(TAG_INTEGER, "job-k-octets", k_octets);
    enc.put_i32(TAG_INTEGER, "time-at-creation", job.created_at);
    enc.put_i32(TAG_INTEGER, "time-at-processing", job.created_at);
    if let Some(done) = job.completed_at {
        enc.put_i32(TAG_INTEGER, "time-at-completed", done);
    }
}

// ============================================================================
// HTTP/1.1 over AF_UNIX Server (0.0% idle CPU)
// ============================================================================

struct HttpRequestHead {
    method: String,
    target: String,
    keep_alive: bool,
    body_mode: HttpBodyMode,
}

enum HttpBodyMode {
    Empty,
    ContentLength(u64),
    Chunked,
}

enum HttpBodyReader<'a, R: BufRead> {
    Empty,
    Fixed {
        reader: &'a mut R,
        remaining: u64,
    },
    Chunked {
        reader: &'a mut R,
        chunk_remaining: usize,
        total_read: u64,
        done: bool,
    },
}

impl<'a, R: BufRead> HttpBodyReader<'a, R> {
    fn new(reader: &'a mut R, mode: HttpBodyMode) -> Self {
        match mode {
            HttpBodyMode::Empty => Self::Empty,
            HttpBodyMode::ContentLength(len) => Self::Fixed {
                reader,
                remaining: len,
            },
            HttpBodyMode::Chunked => Self::Chunked {
                reader,
                chunk_remaining: 0,
                total_read: 0,
                done: false,
            },
        }
    }
}

impl<R: BufRead> Read for HttpBodyReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        match self {
            Self::Empty => Ok(0),
            Self::Fixed { reader, remaining } => {
                if *remaining == 0 {
                    return Ok(0);
                }
                let want = (*remaining).min(out.len() as u64) as usize;
                let n = reader.read(&mut out[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated Content-Length HTTP body",
                    ));
                }
                *remaining -= n as u64;
                Ok(n)
            }
            Self::Chunked {
                reader,
                chunk_remaining,
                total_read,
                done,
            } => {
                if *done {
                    return Ok(0);
                }
                while *chunk_remaining == 0 {
                    let Some(size_line) = read_crlf_line(*reader, MAX_HTTP_HEADER_LINE)? else {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF while reading chunk size",
                        ));
                    };
                    let hex_part = size_line.split(';').next().unwrap_or("").trim();
                    let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid chunk size: {hex_part}"),
                        )
                    })?;
                    if chunk_len == 0 {
                        for _ in 0..MAX_HTTP_HEADERS {
                            let Some(trailer) = read_crlf_line(*reader, MAX_HTTP_HEADER_LINE)?
                            else {
                                break;
                            };
                            if trailer.is_empty() {
                                break;
                            }
                        }
                        *done = true;
                        return Ok(0);
                    }
                    if total_read.saturating_add(chunk_len as u64) > MAX_HTTP_BODY_BYTES as u64 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunked HTTP body exceeds limit",
                        ));
                    }
                    *chunk_remaining = chunk_len;
                }
                let want = (*chunk_remaining).min(out.len());
                let n = reader.read(&mut out[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated HTTP chunk payload",
                    ));
                }
                *chunk_remaining -= n;
                *total_read = total_read.saturating_add(n as u64);
                if *chunk_remaining == 0 {
                    let mut crlf = [0u8; 2];
                    reader.read_exact(&mut crlf)?;
                    if crlf != *b"\r\n" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing CRLF after HTTP chunk",
                        ));
                    }
                }
                Ok(n)
            }
        }
    }
}

fn read_crlf_line<R: BufRead>(reader: &mut R, max_len: usize) -> io::Result<Option<String>> {
    let mut raw = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            if raw.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP line",
            ));
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if raw.len() + take > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP line exceeds limit",
                ));
            }
            raw.extend_from_slice(&buf[..take]);
            reader.consume(take);
            while raw.ends_with(b"\n") || raw.ends_with(b"\r") {
                raw.pop();
            }
            return Ok(Some(String::from_utf8_lossy(&raw).into_owned()));
        }
        let len = buf.len();
        if raw.len() + len > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP line exceeds limit",
            ));
        }
        raw.extend_from_slice(buf);
        reader.consume(len);
    }
}

fn read_http_head<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> io::Result<Option<HttpRequestHead>> {
    let Some(request_line) = read_crlf_line(reader, MAX_HTTP_HEADER_LINE)? else {
        return Ok(None);
    };
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing HTTP method",
        ));
    };
    let Some(target) = parts.next() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing HTTP target",
        ));
    };
    let version = parts.next().unwrap_or("HTTP/1.1");

    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut expect_continue = false;
    let mut connection_header: Option<String> = None;

    for _ in 0..MAX_HTTP_HEADERS {
        let Some(line) = read_crlf_line(reader, MAX_HTTP_HEADER_LINE)? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF in HTTP headers",
            ));
        };
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let len = val.parse::<u64>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
                })?;
                if len > MAX_HTTP_BODY_BYTES as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Content-Length exceeds limit",
                    ));
                }
                content_length = Some(len);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if val.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
            } else if name.eq_ignore_ascii_case("expect") {
                if val.to_ascii_lowercase().contains("100-continue") {
                    expect_continue = true;
                }
            } else if name.eq_ignore_ascii_case("connection") {
                connection_header = Some(val.to_ascii_lowercase());
            }
        }
    }

    if expect_continue {
        writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        writer.flush()?;
    }

    let body_mode = if chunked {
        HttpBodyMode::Chunked
    } else if let Some(len) = content_length {
        HttpBodyMode::ContentLength(len)
    } else {
        HttpBodyMode::Empty
    };

    let keep_alive = match connection_header.as_deref() {
        Some(v) if v.contains("close") => false,
        Some(v) if v.contains("keep-alive") => true,
        _ => version != "HTTP/1.0",
    };

    Ok(Some(HttpRequestHead {
        method: method.to_string(),
        target: target.to_string(),
        keep_alive,
        body_mode,
    }))
}

fn write_http_response<W: Write>(
    writer: &mut W,
    status: &str,
    content_type: &str,
    body: &[u8],
    send_body: bool,
    keep_alive: bool,
) -> io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Server: CUPS/2.4 IPP/2.0\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: {conn}\r\n\
         \r\n",
        body.len()
    );
    writer.write_all(header.as_bytes())?;
    if send_body && !body.is_empty() {
        writer.write_all(body)?;
    }
    writer.flush()
}

fn handle_client_connection(stream: UnixStream, service: Arc<IppPrintService>) {
    let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));

    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);

    loop {
        let req = match read_http_head(&mut reader, &mut writer) {
            Ok(Some(req)) => req,
            Ok(None) => break,
            Err(_) => {
                let _ = write_http_response(
                    &mut writer,
                    "400 Bad Request",
                    "text/plain",
                    b"Bad Request\n",
                    true,
                    false,
                );
                break;
            }
        };

        let path = req.target.split('?').next().unwrap_or(&req.target).to_string();
        let mut keep_alive = req.keep_alive;
        let write_res = match (req.method.as_str(), path.as_str()) {
            ("GET" | "HEAD", p) if is_printer_ppd_path(p) => {
                let mut body_reader = HttpBodyReader::new(&mut reader, req.body_mode);
                drain_reader(&mut body_reader);
                let ppd = render_localized_ppd();
                write_http_response(
                    &mut writer,
                    "200 OK",
                    "application/vnd.cups-ppd",
                    ppd.as_bytes(),
                    req.method == "GET",
                    keep_alive,
                )
            }
            ("GET" | "HEAD", p) if p == "/" || is_printer_path(p) => {
                let mut body_reader = HttpBodyReader::new(&mut reader, req.body_mode);
                drain_reader(&mut body_reader);
                let banner = format!("{}\n", i18n::tr("print.bridge_banner"));
                write_http_response(
                    &mut writer,
                    "200 OK",
                    "text/plain; charset=utf-8",
                    banner.as_bytes(),
                    req.method == "GET",
                    keep_alive,
                )
            }
            ("POST", p)
                if p == "/"
                    || p == "/printers"
                    || p == "/printers/"
                    || is_printer_path(p)
                    || p == "/jobs"
                    || p == "/jobs/"
                    || p.starts_with("/jobs/") =>
            {
                let mut body_reader = HttpBodyReader::new(&mut reader, req.body_mode);
                let (ipp_resp, body_consumed) = service.handle_ipp_stream(&mut body_reader);
                if !body_consumed {
                    keep_alive = false;
                }
                write_http_response(
                    &mut writer,
                    "200 OK",
                    "application/ipp",
                    &ipp_resp,
                    true,
                    keep_alive,
                )
            }
            _ => {
                keep_alive = false;
                write_http_response(
                    &mut writer,
                    "404 Not Found",
                    "text/plain",
                    b"Not Found\n",
                    req.method != "HEAD",
                    false,
                )
            }
        };

        if write_res.is_err() || !keep_alive {
            break;
        }
    }
}

/// Active Unix-socket CUPS/IPP print bridge server.
///
/// Sleeps in `poll(2)` with an infinite timeout (`0.0%` idle CPU) and shuts down
/// cleanly when dropped.
pub struct PrintBridgeServer {
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    shutdown_tx: Option<UnixStream>,
    accept_thread: Option<JoinHandle<()>>,
}

impl PrintBridgeServer {
    pub fn start(socket_path: PathBuf, backend: Arc<dyn PrintBackend>) -> io::Result<Self> {
        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.is_dir()
        {
            fs::create_dir_all(parent)?;
        }
        if socket_path.exists() {
            let _ = fs::remove_file(&socket_path);
        }

        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let (shutdown_rx, shutdown_tx) = UnixStream::pair()?;
        shutdown_rx.set_nonblocking(true)?;
        shutdown_tx.set_nonblocking(true)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        backend.sweep_stale_spool();
        let service = Arc::new(IppPrintService::new(backend));
        let active_conns = Arc::new(AtomicUsize::new(0));

        // SAFETY: `geteuid` is thread-safe and always succeeds.
        let expected_uid = unsafe { libc::geteuid() };

        let accept_thread = thread::Builder::new()
            .name("wc-print-bridge".to_string())
            .spawn(move || {
                accept_loop(
                    listener,
                    shutdown_rx,
                    shutdown_bg,
                    service,
                    active_conns,
                    expected_uid,
                );
            })?;

        Ok(Self {
            socket_path,
            shutdown,
            shutdown_tx: Some(shutdown_tx),
            accept_thread: Some(accept_thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(mut tx) = self.shutdown_tx.take() {
            let _ = tx.write_all(&[1u8]);
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for PrintBridgeServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn accept_loop(
    listener: UnixListener,
    shutdown_rx: UnixStream,
    shutdown: Arc<AtomicBool>,
    service: Arc<IppPrintService>,
    active_conns: Arc<AtomicUsize>,
    expected_uid: u32,
) {
    while !shutdown.load(Ordering::SeqCst) {
        let mut entries = [
            PollEntry::new(listener.as_fd(), libc::POLLIN),
            PollEntry::new(shutdown_rx.as_fd(), libc::POLLIN),
        ];
        if poll_fds(&mut entries, -1).is_err() {
            break;
        }
        if entries[1].revents != 0 || shutdown.load(Ordering::SeqCst) {
            break;
        }
        if entries[0].revents & libc::POLLIN != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let uid_ok = peer_uid(stream.as_raw_fd())
                            .map(|uid| uid == expected_uid)
                            .unwrap_or(false);
                        if !uid_ok {
                            drop(stream);
                            continue;
                        }
                        if stream.set_nonblocking(false).is_err() {
                            drop(stream);
                            continue;
                        }
                        if active_conns.load(Ordering::SeqCst) >= MAX_ACTIVE_CONNECTIONS {
                            drop(stream);
                            continue;
                        }
                        active_conns.fetch_add(1, Ordering::SeqCst);
                        let svc = Arc::clone(&service);
                        let conns = Arc::clone(&active_conns);
                        let spawn_res = thread::Builder::new()
                            .name("wc-print-client".to_string())
                            .spawn(move || {
                                handle_client_connection(stream, svc);
                                conns.fetch_sub(1, Ordering::SeqCst);
                            });
                        if spawn_res.is_err() {
                            active_conns.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return,
                }
            }
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::atomic::AtomicU64;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("wc-hw-print-{prefix}-{pid}-{n}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct RawHttpResponse {
        status_line: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    fn read_raw_http_response(reader: &mut BufReader<UnixStream>) -> RawHttpResponse {
        let status_line = read_crlf_line(reader, MAX_HTTP_HEADER_LINE)
            .unwrap()
            .expect("expected HTTP status line");
        let mut headers = BTreeMap::new();
        loop {
            let line = read_crlf_line(reader, MAX_HTTP_HEADER_LINE)
                .unwrap()
                .expect("expected header or blank line");
            if line.is_empty() {
                break;
            }
            let (k, v) = line.split_once(':').unwrap();
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
        let len: usize = headers
            .get("content-length")
            .map(|s| s.parse().unwrap())
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).unwrap();
        RawHttpResponse {
            status_line,
            headers,
            body,
        }
    }

    fn send_ipp_post(
        sock_path: &Path,
        http_path: &str,
        ipp_body: &[u8],
    ) -> (RawHttpResponse, IppMessage) {
        let mut stream = UnixStream::connect(sock_path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req = format!(
            "POST {http_path} HTTP/1.1\r\n\
             Host: localhost\r\n\
             Content-Type: application/ipp\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n",
            ipp_body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.write_all(ipp_body).unwrap();
        stream.flush().unwrap();

        let mut reader = BufReader::new(stream);
        let http = read_raw_http_response(&mut reader);
        assert!(http.status_line.starts_with("HTTP/1.1 200"));
        assert_eq!(
            http.headers.get("content-type").map(String::as_str),
            Some("application/ipp")
        );
        let ipp = IppMessage::decode(&http.body).unwrap();
        (http, ipp)
    }

    fn build_op_req(op: u16, req_id: u32) -> IppEncoder {
        let mut enc = IppEncoder::new(2, 0, op, req_id);
        enc.begin_group(TAG_OPERATION_ATTRIBUTES);
        enc.put_str(TAG_CHARSET, "attributes-charset", "utf-8");
        enc.put_str(TAG_NATURAL_LANGUAGE, "attributes-natural-language", "en");
        enc
    }

    #[test]
    fn cups_get_printers_and_default_expose_print_via_macos() {
        let dir = TempDir::new("printers");
        let sock = dir.path().join("cups.sock");
        let backend = Arc::new(MockPrintBackend::new());
        let _server = PrintBridgeServer::start(sock.clone(), backend).unwrap();

        // Socket permissions must be 0600.
        let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // CUPS-Get-Printers
        let expected_name = localized_printer_name();
        let req_bytes = build_op_req(OP_CUPS_GET_PRINTERS, 101).finish();
        let (_, resp) = send_ipp_post(&sock, "/", &req_bytes);
        assert_eq!(resp.code, STATUS_OK);
        assert_eq!(resp.request_id, 101);
        let printer_name = resp
            .get_str(Some(TAG_PRINTER_ATTRIBUTES), "printer-name")
            .expect("printer-name must be present");
        assert_eq!(printer_name, expected_name);
        assert!(
            !printer_name.contains('_'),
            "printer-name must not contain underscores: {printer_name}"
        );
        assert_eq!(
            resp.get_str(Some(TAG_PRINTER_ATTRIBUTES), "printer-info")
                .as_deref(),
            Some(expected_name)
        );
        assert_eq!(
            resp.get_str(Some(TAG_PRINTER_ATTRIBUTES), "printer-make-and-model")
                .as_deref(),
            Some(expected_name)
        );
        assert_eq!(
            resp.get_str(Some(TAG_PRINTER_ATTRIBUTES), "printer-location")
                .as_deref(),
            Some("macOS")
        );
        let printer_uri = resp
            .get_str(Some(TAG_PRINTER_ATTRIBUTES), "printer-uri-supported")
            .expect("printer-uri-supported must be present");
        assert_eq!(printer_uri, PRINTER_URI);
        assert!(
            !printer_uri.contains(' '),
            "printer-uri-supported must not contain unencoded spaces: {printer_uri}"
        );
        assert_eq!(
            resp.get_i32(Some(TAG_PRINTER_ATTRIBUTES), "printer-state"),
            Some(PRINTER_STATE_IDLE)
        );
        assert_eq!(
            resp.get_i32(Some(TAG_PRINTER_ATTRIBUTES), "printer-type"),
            Some(PRINTER_TYPE_FLAGS)
        );
        assert_eq!(
            resp.get_bool(Some(TAG_PRINTER_ATTRIBUTES), "printer-is-accepting-jobs"),
            Some(true)
        );
        assert_eq!(
            resp.get_bool(Some(TAG_PRINTER_ATTRIBUTES), "color-supported"),
            Some(true)
        );
        assert_eq!(
            resp.get_str(Some(TAG_PRINTER_ATTRIBUTES), "document-format-default")
                .as_deref(),
            Some("application/pdf")
        );
        let formats = resp.get_strs(Some(TAG_PRINTER_ATTRIBUTES), "document-format-supported");
        assert!(formats.contains(&"application/pdf".to_string()));
        assert!(formats.contains(&"text/plain".to_string()));

        // CUPS-Get-Default
        let def_bytes = build_op_req(OP_CUPS_GET_DEFAULT, 102).finish();
        let (_, def_resp) = send_ipp_post(&sock, "/", &def_bytes);
        assert_eq!(def_resp.code, STATUS_OK);
        assert_eq!(def_resp.request_id, 102);
        assert_eq!(
            def_resp
                .get_str(Some(TAG_PRINTER_ATTRIBUTES), "printer-info")
                .as_deref(),
            Some(expected_name)
        );

        // Get-Printer-Attributes with unknown printer returns client-error-not-found
        let mut bad = build_op_req(OP_GET_PRINTER_ATTRIBUTES, 103);
        bad.put_str(TAG_URI, "printer-uri", "ipp://localhost/printers/NoSuch");
        let (_, bad_resp) = send_ipp_post(&sock, "/printers/Print-via-macOS", &bad.finish());
        assert_eq!(bad_resp.code, STATUS_CLIENT_ERROR_NOT_FOUND);

        // Get-Printer-Attributes accepts new slug, percent-encoded spaces, and legacy underscore URI.
        for uri in [
            "ipp://localhost/printers/Print-via-macOS",
            "ipp://localhost/printers/Print%20via%20macOS",
            "ipp://localhost/printers/Print_via_macOS",
            "ipp://localhost/printers/%C3%9Cber%20macOS%20drucken",
        ] {
            let mut ok_req = build_op_req(OP_GET_PRINTER_ATTRIBUTES, 104);
            ok_req.put_str(TAG_URI, "printer-uri", uri);
            let (_, ok_resp) = send_ipp_post(&sock, "/printers/Print-via-macOS", &ok_req.finish());
            assert_eq!(ok_resp.code, STATUS_OK, "URI should match: {uri}");
        }
    }

    #[test]
    fn get_ppd_returns_valid_macos_pdf_ppd() {
        let dir = TempDir::new("ppd");
        let sock = dir.path().join("cups.sock");
        let backend = Arc::new(MockPrintBackend::new());
        let _server = PrintBridgeServer::start(sock.clone(), backend).unwrap();

        let expected_name = localized_printer_name();
        for ppd_target in [
            "/printers/Print-via-macOS.ppd",
            "/printers/Print%20via%20macOS.ppd",
            "/printers/Print_via_macOS.ppd?version=2",
        ] {
            let mut stream = UnixStream::connect(&sock).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let req = format!(
                "GET {ppd_target} HTTP/1.1\r\n\
                 Host: localhost\r\n\
                 Connection: close\r\n\
                 \r\n"
            );
            stream.write_all(req.as_bytes()).unwrap();
            stream.flush().unwrap();

            let mut reader = BufReader::new(stream);
            let resp = read_raw_http_response(&mut reader);
            assert_eq!(resp.status_line, "HTTP/1.1 200 OK", "target={ppd_target}");
            assert_eq!(
                resp.headers.get("content-type").map(String::as_str),
                Some("application/vnd.cups-ppd")
            );
            let ppd = String::from_utf8(resp.body).unwrap();
            assert!(ppd.contains("*PCFileName: \"MACOSPDF.PPD\""));
            assert!(ppd.contains(&format!("*NickName: \"{expected_name}\"")));
            assert!(ppd.contains(&format!("*ModelName: \"{expected_name}\"")));
            assert!(ppd.contains(&format!("*ShortNickName: \"{expected_name}\"")));
            assert!(ppd.contains("*ColorDevice: True"));
            assert!(ppd.contains("*DefaultColorSpace: RGB"));
            assert!(ppd.contains("*cupsFilter2: \"application/pdf application/pdf 0 -\""));
            assert!(ppd.contains("*PageSize Letter"));
            assert!(ppd.contains("*PageSize A4"));
            assert!(ppd.contains("*PageSize Legal"));
            assert!(ppd.contains("*Duplex DuplexNoTumble"));
            assert!(ppd.contains("*Duplex DuplexTumble"));
        }

        // Verify localized PPD rendering for non-English locales.
        let de_ppd = render_ppd_for_name(i18n::tr_for("de", "print.printer_name"));
        assert!(de_ppd.contains("*NickName: \"Über macOS drucken\""));
        let zh_ppd = render_ppd_for_name(i18n::tr_for("zh-Hans", "print.printer_name"));
        assert!(zh_ppd.contains("*NickName: \"通过 macOS 打印\""));
    }

    #[test]
    fn print_job_chunked_with_expect_100_continue_delivers_exact_pdf() {
        let dir = TempDir::new("chunked");
        let sock = dir.path().join("cups.sock");
        let backend = Arc::new(MockPrintBackend::new());
        let _server = PrintBridgeServer::start(sock.clone(), backend.clone()).unwrap();

        let pdf_payload = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
        let mut enc = build_op_req(OP_PRINT_JOB, 201);
        enc.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        enc.put_str(TAG_NAME_WITHOUT_LANGUAGE, "requesting-user-name", "sirati");
        enc.put_str(
            TAG_NAME_WITHOUT_LANGUAGE,
            "job-name",
            "Quarterly Report.pdf",
        );
        enc.put_str(TAG_MIME_MEDIA_TYPE, "document-format", "application/pdf");
        enc.begin_group(TAG_JOB_ATTRIBUTES);
        enc.put_i32(TAG_INTEGER, "copies", 2);
        enc.put_str(TAG_KEYWORD, "sides", "two-sided-long-edge");
        let ipp_payload = enc.finish_with_data(pdf_payload);

        let mut writer = UnixStream::connect(&sock).unwrap();
        writer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(writer.try_clone().unwrap());

        // Send headers with Expect: 100-continue and Transfer-Encoding: chunked.
        writer
            .write_all(
                b"POST /printers/Print_via_macOS HTTP/1.1\r\n\
                  Host: localhost\r\n\
                  Content-Type: application/ipp\r\n\
                  Transfer-Encoding: chunked\r\n\
                  Expect: 100-continue\r\n\
                  Connection: close\r\n\
                  \r\n",
            )
            .unwrap();
        writer.flush().unwrap();

        // Server must reply with 100 Continue before we send any body chunks.
        let cont = read_crlf_line(&mut reader, MAX_HTTP_HEADER_LINE)
            .unwrap()
            .unwrap();
        assert_eq!(cont, "HTTP/1.1 100 Continue");
        let blank = read_crlf_line(&mut reader, MAX_HTTP_HEADER_LINE)
            .unwrap()
            .unwrap();
        assert!(blank.is_empty());

        // Stream body across multiple chunks (splitting mid-IPP and mid-PDF).
        for chunk in ipp_payload.chunks(17) {
            let hdr = format!("{:x}\r\n", chunk.len());
            writer.write_all(hdr.as_bytes()).unwrap();
            writer.write_all(chunk).unwrap();
            writer.write_all(b"\r\n").unwrap();
        }
        writer.write_all(b"0\r\n\r\n").unwrap();
        writer.flush().unwrap();

        let http = read_raw_http_response(&mut reader);
        assert_eq!(http.status_line, "HTTP/1.1 200 OK");
        let ipp = IppMessage::decode(&http.body).unwrap();
        assert_eq!(ipp.code, STATUS_OK);
        assert_eq!(ipp.request_id, 201);
        assert_eq!(ipp.get_i32(Some(TAG_JOB_ATTRIBUTES), "job-id"), Some(1));
        assert_eq!(
            ipp.get_i32(Some(TAG_JOB_ATTRIBUTES), "job-state"),
            Some(JOB_STATE_COMPLETED)
        );

        let jobs = backend.jobs();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].job_id, 1);
        assert_eq!(jobs[0].job_name, "Quarterly Report.pdf");
        assert_eq!(jobs[0].document_format, "application/pdf");
        assert_eq!(jobs[0].requesting_user.as_deref(), Some("sirati"));
        assert_eq!(jobs[0].copies, 2);
        assert_eq!(jobs[0].sides.as_deref(), Some("two-sided-long-edge"));
        assert_eq!(jobs[0].data, pdf_payload);
    }

    #[test]
    fn create_job_and_send_document_with_keep_alive_submits_exact_bytes() {
        let dir = TempDir::new("create-send");
        let sock = dir.path().join("cups.sock");
        let backend = Arc::new(MockPrintBackend::new());
        let _server = PrintBridgeServer::start(sock.clone(), backend.clone()).unwrap();

        // Reuse a single HTTP/1.1 keep-alive connection for Validate-Job, Create-Job,
        // Send-Document (last-document=false), and Send-Document (last-document=true).
        let mut writer = UnixStream::connect(&sock).unwrap();
        writer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(writer.try_clone().unwrap());

        let mut post_keepalive = |path: &str, body: &[u8]| -> IppMessage {
            let hdr = format!(
                "POST {path} HTTP/1.1\r\n\
                 Host: localhost\r\n\
                 Content-Type: application/ipp\r\n\
                 Content-Length: {}\r\n\
                 \r\n",
                body.len()
            );
            writer.write_all(hdr.as_bytes()).unwrap();
            writer.write_all(body).unwrap();
            writer.flush().unwrap();
            let http = read_raw_http_response(&mut reader);
            assert_eq!(http.status_line, "HTTP/1.1 200 OK");
            IppMessage::decode(&http.body).unwrap()
        };

        // 1. Validate-Job
        let mut val = build_op_req(OP_VALIDATE_JOB, 300);
        val.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        let val_resp = post_keepalive("/printers/Print_via_macOS", &val.finish());
        assert_eq!(val_resp.code, STATUS_OK);

        // 2. Create-Job
        let mut create = build_op_req(OP_CREATE_JOB, 301);
        create.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        create.put_str(TAG_NAME_WITHOUT_LANGUAGE, "job-name", "Multi-part Doc");
        create.put_str(TAG_NAME_WITHOUT_LANGUAGE, "requesting-user-name", "alice");
        let create_resp = post_keepalive("/printers/Print_via_macOS", &create.finish());
        assert_eq!(create_resp.code, STATUS_OK);
        let job_id = create_resp
            .get_i32(Some(TAG_JOB_ATTRIBUTES), "job-id")
            .unwrap();
        assert_eq!(job_id, 1);
        assert_eq!(backend.job_count(), 0);

        // 3. Send-Document part 1 (last-document=false)
        let part1 = b"%PDF-1.4\n%part1\n";
        let mut send1 = build_op_req(OP_SEND_DOCUMENT, 302);
        send1.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        send1.put_i32(TAG_INTEGER, "job-id", job_id);
        send1.put_str(TAG_MIME_MEDIA_TYPE, "document-format", "application/pdf");
        send1.put_bool("last-document", false);
        let send1_resp = post_keepalive("/printers/Print_via_macOS", &send1.finish_with_data(part1));
        assert_eq!(send1_resp.code, STATUS_OK);
        assert_eq!(backend.job_count(), 0);

        // 4. Send-Document part 2 (last-document=true)
        let part2 = b"%%EOF\n";
        let mut send2 = build_op_req(OP_SEND_DOCUMENT, 303);
        send2.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        send2.put_i32(TAG_INTEGER, "job-id", job_id);
        send2.put_bool("last-document", true);
        let send2_resp = post_keepalive("/printers/Print_via_macOS", &send2.finish_with_data(part2));
        assert_eq!(send2_resp.code, STATUS_OK);
        assert_eq!(
            send2_resp.get_i32(Some(TAG_JOB_ATTRIBUTES), "job-state"),
            Some(JOB_STATE_COMPLETED)
        );

        let jobs = backend.jobs();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].job_name, "Multi-part Doc");
        assert_eq!(jobs[0].data, [part1.as_slice(), part2.as_slice()].concat());
    }

    #[test]
    fn get_jobs_get_job_attributes_and_cancel_job() {
        let dir = TempDir::new("jobs-mgmt");
        let sock = dir.path().join("cups.sock");
        let backend = Arc::new(MockPrintBackend::new());
        let _server = PrintBridgeServer::start(sock.clone(), backend).unwrap();

        // Create a pending job (not yet sent document).
        let mut create = build_op_req(OP_CREATE_JOB, 401);
        create.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        create.put_str(TAG_NAME_WITHOUT_LANGUAGE, "job-name", "Draft");
        let (_, create_resp) = send_ipp_post(&sock, "/printers/Print_via_macOS", &create.finish());
        let job_id = create_resp
            .get_i32(Some(TAG_JOB_ATTRIBUTES), "job-id")
            .unwrap();

        // Get-Jobs (default not-completed) includes the pending job.
        let mut get_jobs = build_op_req(OP_GET_JOBS, 402);
        get_jobs.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        let (_, jobs_resp) = send_ipp_post(&sock, "/jobs", &get_jobs.finish());
        assert_eq!(jobs_resp.code, STATUS_OK);
        assert_eq!(
            jobs_resp.get_i32(Some(TAG_JOB_ATTRIBUTES), "job-id"),
            Some(job_id)
        );
        assert_eq!(
            jobs_resp
                .get_str(Some(TAG_JOB_ATTRIBUTES), "job-name")
                .as_deref(),
            Some("Draft")
        );

        // Get-Job-Attributes via job-uri.
        let mut get_attr = build_op_req(OP_GET_JOB_ATTRIBUTES, 403);
        get_attr.put_str(TAG_URI, "job-uri", &format!("ipp://localhost/jobs/{job_id}"));
        let (_, attr_resp) = send_ipp_post(&sock, "/jobs", &get_attr.finish());
        assert_eq!(attr_resp.code, STATUS_OK);
        assert_eq!(
            attr_resp.get_i32(Some(TAG_JOB_ATTRIBUTES), "job-state"),
            Some(JOB_STATE_PENDING_HELD)
        );

        // Cancel-Job succeeds on pending job.
        let mut cancel = build_op_req(OP_CANCEL_JOB, 404);
        cancel.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        cancel.put_i32(TAG_INTEGER, "job-id", job_id);
        let (_, cancel_resp) = send_ipp_post(&sock, "/jobs", &cancel.finish());
        assert_eq!(cancel_resp.code, STATUS_OK);

        // Verify job is now canceled and not returned by default not-completed Get-Jobs.
        let mut get_attr2 = build_op_req(OP_GET_JOB_ATTRIBUTES, 405);
        get_attr2.put_i32(TAG_INTEGER, "job-id", job_id);
        let (_, attr_resp2) = send_ipp_post(&sock, "/jobs", &get_attr2.finish());
        assert_eq!(
            attr_resp2.get_i32(Some(TAG_JOB_ATTRIBUTES), "job-state"),
            Some(JOB_STATE_CANCELED)
        );

        let mut get_done = build_op_req(OP_GET_JOBS, 406);
        get_done.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        get_done.put_str(TAG_KEYWORD, "which-jobs", "completed");
        let (_, done_resp) = send_ipp_post(&sock, "/jobs", &get_done.finish());
        assert_eq!(
            done_resp.get_i32(Some(TAG_JOB_ATTRIBUTES), "job-id"),
            Some(job_id)
        );

        // Second Cancel-Job on already-canceled job returns client-error-not-possible.
        let mut cancel2 = build_op_req(OP_CANCEL_JOB, 407);
        cancel2.put_i32(TAG_INTEGER, "job-id", job_id);
        let (_, cancel2_resp) = send_ipp_post(&sock, "/jobs", &cancel2.finish());
        assert_eq!(cancel2_resp.code, STATUS_CLIENT_ERROR_NOT_POSSIBLE);
    }

    #[test]
    fn spool_backend_writes_0600_pdf_and_metadata_without_ui() {
        let dir = TempDir::new("spool");
        let spool_dir = dir.path().join("print-jobs");
        let backend = SpoolAndMacOsPrintBackend::with_no_dialog(spool_dir.clone());
        let doc = PrintJobDocument {
            job_id: 7,
            job_name: "../Invoice #42 (Final)".to_string(),
            document_format: "application/pdf".to_string(),
            document_name: Some("invoice.pdf".to_string()),
            requesting_user: Some("sirati".to_string()),
            copies: 3,
            sides: Some("one-sided".to_string()),
            media: Some("iso_a4_210x297mm".to_string()),
            data: b"%PDF-1.4\nhello\n%%EOF\n".to_vec(),
        };
        backend.submit_job(&doc).unwrap();

        let pdf_path = spool_dir.join("job-7-Invoice_42_Final.pdf");
        let json_path = spool_dir.join("job-7-Invoice_42_Final.json");
        assert_eq!(fs::read(&pdf_path).unwrap(), doc.data);
        assert_eq!(
            fs::metadata(&pdf_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&json_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let meta = fs::read_to_string(&json_path).unwrap();
        assert!(meta.contains("\"job_id\": 7"));
        assert!(meta.contains("\"copies\": 3"));
        assert!(meta.contains("\"document_format\": \"application/pdf\""));
    }

    #[test]
    fn print_dialog_routing_standalone_mode_when_bridge_socket_unset_or_missing() {
        let dir = TempDir::new("print-route-standalone");
        assert_eq!(
            resolve_print_dialog_route(None, None),
            PrintDialogRoute::StandaloneNative
        );
        let missing = dir.path().join("nonexistent-bridge.sock");
        assert_eq!(
            resolve_print_dialog_route(Some(&missing), None),
            PrintDialogRoute::StandaloneNative
        );
        apply_print_dialog_route_post_spawn(&PrintDialogRoute::StandaloneNative, Some(1234))
            .unwrap();
    }

    #[test]
    fn print_dialog_routing_desktop_with_permissions_registers_child_pid() {
        let dir = TempDir::new("print-route-managed");
        let bridge_sock = dir.path().join("kwin-window-bridge.sock");
        let listener = UnixListener::bind(&bridge_sock).unwrap();

        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let rec_srv = Arc::clone(&recorded);
        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                rec_srv.lock().unwrap().push(line.clone());
                if line.contains("\"get_permissions\"") {
                    stream
                        .write_all(
                            b"{\"ok\":true,\"accessibility\":\"granted\",\"screen_recording\":\"granted\"}\n",
                        )
                        .unwrap();
                } else {
                    stream.write_all(b"{\"ok\":true}\n").unwrap();
                }
                stream.flush().unwrap();
            }
        });

        let route = resolve_print_dialog_route(Some(&bridge_sock), None);
        assert_eq!(
            route,
            PrintDialogRoute::CompositorManaged {
                bridge_socket: bridge_sock.clone(),
            }
        );
        apply_print_dialog_route_post_spawn(&route, Some(4567)).unwrap();
        srv.join().unwrap();

        let msgs = recorded.lock().unwrap().clone();
        assert_eq!(msgs.len(), 2);
        assert!(msgs[0].contains("\"cmd\":\"get_permissions\""), "{msgs:?}");
        assert!(
            msgs[1].contains("\"cmd\":\"register_print_dialog\"")
                && msgs[1].contains("\"host_pid\":4567"),
            "{msgs:?}"
        );
    }

    #[test]
    fn print_dialog_routing_desktop_without_permissions_falls_back_native_and_notifies() {
        let dir = TempDir::new("print-route-fallback");
        let bridge_sock = dir.path().join("gnome-window-bridge.sock");
        let listener = UnixListener::bind(&bridge_sock).unwrap();

        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let rec_srv = Arc::clone(&recorded);
        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                rec_srv.lock().unwrap().push(line.clone());
                if line.contains("\"get_permissions\"") {
                    stream
                        .write_all(
                            b"{\"ok\":true,\"accessibility\":\"granted\",\"screen_recording\":\"denied\"}\n",
                        )
                        .unwrap();
                } else {
                    stream.write_all(b"{\"ok\":true,\"notified\":true}\n").unwrap();
                }
                stream.flush().unwrap();
            }
        });

        let route = resolve_print_dialog_route(Some(&bridge_sock), None);
        assert_eq!(
            route,
            PrintDialogRoute::CompositorFallbackNative {
                bridge_socket: bridge_sock.clone(),
                missing_permissions: vec!["screen_recording".to_string()],
            }
        );
        apply_print_dialog_route_post_spawn(&route, Some(7890)).unwrap();
        srv.join().unwrap();

        let msgs = recorded.lock().unwrap().clone();
        assert_eq!(msgs.len(), 2);
        assert!(msgs[0].contains("\"cmd\":\"get_permissions\""), "{msgs:?}");
        assert!(
            msgs[1].contains("\"cmd\":\"notify_print_fallback\"")
                && msgs[1].contains("\"screen_recording\"")
                && !msgs[1].contains("register_print_dialog"),
            "{msgs:?}"
        );
    }

    #[test]
    fn print_dialog_routing_falls_back_to_hw_helper_socket_for_permissions() {
        let dir = TempDir::new("print-route-sidecar");
        let bridge_sock = dir.path().join("kwin-window-bridge.sock");
        let helper_sock = dir.path().join("hw-sidecar.sock");
        let bridge_listener = UnixListener::bind(&bridge_sock).unwrap();
        let helper_listener = UnixListener::bind(&helper_sock).unwrap();

        let bridge_srv = thread::spawn(move || {
            let (mut stream, _) = bridge_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            stream
                .write_all(b"{\"ok\":false,\"error\":\"unknown IPC cmd\"}\n")
                .unwrap();
            stream.flush().unwrap();
        });
        let helper_srv = thread::spawn(move || {
            let (mut stream, _) = helper_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.contains("\"op\":\"tcc_permissions_status\""), "{line}");
            stream
                .write_all(
                    b"{\"ok\":true,\"accessibility\":\"granted\",\"screen_recording\":\"granted\",\"location\":\"denied\",\"bluetooth\":\"denied\"}\n",
                )
                .unwrap();
            stream.flush().unwrap();
        });

        let backend = SpoolAndMacOsPrintBackend::with_no_dialog(dir.path().join("spool"))
            .with_sockets(Some(bridge_sock.clone()), Some(helper_sock.clone()));
        assert_eq!(
            backend.resolve_route(),
            PrintDialogRoute::CompositorManaged {
                bridge_socket: bridge_sock,
            }
        );
        bridge_srv.join().unwrap();
        helper_srv.join().unwrap();
    }

    #[test]
    fn streamed_10_mib_job_succeeds_within_quota_and_rejects_over_quota() {
        let dir = TempDir::new("stream-quota");
        let sock = dir.path().join("cups.sock");
        let spool_dir = dir.path().join("spool");
        // Quota 12 MiB: a 10 MiB job fits, a second 4 MiB job exceeds quota.
        let backend = Arc::new(
            SpoolAndMacOsPrintBackend::with_no_dialog(spool_dir.clone())
                .with_spool_quota(12 * 1024 * 1024),
        );
        let _server = PrintBridgeServer::start(sock.clone(), backend).unwrap();

        let ten_mib = 10 * 1024 * 1024usize;
        let mut payload = vec![b'A'; ten_mib];
        payload[..9].copy_from_slice(b"%PDF-1.4\n");

        let mut enc = build_op_req(OP_PRINT_JOB, 501);
        enc.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        enc.put_str(TAG_NAME_WITHOUT_LANGUAGE, "job-name", "Big10MiB");
        enc.put_str(TAG_MIME_MEDIA_TYPE, "document-format", "application/pdf");
        let ipp_hdr = enc.finish();

        // Stream directly over socket in 64 KiB chunks without constructing a combined Vec.
        let mut stream = UnixStream::connect(&sock).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let total_len = ipp_hdr.len() + payload.len();
        let http_hdr = format!(
            "POST /printers/Print-via-macOS HTTP/1.1\r\n\
             Host: localhost\r\n\
             Content-Type: application/ipp\r\n\
             Content-Length: {total_len}\r\n\
             Connection: close\r\n\
             \r\n"
        );
        stream.write_all(http_hdr.as_bytes()).unwrap();
        stream.write_all(&ipp_hdr).unwrap();
        for chunk in payload.chunks(STREAM_CHUNK_BYTES) {
            stream.write_all(chunk).unwrap();
        }
        stream.flush().unwrap();

        let mut reader = BufReader::new(stream);
        let http = read_raw_http_response(&mut reader);
        assert_eq!(http.status_line, "HTTP/1.1 200 OK");
        let resp = IppMessage::decode(&http.body).unwrap();
        assert_eq!(resp.code, STATUS_OK);

        let spooled_pdf = spool_dir.join("job-1-Big10MiB.pdf");
        assert_eq!(fs::metadata(&spooled_pdf).unwrap().len(), ten_mib as u64);

        // Second 4 MiB job exceeds remaining 2 MiB quota -> STATUS_CLIENT_ERROR_NOT_POSSIBLE
        // and leaves no partial temp file behind.
        let four_mib = vec![b'B'; 4 * 1024 * 1024];
        let mut enc2 = build_op_req(OP_PRINT_JOB, 502);
        enc2.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        enc2.put_str(TAG_NAME_WITHOUT_LANGUAGE, "job-name", "TooBig");
        let ipp_hdr2 = enc2.finish();

        let mut stream2 = UnixStream::connect(&sock).unwrap();
        stream2
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let http_hdr2 = format!(
            "POST /printers/Print-via-macOS HTTP/1.1\r\n\
             Host: localhost\r\n\
             Content-Type: application/ipp\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n",
            ipp_hdr2.len() + four_mib.len()
        );
        stream2.write_all(http_hdr2.as_bytes()).unwrap();
        stream2.write_all(&ipp_hdr2).unwrap();
        // Peer may close after returning the quota error, so ignore BrokenPipe mid-write.
        for chunk in four_mib.chunks(STREAM_CHUNK_BYTES) {
            if stream2.write_all(chunk).is_err() {
                break;
            }
        }
        let _ = stream2.flush();

        let mut reader2 = BufReader::new(stream2);
        let http2 = read_raw_http_response(&mut reader2);
        assert_eq!(http2.status_line, "HTTP/1.1 200 OK");
        let resp2 = IppMessage::decode(&http2.body).unwrap();
        assert_eq!(resp2.code, STATUS_CLIENT_ERROR_NOT_POSSIBLE);
        let leftover_tmps: Vec<_> = fs::read_dir(&spool_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover_tmps.is_empty(), "partial .tmp must be cleaned up: {leftover_tmps:?}");
    }

    #[test]
    fn post_dialog_cleanup_and_ui_rate_limiter_enforced() {
        let dir = TempDir::new("cleanup-ratelimit");
        let sock = dir.path().join("cups.sock");
        let spool_dir = dir.path().join("spool");

        // Fast no-op dialog script so child exits immediately and reaps/unlinks spool files.
        let fast_script = dir.path().join("fast-dialog.sh");
        fs::write(&fast_script, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&fast_script, fs::Permissions::from_mode(0o755)).unwrap();

        let backend = Arc::new(
            SpoolAndMacOsPrintBackend::new(spool_dir.clone()).with_test_dialog_cmd(fast_script),
        );
        let _server = PrintBridgeServer::start(sock.clone(), backend).unwrap();

        // First 3 jobs within the 30-second window succeed (waiting briefly for each fast
        // dialog to exit and release both the active slot and spool files).
        for i in 1..=3u32 {
            let mut enc = build_op_req(OP_PRINT_JOB, 600 + i);
            enc.put_str(TAG_URI, "printer-uri", PRINTER_URI);
            enc.put_str(TAG_NAME_WITHOUT_LANGUAGE, "job-name", &format!("Doc{i}"));
            let ipp = enc.finish_with_data(b"%PDF-1.4\nhello\n%%EOF\n");
            let (_, resp) = send_ipp_post(&sock, "/printers/Print-via-macOS", &ipp);
            assert_eq!(resp.code, STATUS_OK, "job {i} should succeed");

            // Wait for reaper thread to unlink spool & metadata files and release permit.
            let pdf = spool_dir.join(format!("job-{i}-Doc{i}.pdf"));
            let meta = spool_dir.join(format!("job-{i}-Doc{i}.json"));
            for _ in 0..100 {
                if !pdf.exists() && !meta.exists() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert!(!pdf.exists(), "spool pdf must be deleted after dialog exits");
            assert!(!meta.exists(), "spool json must be deleted after dialog exits");
        }

        // 4th job within 30s hits MAX_PRINT_DIALOGS_PER_WINDOW=3 -> STATUS_CLIENT_ERROR_NOT_POSSIBLE.
        let mut enc4 = build_op_req(OP_PRINT_JOB, 604);
        enc4.put_str(TAG_URI, "printer-uri", PRINTER_URI);
        enc4.put_str(TAG_NAME_WITHOUT_LANGUAGE, "job-name", "Spam4");
        let ipp4 = enc4.finish_with_data(b"%PDF-1.4\nspam\n%%EOF\n");
        let (_, resp4) = send_ipp_post(&sock, "/printers/Print-via-macOS", &ipp4);
        assert_eq!(resp4.code, STATUS_CLIENT_ERROR_NOT_POSSIBLE);
    }

    #[test]
    fn startup_stale_spool_sweep_removes_old_files_and_preserves_fresh() {
        let dir = TempDir::new("stale-sweep");
        let spool_dir = dir.path().join("spool");
        fs::create_dir_all(&spool_dir).unwrap();

        let old_file = spool_dir.join("job-1-Old.pdf");
        let fresh_file = spool_dir.join("job-2-Fresh.pdf");
        fs::write(&old_file, b"%PDF-1.4\nold").unwrap();
        fs::write(&fresh_file, b"%PDF-1.4\nfresh").unwrap();

        // Wait 50ms and test threshold=20ms directly for deterministic age behavior,
        // plus test PrintBridgeServer::start sweeps files older than 1 hour.
        thread::sleep(Duration::from_millis(50));
        // Touch fresh_file so it is newer than 20ms.
        fs::write(&fresh_file, b"%PDF-1.4\nfresh2").unwrap();
        let removed = sweep_stale_spool_files(&spool_dir, Duration::from_millis(25));
        assert_eq!(removed, 1);
        assert!(!old_file.exists());
        assert!(fresh_file.exists());
    }
}
