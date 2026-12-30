//! Shared Wayland "macOS Background Apps Manager" UI (`wl_shm` + `xdg_toplevel`)
//! and `org.kde.StatusNotifierItem` D-Bus tray icon (`/StatusNotifierItem` +
//! `/StatusNotifierMenu`).
//!
//! Zero external GUI, font, or PNG dependencies so `Cargo.lock` stays untouched
//! and the manager works identically on BOTH KDE Plasma (SSD) and GNOME (CSD).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use wc_unix_ipc::i18n;

use crate::app_lifecycle::{
    AppClosePolicyStore, PROTECTED_SESSION_SERVICE_TOOLTIP, PROTECTED_SYSTEM_APP_ERR,
    PROTECTED_SYSTEM_APP_TOOLTIP_KEY, is_protected_system_app, restartable_service_id,
};
use crate::appmenu::{
    DBUS_INTROSPECT_IFACE, DBUS_PEER_IFACE, DBUS_PROPERTIES_IFACE, MenuDbusReply,
    STATUS_NOTIFIER_MENU_PATH,
};
use crate::dbus_bridge::{DbusMessage, DbusReader, DbusWriter};
use crate::macos_ax::{MenuNode, RunningAppInfo, TccPermissionsStatus};

pub const SNI_OBJECT_PATH: &str = "/StatusNotifierItem";
pub const SNI_IFACE: &str = "org.kde.StatusNotifierItem";
pub const SNI_WATCHER_DEST: &str = "org.kde.StatusNotifierWatcher";
pub const SNI_WATCHER_PATH: &str = "/StatusNotifierWatcher";
pub const SNI_WATCHER_IFACE: &str = "org.kde.StatusNotifierWatcher";

/// Reserved internal key for the shared Apps Manager Wayland window inside
/// `WaylandProxyClient`.
pub const MANAGER_WINDOW_KEY: u32 = u32::MAX - 1;
pub const MANAGER_APP_ID: &str = "org.waycompose.MacAppsManager";
pub const MANAGER_DEFAULT_WIDTH: i32 = 880;
pub const MANAGER_DEFAULT_HEIGHT: i32 = 540;
pub const MANAGER_REFRESH_INTERVAL: Duration = Duration::from_secs(2);

const CSD_BAR_H: i32 = 36;
const TOP_HEADER_H: i32 = 44;
const TAB_BAR_H: i32 = 34;
const TABLE_HEADER_H: i32 = 28;
const FOOTER_H: i32 = 54;
const ROW_H: i32 = 48;
const ROW_GAP: i32 = 4;
const CHECKLIST_ROW_H: i32 = 44;
const CHECKLIST_ROW_GAP: i32 = 4;
const PAD_X: i32 = 14;
const ICON_SZ: usize = 32;

/// Canonical ordered list of all macOS TCC permissions shown in the interactive
/// Permissions Checklist tab.
pub const CHECKLIST_PERMISSIONS: [&str; 5] = [
    "accessibility",
    "screen_recording",
    "camera",
    "bluetooth",
    "location",
];

// ---------------------------------------------- Bitmap font localization ---

/// Fold a Latin-script character with diacritics into a clean ASCII string for
/// the embedded 5x7 ASCII bitmap renderer. Returns `None` for non-Latin scripts
/// (CJK, Cyrillic, Arabic, Hebrew, Indic, Thai, Greek, etc.).
fn fold_latin_char(ch: char) -> Option<&'static str> {
    if ch.is_ascii() {
        return None;
    }
    Some(match ch {
        'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' | 'Ā' | 'Ă' | 'Ą' => "A",
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą'
        | 'ạ' | 'ả' | 'ấ' | 'ầ' | 'ẩ' | 'ẫ' | 'ậ' | 'ắ' | 'ằ' | 'ẳ' | 'ẵ' | 'ặ' => "a",
        'Æ' => "AE",
        'æ' => "ae",
        'Ç' | 'Ć' | 'Ĉ' | 'Ċ' | 'Č' => "C",
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
        'Ď' | 'Đ' => "D",
        'ď' | 'đ' => "d",
        'È' | 'É' | 'Ê' | 'Ë' | 'Ē' | 'Ĕ' | 'Ė' | 'Ę' | 'Ě' => "E",
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě'
        | 'ẹ' | 'ẻ' | 'ẽ' | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' => "e",
        'Ĝ' | 'Ğ' | 'Ġ' | 'Ģ' => "G",
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
        'Ĥ' | 'Ħ' => "H",
        'ĥ' | 'ħ' => "h",
        'Ì' | 'Í' | 'Î' | 'Ï' | 'Ĩ' | 'Ī' | 'Ĭ' | 'Į' | 'İ' => "I",
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ỉ' | 'ị' => "i",
        'Ĵ' => "J",
        'ĵ' => "j",
        'Ķ' => "K",
        'ķ' => "k",
        'Ĺ' | 'Ļ' | 'Ľ' | 'Ŀ' | 'Ł' => "L",
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
        'Ñ' | 'Ń' | 'Ņ' | 'Ň' => "N",
        'ñ' | 'ń' | 'ņ' | 'ň' => "n",
        'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' | 'Ō' | 'Ŏ' | 'Ő' | 'Ơ' => "O",
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' | 'ơ'
        | 'ọ' | 'ỏ' | 'ố' | 'ồ' | 'ổ' | 'ỗ' | 'ộ' | 'ớ' | 'ờ' | 'ở' | 'ỡ' | 'ợ' => "o",
        'Œ' => "OE",
        'œ' => "oe",
        'Ŕ' | 'Ŗ' | 'Ř' => "R",
        'ŕ' | 'ŗ' | 'ř' => "r",
        'Ś' | 'Ŝ' | 'Ş' | 'Š' | 'Ș' => "S",
        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => "s",
        'ß' => "ss",
        'Ţ' | 'Ť' | 'Ŧ' | 'Ț' => "T",
        'ţ' | 'ť' | 'ŧ' | 'ț' => "t",
        'Ù' | 'Ú' | 'Û' | 'Ü' | 'Ũ' | 'Ū' | 'Ŭ' | 'Ů' | 'Ű' | 'Ų' | 'Ư' => "U",
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' | 'ư'
        | 'ụ' | 'ủ' | 'ứ' | 'ừ' | 'ử' | 'ữ' | 'ự' => "u",
        'Ŵ' => "W",
        'ŵ' => "w",
        'Ý' | 'Ÿ' | 'Ŷ' => "Y",
        'ý' | 'ÿ' | 'ŷ' | 'ỳ' | 'ỵ' | 'ỷ' | 'ỹ' => "y",
        'Ź' | 'Ż' | 'Ž' => "Z",
        'ź' | 'ż' | 'ž' => "z",
        '\u{2013}' | '\u{2014}' => "-",
        '\u{2018}' | '\u{2019}' => "'",
        '\u{201C}' | '\u{201D}' => "\"",
        '\u{2026}' => "...",
        '\u{00A0}' => " ",
        _ => return None,
    })
}

/// Convert a localized string to ASCII suitable for the 5x7 bitmap font.
/// Returns `None` if the string contains non-Latin characters that cannot be
/// legibly rendered by the 5x7 ASCII glyph table.
fn fold_latin_to_ascii(s: &str) -> Option<String> {
    if s.is_ascii() {
        return Some(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            out.push_str(fold_latin_char(ch)?);
        }
    }
    Some(out)
}

/// Render-safe localized string for the 5x7 ASCII bitmap canvas: uses the
/// active locale for all Latin-script languages (with clean diacritic folding)
/// and gracefully falls back to English for non-Latin scripts instead of
/// rendering `'?'` boxes.
#[cfg(test)]
fn bitmap_tr_for(locale: &str, key: &str) -> String {
    let localized = i18n::tr_for(locale, key);
    fold_latin_to_ascii(localized).unwrap_or_else(|| i18n::tr_for("en", key).to_string())
}

fn bitmap_tr(key: &str) -> String {
    let localized = i18n::tr(key);
    fold_latin_to_ascii(localized).unwrap_or_else(|| i18n::tr_for("en", key).to_string())
}

fn bitmap_tr_fmt(key: &str, args: &[(&str, &str)]) -> String {
    let template = i18n::tr(key);
    if let Some(ascii_tpl) = fold_latin_to_ascii(template) {
        i18n::format_template(&ascii_tpl, args)
    } else {
        i18n::tr_fmt_for("en", key, args)
    }
}

fn bitmap_tr_or(key: &str, fallback: &str) -> String {
    let localized = i18n::tr(key);
    if localized == key {
        return fallback.to_string();
    }
    fold_latin_to_ascii(localized).unwrap_or_else(|| {
        let en = i18n::tr_for("en", key);
        if en == key {
            fallback.to_string()
        } else {
            en.to_string()
        }
    })
}

/// Label for the interactive extra compositor window frame toggle chip in the
/// macOS Apps Manager header bar.
pub fn decorations_toggle_label(enabled: bool) -> String {
    if enabled {
        bitmap_tr_or("manager.extra_window_frame_on", "Extra Window Frame: ON")
    } else {
        bitmap_tr_or("manager.extra_window_frame_off", "Extra Window Frame: OFF")
    }
}

/// Localized hover tooltip text explaining why a protected Waycompose window
/// manager, display, or graphics stack process cannot be quit.
pub fn protected_app_tooltip_text() -> String {
    bitmap_tr_or(PROTECTED_SYSTEM_APP_TOOLTIP_KEY, PROTECTED_SYSTEM_APP_ERR)
}

/// Hover tooltip text tailored for either the compositor/WM or a protected
/// restartable session infrastructure service.
pub fn protected_app_tooltip_for(bundle_id: &str, name: &str) -> String {
    if restartable_service_id(bundle_id, name).is_some() {
        bitmap_tr_or(
            "manager.protected_session_service_tooltip",
            PROTECTED_SESSION_SERVICE_TOOLTIP,
        )
    } else {
        protected_app_tooltip_text()
    }
}

// -------------------------------------------------- Formatting helpers ---

/// Format a byte count into a human-readable MiB/GiB/KiB badge string.
pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{} MiB", (b / MIB).round() as u64)
    } else if b >= KIB {
        format!("{} KiB", (b / KIB).round() as u64)
    } else {
        format!("{bytes} B")
    }
}

/// Format the window count badge (`"0 windows (background)"` vs `"N windows"`).
pub fn format_window_badge(window_count: u32) -> String {
    match window_count {
        0 => bitmap_tr("manager.win.zero_bg"),
        1 => bitmap_tr("manager.win.one"),
        n => {
            let count = n.to_string();
            bitmap_tr_fmt("manager.win.many", &[("count", &count)])
        }
    }
}

/// Format the two-line hover detail stats for the hovered macOS app.
pub fn format_hover_stats(app: &RunningAppInfo, cpu_pct: f32) -> (String, String) {
    let ram = format_bytes_human(app.phys_footprint_bytes);
    let rss = format_bytes_human(app.resident_bytes);
    let swap = format_bytes_human(app.compressed_swap_bytes);
    let cpu = format!("{:.1}", cpu_pct.max(0.0));
    let line1 = bitmap_tr_fmt(
        "manager.hover_stats_line1",
        &[("ram", &ram), ("rss", &rss), ("swap", &swap), ("cpu", &cpu)],
    );
    let pid = app.pid.to_string();
    let unknown = bitmap_tr("manager.unknown_bundle");
    let bundle = if app.bundle_id.is_empty() {
        unknown.as_str()
    } else {
        &app.bundle_id
    };
    let windows = format_window_badge(app.window_count);
    let line2 = bitmap_tr_fmt(
        "manager.hover_stats_line2",
        &[("pid", &pid), ("bundle", bundle), ("windows", &windows)],
    );
    (line1, line2)
}

// ------------------------------------------------ StatusNotifierItem D-Bus ---

/// Side-effect requested by a `StatusNotifierItem` D-Bus method call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniAction {
    ToggleManager,
    OpenManager,
}

/// Build the D-Bus call registering `/StatusNotifierItem` with
/// `org.kde.StatusNotifierWatcher` (supported by KDE Plasma System Tray and
/// GNOME AppIndicator).
pub fn build_register_sni_call(serial: u32) -> DbusMessage {
    let mut body = DbusWriter::new_le();
    body.put_string(SNI_OBJECT_PATH);
    DbusMessage::method_call(
        serial,
        SNI_WATCHER_DEST,
        SNI_WATCHER_PATH,
        SNI_WATCHER_IFACE,
        "RegisterStatusNotifierItem",
        Some("s"),
        body.into_bytes(),
    )
}

/// Build an embedded 24x24 ARGB32 (big-endian network byte order per SNI spec)
/// tray icon pixmap showing a clean rounded desktop badge.
pub fn build_sni_icon_pixmap_24() -> Vec<u8> {
    let size = 24usize;
    let mut bytes = Vec::with_capacity(size * size * 4);
    let cx = 11.5f32;
    let cy = 11.5f32;
    for y in 0..size {
        for x in 0..size {
            let dx = (x as f32 - cx).abs();
            let dy = (y as f32 - cy).abs();
            let inside = dx <= 9.5 && dy <= 9.5 && (dx <= 6.5 || dy <= 6.5 || {
                let rx = dx - 6.5;
                let ry = dy - 6.5;
                rx * rx + ry * ry <= 9.0
            });
            let argb: [u8; 4] = if !inside {
                [0x00, 0x00, 0x00, 0x00]
            } else if (6..18).contains(&x) && (7..15).contains(&y) {
                // Inner screen rectangle
                if (7..17).contains(&x) && (8..14).contains(&y) {
                    [0xFF, 0xE8, 0xF1, 0xFF]
                } else {
                    [0xFF, 0x1E, 0x3A, 0x5F]
                }
            } else if (9..15).contains(&x) && (16..18).contains(&y) {
                [0xFF, 0xE8, 0xF1, 0xFF]
            } else {
                // Deep slate-blue badge background
                [0xFF, 0x2B, 0x6C, 0xB0]
            };
            bytes.extend_from_slice(&argb);
        }
    }
    bytes
}

const SNI_INTROSPECT_XML: &str = concat!(
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n",
    " \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n",
    "<node>\n",
    "  <interface name=\"org.kde.StatusNotifierItem\">\n",
    "    <method name=\"Activate\">\n",
    "      <arg name=\"x\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"y\" type=\"i\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"SecondaryActivate\">\n",
    "      <arg name=\"x\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"y\" type=\"i\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"ContextMenu\">\n",
    "      <arg name=\"x\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"y\" type=\"i\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"Scroll\">\n",
    "      <arg name=\"delta\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"orientation\" type=\"s\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <property name=\"Category\" type=\"s\" access=\"read\"/>\n",
    "    <property name=\"Id\" type=\"s\" access=\"read\"/>\n",
    "    <property name=\"Title\" type=\"s\" access=\"read\"/>\n",
    "    <property name=\"Status\" type=\"s\" access=\"read\"/>\n",
    "    <property name=\"WindowId\" type=\"u\" access=\"read\"/>\n",
    "    <property name=\"IconName\" type=\"s\" access=\"read\"/>\n",
    "    <property name=\"IconPixmap\" type=\"a(iiay)\" access=\"read\"/>\n",
    "    <property name=\"ToolTip\" type=\"(sa(iiay)ss)\" access=\"read\"/>\n",
    "    <property name=\"ItemIsMenu\" type=\"b\" access=\"read\"/>\n",
    "    <property name=\"Menu\" type=\"o\" access=\"read\"/>\n",
    "  </interface>\n",
    "  <interface name=\"org.freedesktop.DBus.Properties\">\n",
    "    <method name=\"Get\">\n",
    "      <arg name=\"interface_name\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"property_name\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"value\" type=\"v\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"GetAll\">\n",
    "      <arg name=\"interface_name\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"props\" type=\"a{sv}\" direction=\"out\"/>\n",
    "    </method>\n",
    "  </interface>\n",
    "  <interface name=\"org.freedesktop.DBus.Peer\">\n",
    "    <method name=\"Ping\"/>\n",
    "  </interface>\n",
    "  <interface name=\"org.freedesktop.DBus.Introspectable\">\n",
    "    <method name=\"Introspect\">\n",
    "      <arg name=\"xml\" type=\"s\" direction=\"out\"/>\n",
    "    </method>\n",
    "  </interface>\n",
    "</node>\n",
);

fn write_sni_pixmap_variant(w: &mut DbusWriter) {
    let pix = build_sni_icon_pixmap_24();
    w.put_variant("a(iiay)", |v| {
        v.put_array(8, |arr| {
            arr.put_struct(|s| {
                s.put_i32(24);
                s.put_i32(24);
                s.put_bytes(&pix);
            });
        });
    });
}

fn write_sni_tooltip_variant(w: &mut DbusWriter, app_count: usize, needs_attention: bool) {
    let base = match app_count {
        0 => i18n::tr("tray.tooltip_zero").to_string(),
        1 => i18n::tr("tray.tooltip_one").to_string(),
        n => {
            let count = n.to_string();
            i18n::tr_fmt("tray.tooltip_many", &[("count", &count)])
        }
    };
    let desc = if needs_attention {
        i18n::tr_fmt("tray.tooltip_missing_perms", &[("base", &base)])
    } else {
        base
    };
    w.put_variant("(sa(iiay)ss)", |v| {
        v.put_struct(|s| {
            s.put_string("computer");
            s.put_array(8, |_| {});
            s.put_string(i18n::tr("manager.title"));
            s.put_string(&desc);
        });
    });
}

/// Dispatch D-Bus method calls arriving at `/StatusNotifierItem`.
pub fn dispatch_sni_dbus_call(
    msg: &DbusMessage,
    running_app_count: usize,
    needs_attention: bool,
) -> (MenuDbusReply, Option<SniAction>) {
    let iface = msg.interface.as_deref().unwrap_or("");
    let member = msg.member.as_deref().unwrap_or("");

    if iface == DBUS_PEER_IFACE && member == "Ping" {
        return (
            MenuDbusReply::Return {
                signature: None,
                body: Vec::new(),
            },
            None,
        );
    }

    if iface == DBUS_INTROSPECT_IFACE && member == "Introspect" {
        let mut w = DbusWriter::new_le();
        w.put_string(SNI_INTROSPECT_XML);
        return (
            MenuDbusReply::Return {
                signature: Some("s"),
                body: w.into_bytes(),
            },
            None,
        );
    }

    if iface == DBUS_PROPERTIES_IFACE {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        return match member {
            "Get" => {
                let Ok(_target_iface) = r.get_string() else {
                    return (
                        MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "SNI Properties.Get missing interface".to_string(),
                        },
                        None,
                    );
                };
                let Ok(prop) = r.get_string() else {
                    return (
                        MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "SNI Properties.Get missing property".to_string(),
                        },
                        None,
                    );
                };
                let status_str = if needs_attention {
                    "NeedsAttention"
                } else {
                    "Active"
                };
                let mut w = DbusWriter::new_le();
                match prop.as_str() {
                    "Category" => w.put_variant_string("SystemServices"),
                    "Id" => w.put_variant_string("waycompose-macos-apps"),
                    "Title" => w.put_variant_string(i18n::tr("manager.tray_title")),
                    "Status" => w.put_variant_string(status_str),
                    "WindowId" => w.put_variant_u32(0),
                    "IconName" => w.put_variant_string("computer"),
                    "IconPixmap" => write_sni_pixmap_variant(&mut w),
                    "ToolTip" => {
                        write_sni_tooltip_variant(&mut w, running_app_count, needs_attention)
                    }
                    "ItemIsMenu" => w.put_variant_bool(false),
                    "Menu" => w.put_variant_object_path(STATUS_NOTIFIER_MENU_PATH),
                    _ => {
                        return (
                            MenuDbusReply::Error {
                                name: "org.freedesktop.DBus.Error.UnknownProperty",
                                message: format!("unknown SNI property {prop}"),
                            },
                            None,
                        );
                    }
                }
                (
                    MenuDbusReply::Return {
                        signature: Some("v"),
                        body: w.into_bytes(),
                    },
                    None,
                )
            }
            "GetAll" => {
                let status_str = if needs_attention {
                    "NeedsAttention"
                } else {
                    "Active"
                };
                let mut w = DbusWriter::new_le();
                w.put_array(8, |arr| {
                    arr.put_dict_entry(|d| {
                        d.put_string("Category");
                        d.put_variant_string("SystemServices");
                    });
                    arr.put_dict_entry(|d| {
                        d.put_string("Id");
                        d.put_variant_string("waycompose-macos-apps");
                    });
                    arr.put_dict_entry(|d| {
                        d.put_string("Title");
                        d.put_variant_string(i18n::tr("manager.tray_title"));
                    });
                    arr.put_dict_entry(|d| {
                        d.put_string("Status");
                        d.put_variant_string(status_str);
                    });
                    arr.put_dict_entry(|d| {
                        d.put_string("WindowId");
                        d.put_variant_u32(0);
                    });
                    arr.put_dict_entry(|d| {
                        d.put_string("IconName");
                        d.put_variant_string("computer");
                    });
                    arr.put_dict_entry(|d| {
                        d.put_string("IconPixmap");
                        write_sni_pixmap_variant(d);
                    });
                    arr.put_dict_entry(|d| {
                        d.put_string("ToolTip");
                        write_sni_tooltip_variant(d, running_app_count, needs_attention);
                    });
                    arr.put_dict_entry(|d| {
                        d.put_string("ItemIsMenu");
                        d.put_variant_bool(false);
                    });
                    arr.put_dict_entry(|d| {
                        d.put_string("Menu");
                        d.put_variant_object_path(STATUS_NOTIFIER_MENU_PATH);
                    });
                });
                (
                    MenuDbusReply::Return {
                        signature: Some("a{sv}"),
                        body: w.into_bytes(),
                    },
                    None,
                )
            }
            _ => (
                MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.UnknownMethod",
                    message: format!("unknown Properties method {member}"),
                },
                None,
            ),
        };
    }

    if iface == SNI_IFACE || iface.is_empty() {
        return match member {
            "Activate" | "SecondaryActivate" => (
                MenuDbusReply::Return {
                    signature: None,
                    body: Vec::new(),
                },
                Some(SniAction::ToggleManager),
            ),
            "ContextMenu" | "Scroll" => (
                MenuDbusReply::Return {
                    signature: None,
                    body: Vec::new(),
                },
                None,
            ),
            _ => (
                MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.UnknownMethod",
                    message: format!("unknown SNI method {member}"),
                },
                None,
            ),
        };
    }

    (
        MenuDbusReply::Error {
            name: "org.freedesktop.DBus.Error.UnknownInterface",
            message: format!("unknown SNI interface {iface}"),
        },
        None,
    )
}

// ----------------------------------------- StatusNotifierMenu builder ---

/// Action mapped to a clickable `com.canonical.dbusmenu` item ID under
/// `/StatusNotifierMenu`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayMenuAction {
    OpenManager,
    OpenPermissionSettings { permission: String },
    OpenAppMenu { pid: i32 },
    ReopenApp { bundle_id: String },
    CyclePolicy { bundle_id: String },
    QuitApp { pid: i32, force: bool },
}

fn permission_name_key(permission: &str) -> Option<&'static str> {
    match permission {
        "accessibility" => Some("perm.name.accessibility"),
        "screen_recording" => Some("perm.name.screen_recording"),
        "location" => Some("perm.name.location"),
        "bluetooth" => Some("perm.name.bluetooth"),
        "camera" => Some("perm.name.camera"),
        _ => None,
    }
}

fn permission_tray_label(permission: &str) -> String {
    match permission_name_key(permission) {
        Some(key) => i18n::tr_fmt("perm.open_settings_menu", &[("perm", i18n::tr(key))]),
        None => i18n::tr("perm.open_macos_settings_menu").to_string(),
    }
}

fn permission_banner_button_label(permission: &str) -> String {
    match permission_name_key(permission) {
        Some(key) => {
            let localized_perm = i18n::tr(key);
            if let Some(ascii_tpl) = fold_latin_to_ascii(i18n::tr("perm.open_settings"))
                && let Some(ascii_perm) = fold_latin_to_ascii(localized_perm)
            {
                i18n::format_template(&ascii_tpl, &[("perm", &ascii_perm)])
            } else {
                i18n::tr_fmt_for(
                    "en",
                    "perm.open_settings",
                    &[("perm", i18n::tr_for("en", key))],
                )
            }
        }
        None => bitmap_tr("perm.open_macos_settings"),
    }
}

fn permission_banner_description(permission: &str) -> String {
    let key = match permission {
        "accessibility" => "perm.desc.accessibility",
        "screen_recording" => "perm.desc.screen_recording",
        "location" => "perm.desc.location",
        "bluetooth" => "perm.desc.bluetooth",
        "camera" => "perm.desc.camera",
        _ => "perm.desc.generic",
    };
    bitmap_tr(key)
}

fn permission_display_name(permission: &str) -> String {
    match permission_name_key(permission) {
        Some(key) => bitmap_tr(key),
        None => bitmap_tr("perm.desc.generic"),
    }
}

fn permission_state_for(
    perms: Option<&TccPermissionsStatus>,
    permission: &str,
) -> crate::macos_ax::TccPermissionState {
    use crate::macos_ax::TccPermissionState;
    let Some(st) = perms else {
        return TccPermissionState::Unknown;
    };
    match permission {
        "accessibility" => st.accessibility,
        "screen_recording" => st.screen_recording,
        "camera" => st.camera,
        "bluetooth" => st.bluetooth,
        "location" => st.location,
        _ => TccPermissionState::Unknown,
    }
}

/// Build the live `/StatusNotifierMenu` tree listing any missing macOS TCC
/// permissions at the top, followed by `"Open macOS Apps Manager..."` and every
/// running macOS app with RAM footprint and Show Window / App Menu / Policy /
/// Quit / Force Quit actions.
pub fn build_tray_menu(
    apps: &[RunningAppInfo],
    policies: &AppClosePolicyStore,
    permissions: Option<&TccPermissionsStatus>,
) -> (Vec<MenuNode>, HashMap<u32, TrayMenuAction>) {
    let mut items = Vec::new();
    let mut actions = HashMap::new();
    let mut next_id: u32 = 1;
    let mut top_pos: u32 = 0;

    if let Some(perms) = permissions {
        let missing = perms.missing_permissions();
        if !missing.is_empty() {
            let hdr_id = next_id;
            next_id += 1;
            items.push(MenuNode {
                id: hdr_id,
                path: vec![top_pos],
                label: i18n::tr("perm.missing_tray_header").to_string(),
                enabled: false,
                checked: false,
                is_separator: false,
                shortcut: None,
                children: Vec::new(),
            });
            top_pos += 1;

            for perm in missing {
                let item_id = next_id;
                next_id += 1;
                items.push(MenuNode {
                    id: item_id,
                    path: vec![top_pos],
                    label: permission_tray_label(perm),
                    enabled: true,
                    checked: false,
                    is_separator: false,
                    shortcut: None,
                    children: Vec::new(),
                });
                actions.insert(
                    item_id,
                    TrayMenuAction::OpenPermissionSettings {
                        permission: perm.to_string(),
                    },
                );
                top_pos += 1;
            }

            let perm_sep_id = next_id;
            next_id += 1;
            items.push(MenuNode {
                id: perm_sep_id,
                path: vec![top_pos],
                label: String::new(),
                enabled: false,
                checked: false,
                is_separator: true,
                shortcut: None,
                children: Vec::new(),
            });
            top_pos += 1;
        }
    }

    let open_mgr_id = next_id;
    next_id += 1;
    items.push(MenuNode {
        id: open_mgr_id,
        path: vec![top_pos],
        label: i18n::tr("tray.open_manager").to_string(),
        enabled: true,
        checked: false,
        is_separator: false,
        shortcut: None,
        children: Vec::new(),
    });
    actions.insert(open_mgr_id, TrayMenuAction::OpenManager);
    top_pos += 1;

    let sep_id = next_id;
    next_id += 1;
    items.push(MenuNode {
        id: sep_id,
        path: vec![top_pos],
        label: String::new(),
        enabled: false,
        checked: false,
        is_separator: true,
        shortcut: None,
        children: Vec::new(),
    });
    top_pos += 1;

    if apps.is_empty() {
        let empty_id = next_id;
        items.push(MenuNode {
            id: empty_id,
            path: vec![top_pos],
            label: i18n::tr("tray.no_running_apps").to_string(),
            enabled: false,
            checked: false,
            is_separator: false,
            shortcut: None,
            children: Vec::new(),
        });
        return (items, actions);
    }

    for (idx, app) in apps.iter().enumerate() {
        let top_idx = top_pos + idx as u32;
        let app_id = next_id;
        next_id += 1;

        let ram = format_bytes_human(app.phys_footprint_bytes);
        let win_tag = match app.window_count {
            0 => i18n::tr("manager.win.background").to_string(),
            1 => i18n::tr("manager.win.short_one").to_string(),
            n => {
                let count = n.to_string();
                i18n::tr_fmt("manager.win.short_many", &[("count", &count)])
            }
        };
        let label = format!("{} ({ram}, {win_tag})", app.name);

        let mut children = Vec::new();
        let show_id = next_id;
        next_id += 1;
        children.push(MenuNode {
            id: show_id,
            path: vec![top_idx, 0],
            label: i18n::tr("tray.show_window").to_string(),
            enabled: !app.bundle_id.is_empty(),
            checked: false,
            is_separator: false,
            shortcut: None,
            children: Vec::new(),
        });
        if !app.bundle_id.is_empty() {
            actions.insert(
                show_id,
                TrayMenuAction::ReopenApp {
                    bundle_id: app.bundle_id.clone(),
                },
            );
        }

        let menu_id = next_id;
        next_id += 1;
        children.push(MenuNode {
            id: menu_id,
            path: vec![top_idx, 1],
            label: i18n::tr("tray.app_menu").to_string(),
            enabled: true,
            checked: false,
            is_separator: false,
            shortcut: None,
            children: Vec::new(),
        });
        actions.insert(menu_id, TrayMenuAction::OpenAppMenu { pid: app.pid });

        let pol_id = next_id;
        next_id += 1;
        let policy = policies.get(&app.bundle_id);
        children.push(MenuNode {
            id: pol_id,
            path: vec![top_idx, 2],
            label: i18n::tr_fmt(
                "tray.close_policy",
                &[("policy", policy.localized_short_label())],
            ),
            enabled: !app.bundle_id.is_empty(),
            checked: false,
            is_separator: false,
            shortcut: None,
            children: Vec::new(),
        });
        if !app.bundle_id.is_empty() {
            actions.insert(
                pol_id,
                TrayMenuAction::CyclePolicy {
                    bundle_id: app.bundle_id.clone(),
                },
            );
        }

        let sub_sep_id = next_id;
        next_id += 1;
        children.push(MenuNode {
            id: sub_sep_id,
            path: vec![top_idx, 3],
            label: String::new(),
            enabled: false,
            checked: false,
            is_separator: true,
            shortcut: None,
            children: Vec::new(),
        });

        let is_protected = is_protected_system_app(&app.bundle_id, &app.name);
        let quit_id = next_id;
        next_id += 1;
        children.push(MenuNode {
            id: quit_id,
            path: vec![top_idx, 4],
            label: i18n::tr("tray.quit").to_string(),
            enabled: !is_protected,
            checked: false,
            is_separator: false,
            shortcut: None,
            children: Vec::new(),
        });
        if !is_protected {
            actions.insert(
                quit_id,
                TrayMenuAction::QuitApp {
                    pid: app.pid,
                    force: false,
                },
            );
        }

        let force_id = next_id;
        next_id += 1;
        children.push(MenuNode {
            id: force_id,
            path: vec![top_idx, 5],
            label: i18n::tr("tray.force_quit").to_string(),
            enabled: !is_protected,
            checked: false,
            is_separator: false,
            shortcut: None,
            children: Vec::new(),
        });
        if !is_protected {
            actions.insert(
                force_id,
                TrayMenuAction::QuitApp {
                    pid: app.pid,
                    force: true,
                },
            );
        }

        items.push(MenuNode {
            id: app_id,
            path: vec![top_idx],
            label,
            enabled: true,
            checked: false,
            is_separator: false,
            shortcut: None,
            children,
        });
    }

    (items, actions)
}

// ------------------------------------ Interactive Apps Manager Wayland UI ---

/// Sortable columns in the Task Manager table inside [`AppsManagerUi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Name,
    Windows,
    Ram,
    Swap,
    Cpu,
    Policy,
}

impl SortColumn {
    pub const ALL: [Self; 6] = [
        Self::Name,
        Self::Windows,
        Self::Ram,
        Self::Swap,
        Self::Cpu,
        Self::Policy,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Name => "App",
            Self::Windows => "Windows",
            Self::Ram => "RAM",
            Self::Swap => "Swap",
            Self::Cpu => "CPU",
            Self::Policy => "Policy",
        }
    }

    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Name => "manager.col.app",
            Self::Windows => "manager.col.windows",
            Self::Ram => "manager.col.ram",
            Self::Swap => "manager.col.swap",
            Self::Cpu => "manager.col.cpu",
            Self::Policy => "manager.col.policy",
        }
    }

    pub fn localized_bitmap_label(self) -> String {
        bitmap_tr(self.label_key())
    }

    pub const fn default_direction(self) -> SortDirection {
        match self {
            Self::Name | Self::Policy => SortDirection::Asc,
            Self::Windows | Self::Ram | Self::Swap | Self::Cpu => SortDirection::Desc,
        }
    }
}

/// Sort direction for the active [`SortColumn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    Asc,
    Desc,
}

impl SortDirection {
    pub const fn toggle(self) -> Self {
        match self {
            Self::Asc => Self::Desc,
            Self::Desc => Self::Asc,
        }
    }

    pub const fn indicator(self) -> &'static str {
        match self {
            Self::Asc => "^",
            Self::Desc => "v",
        }
    }
}

/// Per-row action buttons in the shared Wayland macOS Apps Manager window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowButton {
    Menu,
    Open,
    Restart,
    Policy,
    Quit,
    ForceQuit,
}

/// Active top-level tab inside [`AppsManagerUi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagerTab {
    Apps,
    Permissions,
}

/// Live restart progress state shown in the Permissions Checklist tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperRestartState {
    Idle,
    Restarting,
    Reconnected,
    Failed(String),
}

/// Interactive hit-test result for pointer coordinates `(x, y)` inside the
/// shared Wayland Apps Manager window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagerHit {
    None,
    CloseWindow,
    TitlebarDrag,
    ToggleMacosDecorations,
    Tab(ManagerTab),
    ColumnHeader(SortColumn),
    PermissionOpenSettings(String),
    RestartHelperButton,
    ConfirmRestartButton,
    CancelRestartButton,
    ConfirmDialogOutside,
    Row(usize),
    RowButton(usize, RowButton),
    PopupTab(usize),
    PopupBack,
    PopupClose,
    PopupItem(usize),
    PopupOutside,
}

/// High-level action produced by clicking inside [`AppsManagerUi`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagerUiAction {
    ToggleMacosDecorations,
    OpenPermissionSettings { permission: String },
    RestartHelper,
    RestartService { service_id: String },
    OpenAppMenu { pid: i32, app_name: String },
    PressMenuItem { pid: i32, path: Vec<u32> },
    ReopenApp { bundle_id: String },
    CyclePolicy { bundle_id: String },
    QuitApp { pid: i32, force: bool },
    CloseWindow,
    TitlebarDrag,
}

/// State of the interactive inline `AXMenuBar` submenu popup inside the Apps
/// Manager window (allows GNOME and KDE users alike to browse & trigger any
/// macOS app's real native menu items).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineMenuPopup {
    pub host_pid: i32,
    pub app_name: String,
    pub menus: Vec<MenuNode>,
    pub selected_tab: usize,
    /// Drilldown stack of child indices inside `menus[selected_tab].children`.
    pub submenu_stack: Vec<usize>,
    pub scroll: usize,
    pub hovered_item: Option<usize>,
}

impl InlineMenuPopup {
    pub fn new(host_pid: i32, app_name: String, menus: Vec<MenuNode>) -> Self {
        Self {
            host_pid,
            app_name,
            menus,
            selected_tab: 0,
            submenu_stack: Vec::new(),
            scroll: 0,
            hovered_item: None,
        }
    }

    pub fn current_items(&self) -> &[MenuNode] {
        let Some(top) = self.menus.get(self.selected_tab) else {
            return &[];
        };
        let mut slice = top.children.as_slice();
        for &idx in &self.submenu_stack {
            match slice.get(idx) {
                Some(node) if !node.children.is_empty() => slice = node.children.as_slice(),
                _ => break,
            }
        }
        slice
    }
}

#[derive(Debug, Clone, Copy)]
struct UiRect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

impl UiRect {
    fn contains(self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

/// Self-contained state, layout, hit-testing, icon cache, and ARGB8888 renderer
/// for the shared Wayland "macOS Apps Manager" window.
pub struct AppsManagerUi {
    open: bool,
    active_tab: ManagerTab,
    confirm_restart_open: bool,
    confirm_restart_service: Option<String>,
    restart_state: HelperRestartState,
    width: i32,
    height: i32,
    scroll_y: i32,
    apps: Vec<RunningAppInfo>,
    permissions: Option<TccPermissionsStatus>,
    sort_column: SortColumn,
    sort_direction: SortDirection,
    cached_policy_labels: HashMap<String, &'static str>,
    prev_cpu: HashMap<i32, (u64, Instant)>,
    cpu_pct: HashMap<i32, f32>,
    hovered_row: Option<usize>,
    hovered_button: Option<(usize, RowButton)>,
    protected_tooltip_row: Option<usize>,
    hovered_column: Option<SortColumn>,
    hovered_close: bool,
    hovered_decorations_toggle: bool,
    hovered_tab: Option<ManagerTab>,
    hovered_perm_btn: Option<String>,
    hovered_restart_btn: bool,
    hovered_confirm_btn: bool,
    hovered_cancel_btn: bool,
    macos_decorations_enabled: bool,
    menu_popup: Option<InlineMenuPopup>,
    icon_cache: HashMap<String, Vec<u32>>,
    icon_search_dirs: Vec<PathBuf>,
    last_refresh: Option<Instant>,
    dirty: bool,
}

impl Default for AppsManagerUi {
    fn default() -> Self {
        Self::new()
    }
}

impl AppsManagerUi {
    pub fn new() -> Self {
        Self::with_icon_dirs(default_icon_search_dirs())
    }

    pub fn with_icon_dirs(icon_search_dirs: Vec<PathBuf>) -> Self {
        Self {
            open: false,
            active_tab: ManagerTab::Apps,
            confirm_restart_open: false,
            confirm_restart_service: None,
            restart_state: HelperRestartState::Idle,
            width: MANAGER_DEFAULT_WIDTH,
            height: MANAGER_DEFAULT_HEIGHT,
            scroll_y: 0,
            apps: Vec::new(),
            permissions: None,
            sort_column: SortColumn::Ram,
            sort_direction: SortDirection::Desc,
            cached_policy_labels: HashMap::new(),
            prev_cpu: HashMap::new(),
            cpu_pct: HashMap::new(),
            hovered_row: None,
            hovered_button: None,
            protected_tooltip_row: None,
            hovered_column: None,
            hovered_close: false,
            hovered_decorations_toggle: false,
            hovered_tab: None,
            hovered_perm_btn: None,
            hovered_restart_btn: false,
            hovered_confirm_btn: false,
            hovered_cancel_btn: false,
            macos_decorations_enabled: true,
            menu_popup: None,
            icon_cache: HashMap::new(),
            icon_search_dirs,
            last_refresh: None,
            dirty: true,
        }
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn open(&mut self) {
        self.open = true;
        self.dirty = true;
    }

    /// Open the window focused directly on the interactive Permissions Checklist tab.
    pub fn open_permissions(&mut self) {
        self.open = true;
        self.active_tab = ManagerTab::Permissions;
        self.menu_popup = None;
        self.confirm_restart_open = false;
        self.confirm_restart_service = None;
        self.dirty = true;
    }

    pub fn active_tab(&self) -> ManagerTab {
        self.active_tab
    }

    pub fn set_active_tab(&mut self, tab: ManagerTab) {
        if self.active_tab != tab {
            self.active_tab = tab;
            self.confirm_restart_open = false;
            self.confirm_restart_service = None;
            self.menu_popup = None;
            self.hovered_row = None;
            self.hovered_button = None;
            self.protected_tooltip_row = None;
            self.hovered_column = None;
            self.hovered_perm_btn = None;
            self.hovered_restart_btn = false;
            self.hovered_confirm_btn = false;
            self.hovered_cancel_btn = false;
            self.dirty = true;
        }
    }

    pub fn is_restart_confirm_open(&self) -> bool {
        self.confirm_restart_open
    }

    pub fn close_restart_confirm(&mut self) {
        if self.confirm_restart_open {
            self.confirm_restart_open = false;
            self.confirm_restart_service = None;
            self.hovered_confirm_btn = false;
            self.hovered_cancel_btn = false;
            self.dirty = true;
        }
    }

    pub fn pending_restart_service(&self) -> Option<&str> {
        self.confirm_restart_service.as_deref()
    }

    pub fn restart_state(&self) -> &HelperRestartState {
        &self.restart_state
    }

    pub fn set_restart_state(&mut self, state: HelperRestartState) {
        if self.restart_state != state {
            self.restart_state = state;
            self.dirty = true;
        }
    }

    pub fn close(&mut self) {
        self.open = false;
        self.confirm_restart_open = false;
        self.confirm_restart_service = None;
        self.menu_popup = None;
        self.hovered_row = None;
        self.hovered_button = None;
        self.protected_tooltip_row = None;
        self.hovered_column = None;
        self.hovered_decorations_toggle = false;
        self.hovered_tab = None;
        self.hovered_perm_btn = None;
        self.hovered_restart_btn = false;
        self.hovered_confirm_btn = false;
        self.hovered_cancel_btn = false;
        self.last_refresh = None;
    }

    pub fn macos_decorations_enabled(&self) -> bool {
        self.macos_decorations_enabled
    }

    pub fn set_macos_decorations_enabled(&mut self, enabled: bool) {
        if self.macos_decorations_enabled != enabled {
            self.macos_decorations_enabled = enabled;
            self.dirty = true;
        }
    }

    pub fn sort_column(&self) -> SortColumn {
        self.sort_column
    }

    pub fn sort_direction(&self) -> SortDirection {
        self.sort_direction
    }

    pub fn sync_policies(&mut self, policies: &AppClosePolicyStore) {
        self.cached_policy_labels.clear();
        for app in &self.apps {
            let key = app.bundle_id.trim().to_ascii_lowercase();
            let label = policies.get(&app.bundle_id).short_label();
            self.cached_policy_labels.insert(key, label);
        }
        if self.sort_column == SortColumn::Policy {
            self.sort_apps();
        }
    }

    /// Click a table column header: toggles `Asc`/`Desc` when clicking the
    /// active sort column, or switches to the new column with its natural
    /// default direction, then immediately re-sorts and marks dirty.
    pub fn toggle_sort(&mut self, column: SortColumn) {
        if self.sort_column == column {
            self.sort_direction = self.sort_direction.toggle();
        } else {
            self.sort_column = column;
            self.sort_direction = column.default_direction();
        }
        self.sort_apps();
        self.dirty = true;
    }

    fn sort_apps(&mut self) {
        let col = self.sort_column;
        let dir = self.sort_direction;
        let cpu_pct = &self.cpu_pct;
        let policy_labels = &self.cached_policy_labels;
        self.apps.sort_by(|a, b| {
            let primary = match col {
                SortColumn::Name => a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase()),
                SortColumn::Windows => a.window_count.cmp(&b.window_count),
                SortColumn::Ram => a.phys_footprint_bytes.cmp(&b.phys_footprint_bytes),
                SortColumn::Swap => a.compressed_swap_bytes.cmp(&b.compressed_swap_bytes),
                SortColumn::Cpu => {
                    let ca = cpu_pct.get(&a.pid).copied().unwrap_or(0.0);
                    let cb = cpu_pct.get(&b.pid).copied().unwrap_or(0.0);
                    ca.total_cmp(&cb)
                }
                SortColumn::Policy => {
                    let pa = policy_labels
                        .get(&a.bundle_id.trim().to_ascii_lowercase())
                        .copied()
                        .unwrap_or("Ask");
                    let pb = policy_labels
                        .get(&b.bundle_id.trim().to_ascii_lowercase())
                        .copied()
                        .unwrap_or("Ask");
                    pa.cmp(pb)
                }
            };
            let ordered = match dir {
                SortDirection::Asc => primary,
                SortDirection::Desc => primary.reverse(),
            };
            ordered
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        if self
            .protected_tooltip_row
            .is_some_and(|idx| !self.is_row_protected(idx))
        {
            self.protected_tooltip_row = None;
        }
    }

    pub fn permissions(&self) -> Option<&TccPermissionsStatus> {
        self.permissions.as_ref()
    }

    pub fn update_permissions(&mut self, status: TccPermissionsStatus) {
        if self.permissions.as_ref() != Some(&status) {
            self.permissions = Some(status);
            let max_scroll = self.max_scroll_for_count(self.apps.len(), true);
            if self.scroll_y > max_scroll {
                self.scroll_y = max_scroll;
            }
            self.dirty = true;
        }
    }

    pub fn width(&self) -> i32 {
        self.width
    }

    pub fn height(&self) -> i32 {
        self.height
    }

    pub fn set_size(&mut self, width: i32, height: i32) {
        let w = width.clamp(460, 8192);
        let h = height.clamp(320, 8192);
        if self.width != w || self.height != h {
            self.width = w;
            self.height = h;
            self.dirty = true;
        }
    }

    pub fn apps(&self) -> &[RunningAppInfo] {
        &self.apps
    }

    pub fn hovered_row(&self) -> Option<usize> {
        self.hovered_row
    }

    pub fn is_row_protected(&self, idx: usize) -> bool {
        self.apps
            .get(idx)
            .is_some_and(|app| is_protected_system_app(&app.bundle_id, &app.name))
    }

    pub fn row_restart_service_id(&self, idx: usize) -> Option<&'static str> {
        self.apps
            .get(idx)
            .and_then(|app| restartable_service_id(&app.bundle_id, &app.name))
    }

    /// Return the active hover tooltip text when pointing at a protected
    /// Waycompose row's disabled Quit / Force Quit buttons or action area.
    pub fn protected_hover_tooltip(&self) -> Option<String> {
        self.protected_tooltip_row
            .and_then(|idx| self.apps.get(idx))
            .filter(|app| is_protected_system_app(&app.bundle_id, &app.name))
            .map(|app| protected_app_tooltip_for(&app.bundle_id, &app.name))
    }

    pub fn menu_popup(&self) -> Option<&InlineMenuPopup> {
        self.menu_popup.as_ref()
    }

    pub fn open_menu_popup(&mut self, host_pid: i32, app_name: String, menus: Vec<MenuNode>) {
        self.menu_popup = Some(InlineMenuPopup::new(host_pid, app_name, menus));
        self.dirty = true;
    }

    pub fn close_menu_popup(&mut self) {
        if self.menu_popup.take().is_some() {
            self.dirty = true;
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub fn clear_dirty(&mut self) {
        self.dirty = false;
    }

    /// Returns true ONLY while the window is open and `MANAGER_REFRESH_INTERVAL`
    /// has elapsed (0% idle CPU when closed!).
    pub fn needs_refresh(&self, now: Instant) -> bool {
        if !self.open {
            return false;
        }
        match self.last_refresh {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= MANAGER_REFRESH_INTERVAL,
        }
    }

    /// Duration until the next lazy refresh timer, or `None` when closed (0 Hz).
    pub fn time_until_refresh(&self, now: Instant) -> Option<Duration> {
        if !self.open {
            return None;
        }
        match self.last_refresh {
            None => Some(Duration::ZERO),
            Some(prev) => {
                let elapsed = now.saturating_duration_since(prev);
                Some(MANAGER_REFRESH_INTERVAL.saturating_sub(elapsed))
            }
        }
    }

    /// Update the live running-apps list and compute instantaneous CPU % from
    /// consecutive `cpu_time_ns` readings.
    pub fn update_apps(&mut self, apps: Vec<RunningAppInfo>, now: Instant) {
        for app in &apps {
            let pct = if let Some(&(prev_cpu_ns, prev_at)) = self.prev_cpu.get(&app.pid) {
                let dt_ns = now.saturating_duration_since(prev_at).as_nanos();
                if dt_ns > 0 && app.cpu_time_ns >= prev_cpu_ns {
                    let d_cpu = (app.cpu_time_ns - prev_cpu_ns) as f64;
                    ((d_cpu / dt_ns as f64) * 100.0).min(999.9) as f32
                } else {
                    0.0
                }
            } else {
                0.0
            };
            self.cpu_pct.insert(app.pid, pct);
            self.prev_cpu.insert(app.pid, (app.cpu_time_ns, now));
        }
        let max_scroll = self.max_scroll_for_count(apps.len(), true);
        if self.scroll_y > max_scroll {
            self.scroll_y = max_scroll;
        }
        self.apps = apps;
        self.sort_apps();
        self.last_refresh = Some(now);
        self.dirty = true;
    }

    pub fn cpu_percent(&self, pid: i32) -> f32 {
        self.cpu_pct.get(&pid).copied().unwrap_or(0.0)
    }

    /// Format the currently hovered app's hover stats bar text (or overall
    /// summary when no row is hovered).
    pub fn hover_footer_lines(&self) -> (String, String) {
        if let Some(idx) = self.hovered_row
            && let Some(app) = self.apps.get(idx)
        {
            return format_hover_stats(app, self.cpu_percent(app.pid));
        }
        let total_ram: u64 = self.apps.iter().map(|a| a.phys_footprint_bytes).sum();
        let bg_count = self.apps.iter().filter(|a| a.window_count == 0).count();
        let total_str = format_bytes_human(total_ram);
        let running_str = self.apps.len().to_string();
        let bg_str = bg_count.to_string();
        (
            bitmap_tr_fmt("manager.footer_hover_hint", &[("total", &total_str)]),
            bitmap_tr_fmt(
                "manager.footer_summary",
                &[("running", &running_str), ("background", &bg_str)],
            ),
        )
    }

    fn header_bottom(&self, csd: bool) -> i32 {
        (if csd { CSD_BAR_H } else { 0 }) + TOP_HEADER_H + TAB_BAR_H
    }

    fn tab_bar_y(&self, csd: bool) -> i32 {
        (if csd { CSD_BAR_H } else { 0 }) + TOP_HEADER_H
    }

    fn tab_rects(&self, csd: bool) -> [(ManagerTab, UiRect); 2] {
        let ty = self.tab_bar_y(csd) + 4;
        let th = 26;
        let apps_r = UiRect {
            x: PAD_X,
            y: ty,
            w: 112,
            h: th,
        };
        let perms_r = UiRect {
            x: PAD_X + 118,
            y: ty,
            w: 184,
            h: th,
        };
        [(ManagerTab::Apps, apps_r), (ManagerTab::Permissions, perms_r)]
    }

    fn checklist_row_rects(&self, csd: bool) -> Vec<(&'static str, UiRect, UiRect)> {
        let start_y = self.header_bottom(csd) + 34;
        let row_w = (self.width - PAD_X * 2).max(200);
        let btn_w = 122;
        let btn_h = 26;
        CHECKLIST_PERMISSIONS
            .iter()
            .enumerate()
            .map(|(i, &perm)| {
                let ry = start_y + (i as i32) * (CHECKLIST_ROW_H + CHECKLIST_ROW_GAP);
                let row = UiRect {
                    x: PAD_X,
                    y: ry,
                    w: row_w,
                    h: CHECKLIST_ROW_H,
                };
                let btn = UiRect {
                    x: row.x + row.w - btn_w - 10,
                    y: row.y + (row.h - btn_h) / 2,
                    w: btn_w,
                    h: btn_h,
                };
                (perm, row, btn)
            })
            .collect()
    }

    fn restart_helper_card_rect(&self, csd: bool) -> UiRect {
        let rows_bottom = self.header_bottom(csd)
            + 34
            + (CHECKLIST_PERMISSIONS.len() as i32) * (CHECKLIST_ROW_H + CHECKLIST_ROW_GAP);
        UiRect {
            x: PAD_X,
            y: rows_bottom + 6,
            w: (self.width - PAD_X * 2).max(200),
            h: 82,
        }
    }

    fn restart_helper_button_rect(&self, csd: bool) -> UiRect {
        let card = self.restart_helper_card_rect(csd);
        let btn_w = 204;
        let btn_h = 28;
        UiRect {
            x: card.x + card.w - btn_w - 12,
            y: card.y + card.h - btn_h - 10,
            w: btn_w,
            h: btn_h,
        }
    }

    fn restart_confirm_dialog_rect(&self, csd: bool) -> UiRect {
        let top = if csd { CSD_BAR_H } else { 0 };
        let dw = (self.width - 80).clamp(380, 540);
        let dh = 148;
        UiRect {
            x: (self.width - dw) / 2,
            y: top + (self.height - top - dh) / 2,
            w: dw,
            h: dh,
        }
    }

    fn restart_confirm_button_rects(&self, csd: bool) -> (UiRect, UiRect) {
        let dlg = self.restart_confirm_dialog_rect(csd);
        let bh = 28;
        let by = dlg.y + dlg.h - bh - 14;
        let confirm_w = 148;
        let cancel_w = 92;
        let confirm_rect = UiRect {
            x: dlg.x + dlg.w - confirm_w - 14,
            y: by,
            w: confirm_w,
            h: bh,
        };
        let cancel_rect = UiRect {
            x: confirm_rect.x - cancel_w - 10,
            y: by,
            w: cancel_w,
            h: bh,
        };
        (confirm_rect, cancel_rect)
    }

    fn decorations_toggle_rect(&self, csd: bool) -> UiRect {
        let hdr_top = if csd { CSD_BAR_H } else { 0 };
        let btn_w = 164;
        let btn_h = 24;
        let right_reserve = if self.width >= 680 { 114 } else { 0 };
        let x = (self.width - PAD_X - right_reserve - btn_w).max(PAD_X);
        UiRect {
            x,
            y: hdr_top + (TOP_HEADER_H - btn_h) / 2,
            w: btn_w,
            h: btn_h,
        }
    }

    fn permissions_banner_rect(&self, csd: bool) -> Option<UiRect> {
        let perms = self.permissions.as_ref()?;
        let missing = perms.missing_permissions();
        let top = self.header_bottom(csd);
        if missing.is_empty() {
            // Compact green status pill when all permissions are granted.
            Some(UiRect {
                x: PAD_X,
                y: top + 6,
                w: (self.width - PAD_X * 2).max(200),
                h: 26,
            })
        } else {
            // Warning banner: 30px header + 32px per missing permission + 8px bottom pad.
            let h = 30 + (missing.len() as i32) * 32 + 8;
            Some(UiRect {
                x: PAD_X,
                y: top + 8,
                w: (self.width - PAD_X * 2).max(200),
                h,
            })
        }
    }

    fn permission_button_rects(&self, csd: bool) -> Vec<(&'static str, UiRect, i32)> {
        let Some(perms) = self.permissions.as_ref() else {
            return Vec::new();
        };
        let missing = perms.missing_permissions();
        if missing.is_empty() {
            return Vec::new();
        }
        let Some(br) = self.permissions_banner_rect(csd) else {
            return Vec::new();
        };
        let btn_w = 198;
        let btn_h = 24;
        missing
            .into_iter()
            .enumerate()
            .map(|(i, perm)| {
                let row_y = br.y + 30 + (i as i32) * 32;
                let rect = UiRect {
                    x: br.x + br.w - btn_w - 10,
                    y: row_y + 3,
                    w: btn_w,
                    h: btn_h,
                };
                (perm, rect, row_y)
            })
            .collect()
    }

    fn table_header_y(&self, csd: bool) -> i32 {
        match self.permissions_banner_rect(csd) {
            Some(br) => br.y + br.h + 6,
            None => self.header_bottom(csd),
        }
    }

    fn table_column_rects(&self, y: i32, h: i32) -> [(SortColumn, UiRect); 6] {
        let row_x = PAD_X;
        let row_w = (self.width - PAD_X * 2).max(200);
        let actions_w = 196; // [Menu] [Open] [Quit] [Force] + gaps + right pad
        let w_policy = 66;
        let w_cpu = 62;
        let w_swap = 72;
        let w_ram = 76;
        let w_win = 78;

        let actions_left = row_x + row_w - actions_w;
        let x_policy = actions_left - w_policy;
        let x_cpu = x_policy - w_cpu;
        let x_swap = x_cpu - w_swap;
        let x_ram = x_swap - w_ram;
        let x_win = x_ram - w_win;
        let w_name = (x_win - row_x).max(60);

        [
            (
                SortColumn::Name,
                UiRect {
                    x: row_x,
                    y,
                    w: w_name,
                    h,
                },
            ),
            (
                SortColumn::Windows,
                UiRect {
                    x: x_win,
                    y,
                    w: w_win,
                    h,
                },
            ),
            (
                SortColumn::Ram,
                UiRect {
                    x: x_ram,
                    y,
                    w: w_ram,
                    h,
                },
            ),
            (
                SortColumn::Swap,
                UiRect {
                    x: x_swap,
                    y,
                    w: w_swap,
                    h,
                },
            ),
            (
                SortColumn::Cpu,
                UiRect {
                    x: x_cpu,
                    y,
                    w: w_cpu,
                    h,
                },
            ),
            (
                SortColumn::Policy,
                UiRect {
                    x: x_policy,
                    y,
                    w: w_policy,
                    h,
                },
            ),
        ]
    }

    fn content_top(&self, csd: bool) -> i32 {
        self.table_header_y(csd) + TABLE_HEADER_H
    }

    fn content_bottom(&self) -> i32 {
        (self.height - FOOTER_H).max(TOP_HEADER_H + TABLE_HEADER_H + 20)
    }

    fn max_scroll_for_count(&self, count: usize, csd: bool) -> i32 {
        let list_h = (count as i32) * (ROW_H + ROW_GAP);
        let view_h = (self.content_bottom() - self.content_top(csd)).max(1);
        (list_h - view_h + 12).max(0)
    }

    fn csd_close_rect(&self) -> UiRect {
        UiRect {
            x: self.width - 32,
            y: 6,
            w: 24,
            h: 24,
        }
    }

    fn row_rect(&self, idx: usize, csd: bool) -> UiRect {
        let y = self.content_top(csd) + 4 + (idx as i32) * (ROW_H + ROW_GAP) - self.scroll_y;
        UiRect {
            x: PAD_X,
            y,
            w: (self.width - PAD_X * 2).max(200),
            h: ROW_H,
        }
    }

    fn row_button_rects(&self, row: UiRect) -> [(RowButton, UiRect); 5] {
        let bh = 24;
        let by = row.y + (row.h - bh) / 2;
        let gap = 4;
        let w_force = 46;
        let w_quit = 40;
        let w_open = 44;
        let w_menu = 44;
        let mut rx = row.x + row.w - 8;

        rx -= w_force;
        let r_force = UiRect {
            x: rx,
            y: by,
            w: w_force,
            h: bh,
        };
        rx -= gap + w_quit;
        let r_quit = UiRect {
            x: rx,
            y: by,
            w: w_quit,
            h: bh,
        };
        rx -= gap + w_open;
        let r_open = UiRect {
            x: rx,
            y: by,
            w: w_open,
            h: bh,
        };
        rx -= gap + w_menu;
        let r_menu = UiRect {
            x: rx,
            y: by,
            w: w_menu,
            h: bh,
        };

        let cols = self.table_column_rects(row.y, row.h);
        let pol_col = cols[5].1;
        let r_policy = UiRect {
            x: pol_col.x + 4,
            y: by,
            w: (pol_col.w - 8).max(36),
            h: bh,
        };

        [
            (RowButton::Menu, r_menu),
            (RowButton::Open, r_open),
            (RowButton::Policy, r_policy),
            (RowButton::Quit, r_quit),
            (RowButton::ForceQuit, r_force),
        ]
    }

    fn row_button_rects_for_idx(&self, idx: usize, row: UiRect) -> [(RowButton, UiRect); 5] {
        let mut btns = self.row_button_rects(row);
        if self.row_restart_service_id(idx).is_some() {
            // For protected restartable session daemons (bridge / hw-helper / hw-dbus),
            // render a clean [Restart] button next to the disabled [Quit] and [Force]
            // buttons while keeping [Quit] and [Force] strictly disabled.
            btns[1].0 = RowButton::Restart;
        }
        btns
    }

    fn popup_rect(&self, csd: bool) -> UiRect {
        let top = if csd { CSD_BAR_H } else { 0 };
        let pw = (self.width - 80).clamp(360, 620);
        let ph = (self.height - top - 80).clamp(240, 400);
        UiRect {
            x: (self.width - pw) / 2,
            y: top + (self.height - top - ph) / 2,
            w: pw,
            h: ph,
        }
    }

    /// Hit-test `(x, y)` in logical surface pixels.
    pub fn hit_test(&self, x: f64, y: f64, csd: bool) -> ManagerHit {
        let px = x.round() as i32;
        let py = y.round() as i32;

        if csd && py < CSD_BAR_H {
            if self.csd_close_rect().contains(px, py) {
                return ManagerHit::CloseWindow;
            }
            return ManagerHit::TitlebarDrag;
        }

        if self.confirm_restart_open {
            let dlg = self.restart_confirm_dialog_rect(csd);
            if !dlg.contains(px, py) {
                return ManagerHit::ConfirmDialogOutside;
            }
            let (confirm_r, cancel_r) = self.restart_confirm_button_rects(csd);
            if confirm_r.contains(px, py) {
                return ManagerHit::ConfirmRestartButton;
            }
            if cancel_r.contains(px, py) {
                return ManagerHit::CancelRestartButton;
            }
            return ManagerHit::None;
        }

        if let Some(ref popup) = self.menu_popup {
            let pr = self.popup_rect(csd);
            if !pr.contains(px, py) {
                return ManagerHit::PopupOutside;
            }
            let close_btn = UiRect {
                x: pr.x + pr.w - 30,
                y: pr.y + 6,
                w: 22,
                h: 22,
            };
            if close_btn.contains(px, py) {
                return ManagerHit::PopupClose;
            }
            // Tab strip at `pr.y + 34..pr.y + 62`.
            let tab_y = pr.y + 34;
            let tab_h = 26;
            if (tab_y..tab_y + tab_h).contains(&py) {
                let mut tx = pr.x + 10;
                for (ti, menu) in popup.menus.iter().enumerate() {
                    let tw = ((menu.label.chars().count() as i32) * 7 + 16).clamp(44, 110);
                    let tr = UiRect {
                        x: tx,
                        y: tab_y,
                        w: tw,
                        h: tab_h,
                    };
                    if tr.contains(px, py) {
                        return ManagerHit::PopupTab(ti);
                    }
                    tx += tw + 4;
                    if tx > pr.x + pr.w - 16 {
                        break;
                    }
                }
            }
            let mut list_y = pr.y + 68;
            if !popup.submenu_stack.is_empty() {
                let back_r = UiRect {
                    x: pr.x + 10,
                    y: list_y,
                    w: 84,
                    h: 24,
                };
                if back_r.contains(px, py) {
                    return ManagerHit::PopupBack;
                }
                list_y += 28;
            }
            let items = popup.current_items();
            let item_h = 26;
            if py >= list_y && py < pr.y + pr.h - 8 {
                let rel = ((py - list_y) / item_h) as usize;
                let idx = popup.scroll + rel;
                if idx < items.len() {
                    return ManagerHit::PopupItem(idx);
                }
            }
            return ManagerHit::None;
        }

        if self.decorations_toggle_rect(csd).contains(px, py) {
            return ManagerHit::ToggleMacosDecorations;
        }

        for (tab, rect) in self.tab_rects(csd) {
            if rect.contains(px, py) {
                return ManagerHit::Tab(tab);
            }
        }

        if self.active_tab == ManagerTab::Permissions {
            for (perm, _, btn_rect) in self.checklist_row_rects(csd) {
                if btn_rect.contains(px, py) {
                    return ManagerHit::PermissionOpenSettings(perm.to_string());
                }
            }
            if self.restart_helper_button_rect(csd).contains(px, py) {
                return ManagerHit::RestartHelperButton;
            }
            return ManagerHit::None;
        }

        for (perm, rect, _) in self.permission_button_rects(csd) {
            if rect.contains(px, py) {
                return ManagerHit::PermissionOpenSettings(perm.to_string());
            }
        }

        let th_y = self.table_header_y(csd);
        if (th_y..th_y + TABLE_HEADER_H).contains(&py) {
            for (col, rect) in self.table_column_rects(th_y, TABLE_HEADER_H) {
                if rect.contains(px, py) {
                    return ManagerHit::ColumnHeader(col);
                }
            }
        }

        let top = self.content_top(csd);
        let bottom = self.content_bottom();
        if py >= top && py < bottom {
            for idx in 0..self.apps.len() {
                let row = self.row_rect(idx, csd);
                if row.y + row.h < top || row.y >= bottom {
                    continue;
                }
                if row.contains(px, py) {
                    for (btn, rect) in self.row_button_rects_for_idx(idx, row) {
                        if rect.contains(px, py) {
                            return ManagerHit::RowButton(idx, btn);
                        }
                    }
                    return ManagerHit::Row(idx);
                }
            }
        }
        ManagerHit::None
    }

    /// Update hover state from pointer coordinates; returns `true` if a repaint
    /// is needed.
    pub fn on_pointer_move(&mut self, x: f64, y: f64, csd: bool) -> bool {
        let hit = self.hit_test(x, y, csd);
        let prev_row = self.hovered_row;
        let prev_btn = self.hovered_button;
        let prev_tooltip = self.protected_tooltip_row;
        let prev_col = self.hovered_column;
        let prev_close = self.hovered_close;
        let prev_dec_toggle = self.hovered_decorations_toggle;
        let prev_tab = self.hovered_tab;
        let prev_perm = self.hovered_perm_btn.clone();
        let prev_restart = self.hovered_restart_btn;
        let prev_confirm = self.hovered_confirm_btn;
        let prev_cancel = self.hovered_cancel_btn;
        let prev_popup_hover = self.menu_popup.as_ref().and_then(|p| p.hovered_item);

        self.hovered_row = None;
        self.hovered_button = None;
        self.protected_tooltip_row = None;
        self.hovered_column = None;
        self.hovered_close = false;
        self.hovered_decorations_toggle = false;
        self.hovered_tab = None;
        self.hovered_perm_btn = None;
        self.hovered_restart_btn = false;
        self.hovered_confirm_btn = false;
        self.hovered_cancel_btn = false;
        if let Some(ref mut popup) = self.menu_popup {
            popup.hovered_item = None;
        }

        match hit {
            ManagerHit::Row(idx) => {
                self.hovered_row = Some(idx);
                if self.is_row_protected(idx) {
                    let row = self.row_rect(idx, csd);
                    let actions_left = row.x + row.w - 196;
                    if x.round() as i32 >= actions_left {
                        self.protected_tooltip_row = Some(idx);
                    }
                }
            }
            ManagerHit::RowButton(idx, btn) => {
                self.hovered_row = Some(idx);
                self.hovered_button = Some((idx, btn));
                if self.is_row_protected(idx)
                    && matches!(btn, RowButton::Quit | RowButton::ForceQuit)
                {
                    self.protected_tooltip_row = Some(idx);
                }
            }
            ManagerHit::ColumnHeader(col) => self.hovered_column = Some(col),
            ManagerHit::CloseWindow => self.hovered_close = true,
            ManagerHit::ToggleMacosDecorations => self.hovered_decorations_toggle = true,
            ManagerHit::Tab(tab) => self.hovered_tab = Some(tab),
            ManagerHit::PermissionOpenSettings(perm) => self.hovered_perm_btn = Some(perm),
            ManagerHit::RestartHelperButton => self.hovered_restart_btn = true,
            ManagerHit::ConfirmRestartButton => self.hovered_confirm_btn = true,
            ManagerHit::CancelRestartButton => self.hovered_cancel_btn = true,
            ManagerHit::PopupItem(idx) => {
                if let Some(ref mut popup) = self.menu_popup {
                    popup.hovered_item = Some(idx);
                }
            }
            _ => {}
        }

        let next_popup_hover = self.menu_popup.as_ref().and_then(|p| p.hovered_item);
        let changed = prev_row != self.hovered_row
            || prev_btn != self.hovered_button
            || prev_tooltip != self.protected_tooltip_row
            || prev_col != self.hovered_column
            || prev_close != self.hovered_close
            || prev_dec_toggle != self.hovered_decorations_toggle
            || prev_tab != self.hovered_tab
            || prev_perm != self.hovered_perm_btn
            || prev_restart != self.hovered_restart_btn
            || prev_confirm != self.hovered_confirm_btn
            || prev_cancel != self.hovered_cancel_btn
            || prev_popup_hover != next_popup_hover;
        if changed {
            self.dirty = true;
        }
        changed
    }

    pub fn on_pointer_leave(&mut self) -> bool {
        let changed = self.hovered_row.is_some()
            || self.hovered_button.is_some()
            || self.protected_tooltip_row.is_some()
            || self.hovered_column.is_some()
            || self.hovered_close
            || self.hovered_decorations_toggle
            || self.hovered_tab.is_some()
            || self.hovered_perm_btn.is_some()
            || self.hovered_restart_btn
            || self.hovered_confirm_btn
            || self.hovered_cancel_btn;
        self.hovered_row = None;
        self.hovered_button = None;
        self.protected_tooltip_row = None;
        self.hovered_column = None;
        self.hovered_close = false;
        self.hovered_decorations_toggle = false;
        self.hovered_tab = None;
        self.hovered_perm_btn = None;
        self.hovered_restart_btn = false;
        self.hovered_confirm_btn = false;
        self.hovered_cancel_btn = false;
        if changed {
            self.dirty = true;
        }
        changed
    }

    pub fn on_scroll(&mut self, delta: f64, csd: bool) -> bool {
        if let Some(ref mut popup) = self.menu_popup {
            let max_s = popup.current_items().len().saturating_sub(1);
            let next = if delta > 0.0 {
                (popup.scroll + 1).min(max_s)
            } else {
                popup.scroll.saturating_sub(1)
            };
            if next != popup.scroll {
                popup.scroll = next;
                self.dirty = true;
                return true;
            }
            return false;
        }
        let max_s = self.max_scroll_for_count(self.apps.len(), csd);
        let step = if delta > 0.0 { 36 } else { -36 };
        let next = (self.scroll_y + step).clamp(0, max_s);
        if next != self.scroll_y {
            self.scroll_y = next;
            self.dirty = true;
            return true;
        }
        false
    }

    /// Process a left-button click at `(x, y)` and return any resulting action.
    pub fn on_click(&mut self, x: f64, y: f64, csd: bool) -> Option<ManagerUiAction> {
        match self.hit_test(x, y, csd) {
            ManagerHit::CloseWindow => Some(ManagerUiAction::CloseWindow),
            ManagerHit::TitlebarDrag => Some(ManagerUiAction::TitlebarDrag),
            ManagerHit::ToggleMacosDecorations => Some(ManagerUiAction::ToggleMacosDecorations),
            ManagerHit::Tab(tab) => {
                self.set_active_tab(tab);
                None
            }
            ManagerHit::ColumnHeader(col) => {
                self.toggle_sort(col);
                None
            }
            ManagerHit::PermissionOpenSettings(permission) => {
                Some(ManagerUiAction::OpenPermissionSettings { permission })
            }
            ManagerHit::RestartHelperButton => {
                if !matches!(self.restart_state, HelperRestartState::Restarting) {
                    self.confirm_restart_service = None;
                    self.confirm_restart_open = true;
                    self.dirty = true;
                }
                None
            }
            ManagerHit::CancelRestartButton | ManagerHit::ConfirmDialogOutside => {
                self.close_restart_confirm();
                None
            }
            ManagerHit::ConfirmRestartButton => {
                self.confirm_restart_open = false;
                self.hovered_confirm_btn = false;
                self.hovered_cancel_btn = false;
                let pending_svc = self.confirm_restart_service.take();
                self.dirty = true;
                if let Some(service_id) = pending_svc {
                    if service_id == "WaycomposeHardwareHelper" {
                        self.restart_state = HelperRestartState::Restarting;
                    }
                    Some(ManagerUiAction::RestartService { service_id })
                } else {
                    self.restart_state = HelperRestartState::Restarting;
                    Some(ManagerUiAction::RestartHelper)
                }
            }
            ManagerHit::RowButton(idx, btn) => {
                let app = self.apps.get(idx)?.clone();
                let protected = is_protected_system_app(&app.bundle_id, &app.name);
                match btn {
                    RowButton::Menu => Some(ManagerUiAction::OpenAppMenu {
                        pid: app.pid,
                        app_name: app.name,
                    }),
                    RowButton::Open => (!app.bundle_id.is_empty()).then_some(
                        ManagerUiAction::ReopenApp {
                            bundle_id: app.bundle_id,
                        },
                    ),
                    RowButton::Restart => {
                        if let Some(service_id) = restartable_service_id(&app.bundle_id, &app.name) {
                            self.confirm_restart_service = Some(service_id.to_string());
                            self.confirm_restart_open = true;
                            self.dirty = true;
                        }
                        None
                    }
                    RowButton::Policy => (!app.bundle_id.is_empty()).then_some(
                        ManagerUiAction::CyclePolicy {
                            bundle_id: app.bundle_id,
                        },
                    ),
                    RowButton::Quit => (!protected).then_some(ManagerUiAction::QuitApp {
                        pid: app.pid,
                        force: false,
                    }),
                    RowButton::ForceQuit => (!protected).then_some(ManagerUiAction::QuitApp {
                        pid: app.pid,
                        force: true,
                    }),
                }
            }
            ManagerHit::PopupClose | ManagerHit::PopupOutside => {
                self.close_menu_popup();
                None
            }
            ManagerHit::PopupTab(ti) => {
                if let Some(ref mut popup) = self.menu_popup
                    && ti < popup.menus.len()
                {
                    popup.selected_tab = ti;
                    popup.submenu_stack.clear();
                    popup.scroll = 0;
                    self.dirty = true;
                }
                None
            }
            ManagerHit::PopupBack => {
                if let Some(ref mut popup) = self.menu_popup {
                    popup.submenu_stack.pop();
                    popup.scroll = 0;
                    self.dirty = true;
                }
                None
            }
            ManagerHit::PopupItem(idx) => {
                let popup = self.menu_popup.as_mut()?;
                let item = popup.current_items().get(idx)?.clone();
                if item.is_separator || !item.enabled {
                    return None;
                }
                if !item.children.is_empty() {
                    popup.submenu_stack.push(idx);
                    popup.scroll = 0;
                    self.dirty = true;
                    None
                } else {
                    let pid = popup.host_pid;
                    let path = item.path;
                    self.menu_popup = None;
                    self.dirty = true;
                    Some(ManagerUiAction::PressMenuItem { pid, path })
                }
            }
            ManagerHit::Row(_) | ManagerHit::None => None,
        }
    }

    fn icon_for_app(&mut self, bundle_id: &str, name: &str) -> &[u32] {
        let key = if bundle_id.is_empty() {
            name.to_string()
        } else {
            bundle_id.to_string()
        };
        if !self.icon_cache.contains_key(&key) {
            let tile = load_synced_png_icon(&self.icon_search_dirs, bundle_id)
                .unwrap_or_else(|| render_monogram_tile(name, bundle_id));
            self.icon_cache.insert(key.clone(), tile);
        }
        self.icon_cache
            .get(&key)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Render the entire Apps Manager window into a `width * height * 4`
    /// `WL_SHM_FORMAT_ARGB8888` pixel buffer.
    pub fn render_argb8888(&mut self, policies: &AppClosePolicyStore, csd: bool) -> Vec<u8> {
        self.sync_policies(policies);
        let w = self.width.max(1) as usize;
        let h = self.height.max(1) as usize;
        let mut px = vec![0xFF1A_1D24u32; w * h];

        // 1. Optional CSD titlebar (GNOME / Mutter when SSD is absent).
        if csd {
            fill_rect(&mut px, w, h, 0, 0, self.width, CSD_BAR_H, 0xFF25_2A34);
            fill_rect(&mut px, w, h, 0, CSD_BAR_H - 1, self.width, 1, 0xFF14_171D);
            let csd_title = bitmap_tr("manager.window_title");
            draw_text(
                &mut px,
                w,
                h,
                PAD_X,
                11,
                &csd_title,
                2,
                0xFFF1_F5F9,
                self.width - 60,
            );
            let cr = self.csd_close_rect();
            let close_bg = if self.hovered_close {
                0xFFC0_1C28
            } else {
                0xFF3A_404E
            };
            fill_rounded_rect(&mut px, w, h, cr.x, cr.y, cr.w, cr.h, 12, close_bg);
            draw_text(&mut px, w, h, cr.x + 8, cr.y + 6, "X", 2, 0xFFFF_FFFF, 20);
        }

        // 2. Top summary header (auto-refreshes every 2s; no manual Refresh button).
        let hdr_top = if csd { CSD_BAR_H } else { 0 };
        fill_rect(&mut px, w, h, 0, hdr_top, self.width, TOP_HEADER_H, 0xFF20_242D);
        fill_rect(
            &mut px,
            w,
            h,
            0,
            hdr_top + TOP_HEADER_H - 1,
            self.width,
            1,
            0xFF2E_3442,
        );
        let bg_count = self.apps.iter().filter(|a| a.window_count == 0).count();
        let running_s = self.apps.len().to_string();
        let bg_s = bg_count.to_string();
        let header_title = bitmap_tr_fmt(
            "manager.header_summary",
            &[("running", &running_s), ("background", &bg_s)],
        );
        let toggle_rect = self.decorations_toggle_rect(csd);
        let header_max_w = (toggle_rect.x - PAD_X - 10).max(60);
        draw_text(
            &mut px,
            w,
            h,
            PAD_X,
            hdr_top + 15,
            &header_title,
            2,
            0xFFE2_E8F0,
            header_max_w,
        );
        let toggle_bg = match (self.macos_decorations_enabled, self.hovered_decorations_toggle) {
            (true, true) => 0xFF25_63EB,
            (true, false) => 0xFF1D_4ED8,
            (false, true) => 0xFF47_5569,
            (false, false) => 0xFF33_4155,
        };
        let toggle_fg = if self.macos_decorations_enabled {
            0xFFFF_FFFF
        } else {
            0xFFCB_D5E1
        };
        fill_rounded_rect(
            &mut px,
            w,
            h,
            toggle_rect.x,
            toggle_rect.y,
            toggle_rect.w,
            toggle_rect.h,
            6,
            toggle_bg,
        );
        let toggle_label = decorations_toggle_label(self.macos_decorations_enabled);
        draw_text(
            &mut px,
            w,
            h,
            toggle_rect.x + 10,
            toggle_rect.y + 8,
            &toggle_label,
            1,
            toggle_fg,
            toggle_rect.w - 16,
        );
        if self.width >= 680 {
            let auto_refresh = bitmap_tr("manager.auto_refresh");
            draw_text(
                &mut px,
                w,
                h,
                self.width - PAD_X - 104,
                hdr_top + 19,
                &auto_refresh,
                1,
                0xFF64_748B,
                104,
            );
        }

        // 2a. Top view switcher tab bar: "Apps" | "Permissions".
        let tb_y = self.tab_bar_y(csd);
        fill_rect(&mut px, w, h, 0, tb_y, self.width, TAB_BAR_H, 0xFF1A_1F28);
        fill_rect(
            &mut px,
            w,
            h,
            0,
            tb_y + TAB_BAR_H - 1,
            self.width,
            1,
            0xFF2E_3442,
        );
        let missing_perm_count = self
            .permissions
            .as_ref()
            .map_or(0, |p| p.missing_permissions().len());
        for (tab, rect) in self.tab_rects(csd) {
            let is_active = self.active_tab == tab;
            let is_h = self.hovered_tab == Some(tab);
            let bg = if is_active {
                0xFF25_63EB
            } else if is_h {
                0xFF2B_3342
            } else {
                0xFF20_2632
            };
            let fg = if is_active {
                0xFFFF_FFFF
            } else if is_h {
                0xFFF1_F5F9
            } else {
                0xFF94_A3B8
            };
            fill_rounded_rect(&mut px, w, h, rect.x, rect.y, rect.w, rect.h, 6, bg);
            let label = match tab {
                ManagerTab::Apps => bitmap_tr("manager.tab.apps"),
                ManagerTab::Permissions => {
                    let base = bitmap_tr("manager.tab.permissions");
                    if missing_perm_count > 0 {
                        format!("{base} ({missing_perm_count})")
                    } else {
                        base
                    }
                }
            };
            draw_text(
                &mut px,
                w,
                h,
                rect.x + 12,
                rect.y + 9,
                &label,
                1,
                fg,
                rect.w - 24,
            );
            if tab == ManagerTab::Permissions {
                let dot_color = if missing_perm_count > 0 {
                    0xFFF5_9E0B
                } else if self.permissions.is_some() {
                    0xFF34_D399
                } else {
                    0xFF64_748B
                };
                fill_rounded_rect(
                    &mut px,
                    w,
                    h,
                    rect.x + rect.w - 14,
                    rect.y + 9,
                    8,
                    8,
                    4,
                    dot_color,
                );
            }
        }

        if self.active_tab == ManagerTab::Permissions {
            self.render_permissions_checklist(&mut px, w, h, csd);
            return argb_u32_to_le_bytes(&px);
        }

        // 2b. Live macOS TCC permissions banner (or compact green granted pill).
        if let Some(br) = self.permissions_banner_rect(csd) {
            let perm_buttons = self.permission_button_rects(csd);
            if perm_buttons.is_empty() {
                fill_rounded_rect(&mut px, w, h, br.x, br.y, br.w, br.h, 6, 0xFF14_3326);
                let granted_text = bitmap_tr("perm.all_granted");
                draw_text(
                    &mut px,
                    w,
                    h,
                    br.x + 12,
                    br.y + 9,
                    &granted_text,
                    1,
                    0xFF34_D399,
                    br.w - 24,
                );
            } else {
                // Warning banner background + amber accent stripe.
                fill_rounded_rect(&mut px, w, h, br.x, br.y, br.w, br.h, 8, 0xFF33_2216);
                fill_rounded_rect(&mut px, w, h, br.x, br.y, 4, br.h, 2, 0xFFF5_9E0B);
                let missing_title = bitmap_tr("perm.missing_banner_title");
                draw_text(
                    &mut px,
                    w,
                    h,
                    br.x + 12,
                    br.y + 10,
                    &missing_title,
                    1,
                    0xFFFB_BF24,
                    br.w - 24,
                );
                for (perm, rect, row_y) in perm_buttons {
                    let desc = permission_banner_description(perm);
                    let desc_max_w = (rect.x - (br.x + 12) - 8).max(40);
                    draw_text(
                        &mut px,
                        w,
                        h,
                        br.x + 12,
                        row_y + 11,
                        &desc,
                        1,
                        0xFFF8_FAFC,
                        desc_max_w,
                    );
                    let is_h = self.hovered_perm_btn.as_deref() == Some(perm);
                    let bg = if is_h { 0xFF3B_82F6 } else { 0xFF25_63EB };
                    fill_rounded_rect(&mut px, w, h, rect.x, rect.y, rect.w, rect.h, 5, bg);
                    let btn_label = permission_banner_button_label(perm);
                    draw_text(
                        &mut px,
                        w,
                        h,
                        rect.x + 8,
                        rect.y + 8,
                        &btn_label,
                        1,
                        0xFFFF_FFFF,
                        rect.w - 12,
                    );
                }
            }
        }

        // 2c. Clickable sortable Task Manager column header bar.
        let th_y = self.table_header_y(csd);
        fill_rect(&mut px, w, h, 0, th_y, self.width, TABLE_HEADER_H, 0xFF17_1B22);
        fill_rect(
            &mut px,
            w,
            h,
            0,
            th_y + TABLE_HEADER_H - 1,
            self.width,
            1,
            0xFF2E_3442,
        );
        let col_headers = self.table_column_rects(th_y, TABLE_HEADER_H);
        for (col, rect) in col_headers {
            let active = self.sort_column == col;
            let hovered = self.hovered_column == Some(col);
            if hovered {
                fill_rect(&mut px, w, h, rect.x, rect.y, rect.w, rect.h - 1, 0xFF23_2936);
            }
            if active {
                fill_rect(
                    &mut px,
                    w,
                    h,
                    rect.x + 2,
                    rect.y + rect.h - 2,
                    (rect.w - 4).max(1),
                    2,
                    0xFF3B_82F6,
                );
            }
            let col_label = col.localized_bitmap_label();
            let title = if active {
                format!("{col_label} {}", self.sort_direction.indicator())
            } else {
                col_label
            };
            let fg = if active {
                0xFF93_C5FD
            } else if hovered {
                0xFFF1_F5F9
            } else {
                0xFF94_A3B8
            };
            draw_text(
                &mut px,
                w,
                h,
                rect.x + 8,
                rect.y + 10,
                &title,
                1,
                fg,
                (rect.w - 10).max(16),
            );
        }
        let actions_hdr_x = col_headers[5].1.x + col_headers[5].1.w + 6;
        let actions_hdr = bitmap_tr("manager.col.actions");
        draw_text(
            &mut px,
            w,
            h,
            actions_hdr_x,
            th_y + 10,
            &actions_hdr,
            1,
            0xFF64_748B,
            (self.width - PAD_X - actions_hdr_x).max(24),
        );

        // 3. Scrollable Task Manager table rows.
        let content_top = self.content_top(csd);
        let content_bottom = self.content_bottom();
        let apps_snapshot = self.apps.clone();
        if apps_snapshot.is_empty() {
            let empty_text = bitmap_tr("manager.empty_state");
            draw_text(
                &mut px,
                w,
                h,
                PAD_X + 8,
                content_top + 28,
                &empty_text,
                1,
                0xFF94_A3B8,
                self.width - PAD_X * 2,
            );
        } else {
            for (idx, app) in apps_snapshot.iter().enumerate() {
                let row = self.row_rect(idx, csd);
                if row.y + row.h < content_top || row.y >= content_bottom {
                    continue;
                }
                let hovered = self.hovered_row == Some(idx);
                let card_bg = if hovered {
                    0xFF28_303E
                } else if idx % 2 == 0 {
                    0xFF21_2630
                } else {
                    0xFF1D_222B
                };
                fill_rounded_rect_clipped(
                    &mut px,
                    w,
                    h,
                    row.x,
                    row.y,
                    row.w,
                    row.h,
                    6,
                    card_bg,
                    content_top,
                    content_bottom,
                );

                let cols = self.table_column_rects(row.y, row.h);

                // Col 0: 32x32 app icon + App Name.
                let ix = cols[0].1.x + 8;
                let iy = row.y + (row.h - ICON_SZ as i32) / 2;
                let icon = self.icon_for_app(&app.bundle_id, &app.name).to_vec();
                blit_argb_clipped(
                    &mut px,
                    w,
                    h,
                    ix,
                    iy,
                    ICON_SZ,
                    ICON_SZ,
                    &icon,
                    content_top,
                    content_bottom,
                );
                let text_x = ix + ICON_SZ as i32 + 10;
                let name_max_w = (cols[0].1.x + cols[0].1.w - text_x - 6).max(32);
                draw_text_clipped(
                    &mut px,
                    w,
                    h,
                    text_x,
                    row.y + 12,
                    &app.name,
                    2,
                    0xFFF8_FAFC,
                    name_max_w,
                    content_top,
                    content_bottom,
                );
                if !app.bundle_id.is_empty() {
                    draw_text_clipped(
                        &mut px,
                        w,
                        h,
                        text_x,
                        row.y + 32,
                        &app.bundle_id,
                        1,
                        0xFF64_748B,
                        name_max_w,
                        content_top,
                        content_bottom,
                    );
                }

                // Col 1: Windows badge.
                let win_str = match app.window_count {
                    0 => bitmap_tr("manager.win.short_zero_bg"),
                    1 => bitmap_tr("manager.win.short_one"),
                    n => {
                        let count = n.to_string();
                        bitmap_tr_fmt("manager.win.short_many", &[("count", &count)])
                    }
                };
                let win_color = if app.window_count == 0 {
                    0xFFF5_9E0B
                } else {
                    0xFF34_D399
                };
                draw_text_clipped(
                    &mut px,
                    w,
                    h,
                    cols[1].1.x + 8,
                    row.y + 20,
                    &win_str,
                    1,
                    win_color,
                    cols[1].1.w - 10,
                    content_top,
                    content_bottom,
                );

                // Col 2: RAM footprint.
                let ram_str = format_bytes_human(app.phys_footprint_bytes);
                draw_text_clipped(
                    &mut px,
                    w,
                    h,
                    cols[2].1.x + 8,
                    row.y + 20,
                    &ram_str,
                    1,
                    0xFFE2_E8F0,
                    cols[2].1.w - 10,
                    content_top,
                    content_bottom,
                );

                // Col 3: Swap / Wired.
                let swap_str = format_bytes_human(app.compressed_swap_bytes);
                draw_text_clipped(
                    &mut px,
                    w,
                    h,
                    cols[3].1.x + 8,
                    row.y + 20,
                    &swap_str,
                    1,
                    0xFF94_A3B8,
                    cols[3].1.w - 10,
                    content_top,
                    content_bottom,
                );

                // Col 4: CPU %.
                let cpu_str = format!("{:.1}%", self.cpu_percent(app.pid));
                draw_text_clipped(
                    &mut px,
                    w,
                    h,
                    cols[4].1.x + 8,
                    row.y + 20,
                    &cpu_str,
                    1,
                    0xFF93_C5FD,
                    cols[4].1.w - 10,
                    content_top,
                    content_bottom,
                );

                // Col 5 (Policy pill) + Right Actions ([Menu] [Focus|Restart] [Quit] [Force]).
                let buttons = self.row_button_rects_for_idx(idx, row);
                let protected = is_protected_system_app(&app.bundle_id, &app.name);
                let pol_label = bitmap_tr(policies.get(&app.bundle_id).label_key());
                let menu_label = bitmap_tr("manager.btn.menu");
                let focus_label = bitmap_tr("manager.btn.focus");
                let restart_label = bitmap_tr_or("manager.btn.restart_short", "Rst");
                let quit_label = bitmap_tr("manager.btn.quit");
                let force_label = bitmap_tr("manager.btn.force_short");
                for (btn, rect) in buttons {
                    let is_h = self.hovered_button == Some((idx, btn));
                    let disabled =
                        protected && matches!(btn, RowButton::Quit | RowButton::ForceQuit);
                    let (label, bg, fg) = match btn {
                        RowButton::Menu => (
                            menu_label.as_str(),
                            if is_h { 0xFF3B_82F6 } else { 0xFF33_4155 },
                            0xFFF8_FAFC,
                        ),
                        RowButton::Open => (
                            focus_label.as_str(),
                            if is_h { 0xFF10_B981 } else { 0xFF33_4155 },
                            0xFFF8_FAFC,
                        ),
                        RowButton::Restart => (
                            restart_label.as_str(),
                            if is_h { 0xFFEA_580C } else { 0xFFB4_5309 },
                            0xFFFF_FFFF,
                        ),
                        RowButton::Policy => (
                            pol_label.as_str(),
                            if is_h { 0xFF63_66F1 } else { 0xFF2D_3748 },
                            0xFFF8_FAFC,
                        ),
                        RowButton::Quit if disabled => {
                            (quit_label.as_str(), 0xFF25_2B36, 0xFF64_748B)
                        }
                        RowButton::ForceQuit if disabled => {
                            (force_label.as_str(), 0xFF25_2B36, 0xFF64_748B)
                        }
                        RowButton::Quit => (
                            quit_label.as_str(),
                            if is_h { 0xFFD9_7706 } else { 0xFF47_3529 },
                            0xFFF8_FAFC,
                        ),
                        RowButton::ForceQuit => (
                            force_label.as_str(),
                            if is_h { 0xFFDC_2626 } else { 0xFF54_262B },
                            0xFFF8_FAFC,
                        ),
                    };
                    if disabled {
                        fill_rounded_rect_clipped(
                            &mut px,
                            w,
                            h,
                            rect.x,
                            rect.y,
                            rect.w,
                            rect.h,
                            5,
                            0xFF33_3B4A,
                            content_top,
                            content_bottom,
                        );
                        fill_rounded_rect_clipped(
                            &mut px,
                            w,
                            h,
                            rect.x + 1,
                            rect.y + 1,
                            (rect.w - 2).max(1),
                            (rect.h - 2).max(1),
                            4,
                            bg,
                            content_top,
                            content_bottom,
                        );
                    } else {
                        fill_rounded_rect_clipped(
                            &mut px,
                            w,
                            h,
                            rect.x,
                            rect.y,
                            rect.w,
                            rect.h,
                            5,
                            bg,
                            content_top,
                            content_bottom,
                        );
                    }
                    draw_text_clipped(
                        &mut px,
                        w,
                        h,
                        rect.x + 6,
                        rect.y + 8,
                        label,
                        1,
                        fg,
                        rect.w - 8,
                        content_top,
                        content_bottom,
                    );
                }
            }
        }

        // 4. Hover detail / stats footer bar.
        let fy = self.content_bottom();
        fill_rect(&mut px, w, h, 0, fy, self.width, self.height - fy, 0xFF13_161C);
        fill_rect(&mut px, w, h, 0, fy, self.width, 1, 0xFF2E_3442);
        let (foot1, foot2) = self.hover_footer_lines();
        draw_text(
            &mut px,
            w,
            h,
            PAD_X,
            fy + 11,
            &foot1,
            1,
            0xFF93_C5FD,
            self.width - PAD_X * 2,
        );
        draw_text(
            &mut px,
            w,
            h,
            PAD_X,
            fy + 29,
            &foot2,
            1,
            0xFF94_A3B8,
            self.width - PAD_X * 2,
        );

        // 4b. Floating hover tooltip popover when hovering disabled Quit / Force Quit
        //     or the action area of a protected Waycompose system app row.
        if self.menu_popup.is_none()
            && let Some(tip_idx) = self.protected_tooltip_row
            && let Some(tip_app) = self.apps.get(tip_idx)
            && is_protected_system_app(&tip_app.bundle_id, &tip_app.name)
        {
            let row = self.row_rect(tip_idx, csd);
            if row.y + row.h >= content_top && row.y < content_bottom {
                let tooltip = protected_app_tooltip_for(&tip_app.bundle_id, &tip_app.name);
                let max_w = (self.width - PAD_X * 2).clamp(220, 520);
                let pad_left = 14;
                let pad_right = 10;
                let pad_y = 8;
                let line_h = 12;
                let max_chars = ((max_w - pad_left - pad_right) / 6).max(20) as usize;
                let lines = wrap_bitmap_text(&tooltip, max_chars);
                let longest = lines
                    .iter()
                    .map(|l| l.chars().count() as i32)
                    .max()
                    .unwrap_or(1);
                let tip_w = (longest * 6 + pad_left + pad_right).clamp(180, max_w);
                let tip_h = (lines.len() as i32) * line_h + pad_y * 2 - 4;
                let tip_x = (row.x + row.w - tip_w)
                    .min(self.width - PAD_X - tip_w)
                    .max(PAD_X);
                let above_y = row.y - tip_h - 4;
                let min_top = hdr_top + 4;
                let tip_y = if above_y >= min_top {
                    above_y
                } else {
                    (row.y + row.h + 4).min((self.height - tip_h - 6).max(min_top))
                };

                fill_rounded_rect(
                    &mut px,
                    w,
                    h,
                    tip_x - 1,
                    tip_y - 1,
                    tip_w + 2,
                    tip_h + 2,
                    7,
                    0xFFD9_7706,
                );
                fill_rounded_rect(&mut px, w, h, tip_x, tip_y, tip_w, tip_h, 6, 0xFF18_1E2A);
                fill_rounded_rect(
                    &mut px,
                    w,
                    h,
                    tip_x + 3,
                    tip_y + 4,
                    3,
                    (tip_h - 8).max(4),
                    1,
                    0xFFF5_9E0B,
                );
                for (li, line) in lines.iter().enumerate() {
                    draw_text(
                        &mut px,
                        w,
                        h,
                        tip_x + pad_left,
                        tip_y + pad_y + (li as i32) * line_h,
                        line,
                        1,
                        0xFFFE_F3C7,
                        tip_w - pad_left - pad_right + 2,
                    );
                }
            }
        }

        // 5. Optional interactive inline AXMenuBar popup overlay.
        if let Some(ref popup) = self.menu_popup {
            // Dim backdrop slightly.
            for y in content_top.max(0) as usize..h {
                for x in 0..w {
                    px[y * w + x] = darken_argb(px[y * w + x]);
                }
            }
            let pr = self.popup_rect(csd);
            fill_rounded_rect(&mut px, w, h, pr.x, pr.y, pr.w, pr.h, 10, 0xFF1E_2430);
            let title = bitmap_tr_fmt("manager.menu_bar_title", &[("app", &popup.app_name)]);
            draw_text(
                &mut px,
                w,
                h,
                pr.x + 12,
                pr.y + 10,
                &title,
                2,
                0xFFF8_FAFC,
                pr.w - 50,
            );
            // Close popup button.
            fill_rounded_rect(
                &mut px,
                w,
                h,
                pr.x + pr.w - 30,
                pr.y + 6,
                22,
                22,
                6,
                0xFF47_5569,
            );
            draw_text(
                &mut px,
                w,
                h,
                pr.x + pr.w - 22,
                pr.y + 13,
                "X",
                1,
                0xFFFF_FFFF,
                16,
            );

            // Top-level menu tabs.
            let tab_y = pr.y + 34;
            let mut tx = pr.x + 10;
            for (ti, menu) in popup.menus.iter().enumerate() {
                let tw = ((menu.label.chars().count() as i32) * 7 + 16).clamp(44, 110);
                let active = ti == popup.selected_tab;
                let bg = if active { 0xFF3B_82F6 } else { 0xFF2B_3342 };
                fill_rounded_rect(&mut px, w, h, tx, tab_y, tw, 26, 5, bg);
                draw_text(
                    &mut px,
                    w,
                    h,
                    tx + 8,
                    tab_y + 9,
                    &menu.label,
                    1,
                    0xFFF8_FAFC,
                    tw - 12,
                );
                tx += tw + 4;
                if tx > pr.x + pr.w - 16 {
                    break;
                }
            }

            let mut list_y = pr.y + 68;
            if !popup.submenu_stack.is_empty() {
                fill_rounded_rect(&mut px, w, h, pr.x + 10, list_y, 84, 24, 5, 0xFF33_4155);
                let back_label = bitmap_tr("manager.back");
                draw_text(
                    &mut px,
                    w,
                    h,
                    pr.x + 18,
                    list_y + 8,
                    &back_label,
                    1,
                    0xFFF8_FAFC,
                    70,
                );
                list_y += 28;
            }

            let items = popup.current_items();
            let item_h = 26;
            if items.is_empty() {
                let no_items = bitmap_tr("manager.no_menu_items");
                draw_text(
                    &mut px,
                    w,
                    h,
                    pr.x + 14,
                    list_y + 8,
                    &no_items,
                    1,
                    0xFF94_A3B8,
                    pr.w - 28,
                );
            } else {
                for (offset, item) in items.iter().skip(popup.scroll).enumerate() {
                    let iy = list_y + (offset as i32) * item_h;
                    if iy + item_h > pr.y + pr.h - 6 {
                        break;
                    }
                    let real_idx = popup.scroll + offset;
                    if item.is_separator {
                        fill_rect(&mut px, w, h, pr.x + 14, iy + item_h / 2, pr.w - 28, 1, 0xFF33_4155);
                        continue;
                    }
                    if popup.hovered_item == Some(real_idx) && item.enabled {
                        fill_rounded_rect(
                            &mut px,
                            w,
                            h,
                            pr.x + 8,
                            iy + 1,
                            pr.w - 16,
                            item_h - 2,
                            4,
                            0xFF2F_4B7C,
                        );
                    }
                    let prefix = if item.checked { "* " } else { "  " };
                    let suffix = if !item.children.is_empty() {
                        " >"
                    } else {
                        ""
                    };
                    let label = format!("{prefix}{}{suffix}", item.label);
                    let fg = if item.enabled { 0xFFF1_F5F9 } else { 0xFF64_748B };
                    draw_text(&mut px, w, h, pr.x + 14, iy + 9, &label, 1, fg, pr.w - 130);
                    if let Some(ref sc) = item.shortcut {
                        draw_text(
                            &mut px,
                            w,
                            h,
                            pr.x + pr.w - 108,
                            iy + 9,
                            sc,
                            1,
                            0xFF94_A3B8,
                            96,
                        );
                    }
                }
            }
        }

        if self.confirm_restart_open {
            self.render_restart_confirm_dialog(&mut px, w, h, csd, content_top);
        }

        argb_u32_to_le_bytes(&px)
    }

    fn render_restart_confirm_dialog(
        &self,
        px: &mut [u32],
        w: usize,
        h: usize,
        csd: bool,
        top: i32,
    ) {
        for y in top.max(0) as usize..h {
            for x in 0..w {
                px[y * w + x] = darken_argb(px[y * w + x]);
            }
        }
        let dlg = self.restart_confirm_dialog_rect(csd);
        fill_rounded_rect(
            px,
            w,
            h,
            dlg.x - 1,
            dlg.y - 1,
            dlg.w + 2,
            dlg.h + 2,
            11,
            0xFFD9_7706,
        );
        fill_rounded_rect(px, w, h, dlg.x, dlg.y, dlg.w, dlg.h, 10, 0xFF1E_2430);
        fill_rounded_rect(
            px,
            w,
            h,
            dlg.x + 4,
            dlg.y + 8,
            4,
            dlg.h - 16,
            2,
            0xFFF5_9E0B,
        );

        let (dlg_title, dlg_msg) = match self.confirm_restart_service.as_deref() {
            Some(svc) => (
                format!("Restart {svc}?"),
                format!(
                    "Restart {svc}? Restarting this session service may briefly flicker bridged windows or interrupt active hardware/permission state. Continue?"
                ),
            ),
            None => (
                bitmap_tr("perm.restart_confirm_title"),
                bitmap_tr("perm.restart_confirm_msg"),
            ),
        };
        draw_text(
            px,
            w,
            h,
            dlg.x + 18,
            dlg.y + 14,
            &dlg_title,
            2,
            0xFFFE_F3C7,
            dlg.w - 32,
        );

        let max_chars = ((dlg.w - 36) / 6).max(24) as usize;
        let lines = wrap_bitmap_text(&dlg_msg, max_chars);
        for (li, line) in lines.iter().take(4).enumerate() {
            draw_text(
                px,
                w,
                h,
                dlg.x + 18,
                dlg.y + 42 + (li as i32) * 14,
                line,
                1,
                0xFFE2_E8F0,
                dlg.w - 32,
            );
        }

        let (confirm_r, cancel_r) = self.restart_confirm_button_rects(csd);
        let cancel_bg = if self.hovered_cancel_btn {
            0xFF47_5569
        } else {
            0xFF33_4155
        };
        fill_rounded_rect(
            px,
            w,
            h,
            cancel_r.x,
            cancel_r.y,
            cancel_r.w,
            cancel_r.h,
            6,
            cancel_bg,
        );
        let cancel_label = bitmap_tr("perm.btn.cancel");
        draw_text(
            px,
            w,
            h,
            cancel_r.x + 14,
            cancel_r.y + 10,
            &cancel_label,
            1,
            0xFFF8_FAFC,
            cancel_r.w - 20,
        );

        let confirm_bg = if self.hovered_confirm_btn {
            0xFFEA_580C
        } else {
            0xFFD9_7706
        };
        fill_rounded_rect(
            px,
            w,
            h,
            confirm_r.x,
            confirm_r.y,
            confirm_r.w,
            confirm_r.h,
            6,
            confirm_bg,
        );
        let confirm_label = bitmap_tr("perm.btn.confirm_restart");
        draw_text(
            px,
            w,
            h,
            confirm_r.x + 14,
            confirm_r.y + 10,
            &confirm_label,
            1,
            0xFFFF_FFFF,
            confirm_r.w - 20,
        );
    }

    fn render_permissions_checklist(&self, px: &mut [u32], w: usize, h: usize, csd: bool) {
        let top = self.header_bottom(csd);
        let content_bottom = self.content_bottom();

        // 1. Section title + live status pill.
        let title = bitmap_tr("perm.checklist_title");
        draw_text(
            px,
            w,
            h,
            PAD_X,
            top + 11,
            &title,
            2,
            0xFFF1_F5F9,
            (self.width - PAD_X * 2 - 200).max(120),
        );
        let missing_count = self
            .permissions
            .as_ref()
            .map_or(CHECKLIST_PERMISSIONS.len(), |p| p.missing_permissions().len());
        let (pill_bg, pill_fg, pill_text) = if missing_count == 0 {
            (0xFF14_3326, 0xFF34_D399, bitmap_tr("perm.all_granted"))
        } else {
            let count_s = missing_count.to_string();
            (
                0xFF3B_2314,
                0xFFFB_BF24,
                bitmap_tr_fmt("perm.checklist_missing_count", &[("count", &count_s)]),
            )
        };
        let pill_w = ((pill_text.chars().count() as i32) * 6 + 18).clamp(96, 220);
        let pill_x = (self.width - PAD_X - pill_w).max(PAD_X);
        fill_rounded_rect(px, w, h, pill_x, top + 8, pill_w, 20, 6, pill_bg);
        draw_text(
            px,
            w,
            h,
            pill_x + 9,
            top + 14,
            &pill_text,
            1,
            pill_fg,
            pill_w - 14,
        );

        // 2. Live checklist rows for all 5 macOS permissions.
        let granted_label = bitmap_tr("perm.badge.granted");
        let missing_label = bitmap_tr("perm.badge.missing");
        let open_btn_label = bitmap_tr("perm.btn.open_settings");
        for (idx, (perm, row, btn_rect)) in self.checklist_row_rects(csd).into_iter().enumerate() {
            if row.y + row.h < top || row.y >= content_bottom {
                continue;
            }
            let card_bg = if idx % 2 == 0 {
                0xFF21_2630
            } else {
                0xFF1D_222B
            };
            fill_rounded_rect_clipped(
                px,
                w,
                h,
                row.x,
                row.y,
                row.w,
                row.h,
                6,
                card_bg,
                top,
                content_bottom,
            );
            let state = permission_state_for(self.permissions.as_ref(), perm);
            let is_granted = state.is_granted();
            let stripe_color = if is_granted { 0xFF10_B981 } else { 0xFFF5_9E0B };
            fill_rounded_rect_clipped(
                px,
                w,
                h,
                row.x,
                row.y + 4,
                4,
                row.h - 8,
                2,
                stripe_color,
                top,
                content_bottom,
            );

            // Status badge sits directly to the left of [Open Settings].
            let badge_w = 96;
            let badge_h = 22;
            let badge_x = btn_rect.x - badge_w - 10;
            let badge_y = row.y + (row.h - badge_h) / 2;
            let (badge_bg, badge_fg, badge_text) = if is_granted {
                (0xFF14_3326, 0xFF34_D399, granted_label.as_str())
            } else {
                (0xFF3F_1D1D, 0xFFFB_BF24, missing_label.as_str())
            };
            fill_rounded_rect_clipped(
                px,
                w,
                h,
                badge_x,
                badge_y,
                badge_w,
                badge_h,
                5,
                badge_bg,
                top,
                content_bottom,
            );
            draw_text_clipped(
                px,
                w,
                h,
                badge_x + 8,
                badge_y + 7,
                badge_text,
                1,
                badge_fg,
                badge_w - 12,
                top,
                content_bottom,
            );

            // Permission title & concise description on the left.
            let text_x = row.x + 14;
            let text_max_w = (badge_x - text_x - 10).max(40);
            let name = permission_display_name(perm);
            let desc = permission_banner_description(perm);
            draw_text_clipped(
                px,
                w,
                h,
                text_x,
                row.y + 8,
                &name,
                1,
                0xFFF8_FAFC,
                text_max_w,
                top,
                content_bottom,
            );
            draw_text_clipped(
                px,
                w,
                h,
                text_x,
                row.y + 24,
                &desc,
                1,
                0xFF94_A3B8,
                text_max_w,
                top,
                content_bottom,
            );

            // Per-permission [Open Settings] button.
            let is_h = self.hovered_perm_btn.as_deref() == Some(perm);
            let btn_bg = if is_h { 0xFF3B_82F6 } else { 0xFF25_63EB };
            fill_rounded_rect_clipped(
                px,
                w,
                h,
                btn_rect.x,
                btn_rect.y,
                btn_rect.w,
                btn_rect.h,
                5,
                btn_bg,
                top,
                content_bottom,
            );
            draw_text_clipped(
                px,
                w,
                h,
                btn_rect.x + 10,
                btn_rect.y + 9,
                &open_btn_label,
                1,
                0xFFFF_FFFF,
                btn_rect.w - 14,
                top,
                content_bottom,
            );
        }

        // 3. Hardware Helper restart hint banner + [Restart Hardware Helper] button.
        let card = self.restart_helper_card_rect(csd);
        if card.y < content_bottom {
            fill_rounded_rect_clipped(
                px,
                w,
                h,
                card.x,
                card.y,
                card.w,
                card.h,
                8,
                0xFF20_2634,
                top,
                content_bottom,
            );
            fill_rounded_rect_clipped(
                px,
                w,
                h,
                card.x,
                card.y + 6,
                4,
                card.h - 12,
                2,
                0xFF3B_82F6,
                top,
                content_bottom,
            );
            let hint_text = format!("[i] {}", bitmap_tr("perm.restart_hint"));
            let hint_max_chars = ((card.w - 24) / 6).max(24) as usize;
            let hint_lines = wrap_bitmap_text(&hint_text, hint_max_chars);
            for (li, line) in hint_lines.iter().take(2).enumerate() {
                draw_text_clipped(
                    px,
                    w,
                    h,
                    card.x + 14,
                    card.y + 10 + (li as i32) * 13,
                    line,
                    1,
                    0xFFCB_D5E1,
                    card.w - 24,
                    top,
                    content_bottom,
                );
            }

            let btn = self.restart_helper_button_rect(csd);
            let is_restarting = matches!(self.restart_state, HelperRestartState::Restarting);
            let btn_bg = if is_restarting {
                0xFF33_4155
            } else if self.hovered_restart_btn {
                0xFFD9_7706
            } else {
                0xFFB4_5309
            };
            let btn_fg = if is_restarting {
                0xFF94_A3B8
            } else {
                0xFFFF_FFFF
            };
            fill_rounded_rect_clipped(
                px,
                w,
                h,
                btn.x,
                btn.y,
                btn.w,
                btn.h,
                6,
                btn_bg,
                top,
                content_bottom,
            );
            let restart_btn_text = if is_restarting {
                bitmap_tr("perm.restarting_status")
            } else {
                format!("[!] {}", bitmap_tr("perm.btn.restart_helper"))
            };
            draw_text_clipped(
                px,
                w,
                h,
                btn.x + 10,
                btn.y + 10,
                &restart_btn_text,
                1,
                btn_fg,
                btn.w - 16,
                top,
                content_bottom,
            );

            // Live restart status message on bottom-left of the restart card.
            let status_max_w = (btn.x - (card.x + 14) - 10).max(40);
            match &self.restart_state {
                HelperRestartState::Idle => {}
                HelperRestartState::Restarting => {
                    let s = bitmap_tr("perm.restarting_status");
                    draw_text_clipped(
                        px,
                        w,
                        h,
                        card.x + 14,
                        btn.y + 10,
                        &s,
                        1,
                        0xFF93_C5FD,
                        status_max_w,
                        top,
                        content_bottom,
                    );
                }
                HelperRestartState::Reconnected => {
                    let s = bitmap_tr("perm.restarted_status");
                    draw_text_clipped(
                        px,
                        w,
                        h,
                        card.x + 14,
                        btn.y + 10,
                        &s,
                        1,
                        0xFF34_D399,
                        status_max_w,
                        top,
                        content_bottom,
                    );
                }
                HelperRestartState::Failed(err) => {
                    let prefix = bitmap_tr("perm.restart_failed_status");
                    let msg = if err.is_empty() {
                        prefix
                    } else {
                        format!("{prefix}: {err}")
                    };
                    draw_text_clipped(
                        px,
                        w,
                        h,
                        card.x + 14,
                        btn.y + 10,
                        &msg,
                        1,
                        0xFFF8_7171,
                        status_max_w,
                        top,
                        content_bottom,
                    );
                }
            }
        }

        // 4. Permissions footer bar.
        let fy = content_bottom;
        fill_rect(px, w, h, 0, fy, self.width, self.height - fy, 0xFF13_161C);
        fill_rect(px, w, h, 0, fy, self.width, 1, 0xFF2E_3442);
        let helper_path = self
            .permissions
            .as_ref()
            .map(|p| p.helper_app_path.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("WaycomposeHardwareHelper.app");
        draw_text(
            px,
            w,
            h,
            PAD_X,
            fy + 11,
            helper_path,
            1,
            0xFF93_C5FD,
            self.width - PAD_X * 2,
        );
        let auto_refresh = bitmap_tr("manager.auto_refresh");
        draw_text(
            px,
            w,
            h,
            PAD_X,
            fy + 29,
            &auto_refresh,
            1,
            0xFF94_A3B8,
            self.width - PAD_X * 2,
        );

        // 5. Inline restart confirmation dialog overlay (when opened via [Restart Hardware Helper]).
        if self.confirm_restart_open {
            self.render_restart_confirm_dialog(px, w, h, csd, top);
        }
    }
}

fn argb_u32_to_le_bytes(px: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(px.len() * 4);
    for pixel in px {
        out.extend_from_slice(&pixel.to_le_bytes());
    }
    out
}

// ------------------------------------------------ Icon loader & PNG codec ---

fn default_icon_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    if let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME")
        && !xdg_data.is_empty()
    {
        let base = PathBuf::from(xdg_data).join("icons/hicolor");
        for sz in ["64x64", "48x48", "32x32", "128x128"] {
            dirs.push(base.join(sz).join("apps"));
        }
    }
    if let Some(ref h) = home {
        let base = h.join(".local/share/icons/hicolor");
        for sz in ["64x64", "48x48", "32x32", "128x128"] {
            dirs.push(base.join(sz).join("apps"));
        }
        dirs.push(h.join(".cache/waycompose/icons"));
    }
    dirs
}

fn load_synced_png_icon(dirs: &[PathBuf], bundle_id: &str) -> Option<Vec<u32>> {
    let trimmed = bundle_id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.contains("..")
    {
        return None;
    }
    let sanitized = crate::geometry::sanitize_bundle_id(trimmed);
    let lower = sanitized.to_ascii_lowercase();
    let candidates = [
        format!("{sanitized}.png"),
        format!("{lower}.png"),
        format!("macos-{sanitized}.png"),
        format!("macos-{lower}.png"),
    ];
    for dir in dirs {
        for name in &candidates {
            let path = dir.join(name);
            if path.is_file()
                && let Some(argb) = decode_png_to_argb_tile(&path, ICON_SZ)
            {
                return Some(argb);
            }
        }
    }
    None
}

/// Render a deterministic color-coded 32x32 rounded monogram tile when no PNG
/// icon is synced on disk.
pub fn render_monogram_tile(app_name: &str, bundle_id: &str) -> Vec<u32> {
    let palette: &[u32] = &[
        0xFF25_63EB,
        0xFF0D_9488,
        0xFF7C_3AED,
        0xFFDB_2777,
        0xFFD9_7706,
        0xFF05_9669,
        0xFF4F_46E5,
    ];
    let mut hash: u64 = 5381;
    for b in bundle_id.bytes().chain(app_name.bytes()) {
        hash = hash.wrapping_mul(33).wrapping_add(u64::from(b));
    }
    let bg = palette[(hash as usize) % palette.len()];

    let mut tile = vec![0x0000_0000u32; ICON_SZ * ICON_SZ];
    fill_rounded_rect(
        &mut tile,
        ICON_SZ,
        ICON_SZ,
        0,
        0,
        ICON_SZ as i32,
        ICON_SZ as i32,
        7,
        bg,
    );
    let ch = app_name
        .chars()
        .find(|c| c.is_ascii_alphanumeric())
        .or_else(|| bundle_id.chars().find(|c| c.is_ascii_alphanumeric()))
        .unwrap_or('A')
        .to_ascii_uppercase();
    let s = ch.to_string();
    draw_text(&mut tile, ICON_SZ, ICON_SZ, 11, 9, &s, 2, 0xFFFF_FFFF, 16);
    tile
}

/// Minimal pure-Rust PNG loader for synced app icons (supports 8-bit RGB, RGBA,
/// Grayscale, Grayscale+Alpha, and Palette PNGs with zlib/DEFLATE decompression).
pub fn decode_png_to_argb_tile(path: &Path, target_sz: usize) -> Option<Vec<u32>> {
    let data = std::fs::read(path).ok()?;
    decode_png_bytes_to_argb_tile(&data, target_sz)
}

pub fn decode_png_bytes_to_argb_tile(data: &[u8], target_sz: usize) -> Option<Vec<u32>> {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if target_sz == 0 || target_sz > 4096 || data.len() < 33 || &data[..8] != SIG {
        return None;
    }
    let mut pos = 8usize;
    let mut width = 0usize;
    let mut height = 0usize;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();

    while pos + 12 <= data.len() {
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        let kind = &data[pos + 4..pos + 8];
        let body_start = pos + 8;
        let body_end = body_start.checked_add(len)?;
        let next_pos = body_end.checked_add(4)?;
        if next_pos > data.len() {
            return None;
        }
        let body = &data[body_start..body_end];
        match kind {
            b"IHDR" if body.len() >= 13 => {
                width = u32::from_be_bytes(body[0..4].try_into().ok()?) as usize;
                height = u32::from_be_bytes(body[4..8].try_into().ok()?) as usize;
                bit_depth = body[8];
                color_type = body[9];
                interlace = body[12];
            }
            b"PLTE" => {
                for rgb in body.chunks_exact(3) {
                    palette.push([rgb[0], rgb[1], rgb[2]]);
                }
            }
            b"tRNS" => {
                trns.extend_from_slice(body);
            }
            b"IDAT" => {
                idat.extend_from_slice(body);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = next_pos;
    }

    if width == 0
        || height == 0
        || width > 1024
        || height > 1024
        || bit_depth != 8
        || interlace != 0
        || idat.is_empty()
    {
        return None;
    }
    let bpp: usize = match color_type {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => return None,
    };

    let inflated = inflate_zlib(&idat)?;
    let row_bytes = width.checked_mul(bpp)?;
    let stride = row_bytes + 1;
    if inflated.len() < stride.checked_mul(height)? {
        return None;
    }

    let mut raw = vec![0u8; row_bytes * height];
    for y in 0..height {
        let filter = inflated[y * stride];
        let src_row = &inflated[y * stride + 1..y * stride + stride];
        let dst_start = y * row_bytes;
        for i in 0..row_bytes {
            let a = if i >= bpp { raw[dst_start + i - bpp] } else { 0 };
            let b = if y > 0 { raw[dst_start - row_bytes + i] } else { 0 };
            let c = if y > 0 && i >= bpp {
                raw[dst_start - row_bytes + i - bpp]
            } else {
                0
            };
            let recon = match filter {
                0 => src_row[i],
                1 => src_row[i].wrapping_add(a),
                2 => src_row[i].wrapping_add(b),
                3 => src_row[i].wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => src_row[i].wrapping_add(paeth_predictor(a, b, c)),
                _ => return None,
            };
            raw[dst_start + i] = recon;
        }
    }

    let mut src_argb = vec![0u32; width * height];
    for y in 0..height {
        for x in 0..width {
            let off = y * row_bytes + x * bpp;
            let (r, g, b, a) = match color_type {
                0 => {
                    let v = raw[off];
                    (v, v, v, 0xFF)
                }
                2 => (raw[off], raw[off + 1], raw[off + 2], 0xFF),
                3 => {
                    let idx = raw[off] as usize;
                    let rgb = *palette.get(idx)?;
                    let alpha = trns.get(idx).copied().unwrap_or(0xFF);
                    (rgb[0], rgb[1], rgb[2], alpha)
                }
                4 => {
                    let v = raw[off];
                    (v, v, v, raw[off + 1])
                }
                6 => (raw[off], raw[off + 1], raw[off + 2], raw[off + 3]),
                _ => return None,
            };
            src_argb[y * width + x] =
                (u32::from(a) << 24) | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b);
        }
    }

    // Nearest/box resize into `target_sz x target_sz`.
    let mut out = vec![0u32; target_sz * target_sz];
    for dy in 0..target_sz {
        let sy = (dy * height) / target_sz;
        for dx in 0..target_sz {
            let sx = (dx * width) / target_sz;
            out[dy * target_sz + dx] = src_argb[sy * width + sx];
        }
    }
    Some(out)
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a = i32::from(a);
    let b = i32::from(b);
    let c = i32::from(c);
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

/// Minimal RFC 1950 zlib + RFC 1951 DEFLATE decompressor (stored, fixed, and
/// dynamic Huffman blocks) with bounded output size for icon safety.
fn inflate_zlib(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 6 {
        return None;
    }
    let cmf = data[0];
    let flg = data[1];
    if (cmf & 0x0F) != 8 || !((u16::from(cmf) * 256 + u16::from(flg)).is_multiple_of(31)) {
        return None;
    }
    let mut start = 2usize;
    if (flg & 0x20) != 0 {
        start += 4;
    }
    if start >= data.len() {
        return None;
    }
    inflate_deflate(&data[start..])
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_cnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn read_bits(&mut self, n: u8) -> Option<u32> {
        while self.bit_cnt < n {
            let b = *self.data.get(self.byte_pos)?;
            self.byte_pos += 1;
            self.bit_buf |= u32::from(b) << self.bit_cnt;
            self.bit_cnt += 8;
        }
        let val = self.bit_buf & ((1u32 << n) - 1);
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Some(val)
    }

    fn align_byte(&mut self) {
        self.bit_buf = 0;
        self.bit_cnt = 0;
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        let lo = *self.data.get(self.byte_pos)?;
        let hi = *self.data.get(self.byte_pos.checked_add(1)?)?;
        self.byte_pos = self.byte_pos.checked_add(2)?;
        Some(u16::from_le_bytes([lo, hi]))
    }
}

struct HuffTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len as usize >= 16 {
                return None;
            }
            if len > 0 {
                counts[len as usize] = counts[len as usize].checked_add(1)?;
            }
        }
        // Reject over-subscribed Huffman trees (RFC 1951 Kraft inequality).
        let mut left: i32 = 1;
        for bits in 1..16 {
            left = left.checked_shl(1)?.checked_sub(i32::from(counts[bits]))?;
            if left < 0 {
                return None;
            }
        }
        let mut offsets = [0usize; 16];
        let mut total = 0usize;
        for bits in 1..16 {
            offsets[bits] = total;
            total += counts[bits] as usize;
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize];
                if idx >= symbols.len() {
                    return None;
                }
                symbols[idx] = sym as u16;
                offsets[len as usize] += 1;
            }
        }
        Some(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Option<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for len in 1..16 {
            code |= br.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let rel = usize::try_from(code.checked_sub(first)?).ok()?;
                return self.symbols.get(index.checked_add(rel)?).copied();
            }
            index = index.checked_add(count as usize)?;
            first = first.checked_add(count)?.checked_shl(1)?;
            code = code.checked_shl(1)?;
        }
        None
    }
}

fn inflate_deflate(data: &[u8]) -> Option<Vec<u8>> {
    const MAX_OUT: usize = 8 * 1024 * 1024;
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let mut br = BitReader::new(data);
    let mut out = Vec::new();

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_u16_le()? as usize;
                let nlen = br.read_u16_le()?;
                if (len as u16) != !nlen {
                    return None;
                }
                let end = br.byte_pos.checked_add(len)?;
                if end > br.data.len() || out.len() + len > MAX_OUT {
                    return None;
                }
                out.extend_from_slice(&br.data[br.byte_pos..end]);
                br.byte_pos = end;
            }
            1 | 2 => {
                let (lit_table, dist_table) = if btype == 1 {
                    let mut lit_lens = [0u8; 288];
                    for v in &mut lit_lens[0..144] {
                        *v = 8;
                    }
                    for v in &mut lit_lens[144..256] {
                        *v = 9;
                    }
                    for v in &mut lit_lens[256..280] {
                        *v = 7;
                    }
                    for v in &mut lit_lens[280..288] {
                        *v = 8;
                    }
                    let dist_lens = [5u8; 32];
                    (
                        HuffTable::from_lengths(&lit_lens)?,
                        HuffTable::from_lengths(&dist_lens)?,
                    )
                } else {
                    let hlit = br.read_bits(5)? as usize + 257;
                    let hdist = br.read_bits(5)? as usize + 1;
                    let hclen = br.read_bits(4)? as usize + 4;
                    let mut cl_lens = [0u8; 19];
                    for i in 0..hclen {
                        cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
                    }
                    let cl_table = HuffTable::from_lengths(&cl_lens)?;
                    let mut all_lens = Vec::with_capacity(hlit + hdist);
                    while all_lens.len() < hlit + hdist {
                        let sym = cl_table.decode(&mut br)?;
                        match sym {
                            0..=15 => all_lens.push(sym as u8),
                            16 => {
                                let prev = *all_lens.last()?;
                                let rep = br.read_bits(2)? as usize + 3;
                                all_lens.extend(std::iter::repeat_n(prev, rep));
                            }
                            17 => {
                                let rep = br.read_bits(3)? as usize + 3;
                                all_lens.extend(std::iter::repeat_n(0, rep));
                            }
                            18 => {
                                let rep = br.read_bits(7)? as usize + 11;
                                all_lens.extend(std::iter::repeat_n(0, rep));
                            }
                            _ => return None,
                        }
                    }
                    if all_lens.len() != hlit + hdist {
                        return None;
                    }
                    (
                        HuffTable::from_lengths(&all_lens[..hlit])?,
                        HuffTable::from_lengths(&all_lens[hlit..])?,
                    )
                };

                loop {
                    let sym = lit_table.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= MAX_OUT {
                            return None;
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let li = (sym - 257) as usize;
                        if li >= LEN_BASE.len() {
                            return None;
                        }
                        let length = usize::from(LEN_BASE[li])
                            + br.read_bits(LEN_EXTRA[li])? as usize;
                        let di = dist_table.decode(&mut br)? as usize;
                        if di >= DIST_BASE.len() {
                            return None;
                        }
                        let dist = usize::from(DIST_BASE[di])
                            + br.read_bits(DIST_EXTRA[di])? as usize;
                        if dist == 0 || dist > out.len() || out.len() + length > MAX_OUT {
                            return None;
                        }
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return None,
        }
        if bfinal != 0 {
            break;
        }
    }
    Some(out)
}

// -------------------------------------- Pixel-clean drawing primitives ---

fn set_px(px: &mut [u32], w: usize, h: usize, x: i32, y: i32, argb: u32) {
    if x >= 0 && y >= 0 && (x as usize) < w && (y as usize) < h {
        px[(y as usize) * w + (x as usize)] = argb;
    }
}

fn blend_px(px: &mut [u32], w: usize, h: usize, x: i32, y: i32, src: u32) {
    if x < 0 || y < 0 || (x as usize) >= w || (y as usize) >= h {
        return;
    }
    let sa = (src >> 24) & 0xFF;
    if sa == 0 {
        return;
    }
    let idx = (y as usize) * w + (x as usize);
    if sa == 255 {
        px[idx] = src;
        return;
    }
    let dst = px[idx];
    let inv = 255 - sa;
    let r = (((src >> 16) & 0xFF) * sa + ((dst >> 16) & 0xFF) * inv) / 255;
    let g = (((src >> 8) & 0xFF) * sa + ((dst >> 8) & 0xFF) * inv) / 255;
    let b = ((src & 0xFF) * sa + (dst & 0xFF) * inv) / 255;
    px[idx] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
}

fn darken_argb(c: u32) -> u32 {
    let r = ((c >> 16) & 0xFF) * 45 / 100;
    let g = ((c >> 8) & 0xFF) * 45 / 100;
    let b = (c & 0xFF) * 45 / 100;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

#[allow(clippy::too_many_arguments)]
fn fill_rect(px: &mut [u32], w: usize, h: usize, x: i32, y: i32, rw: i32, rh: i32, color: u32) {
    let x0 = x.max(0);
    let y0 = y.max(0);
    let x1 = x.saturating_add(rw).min(w as i32);
    let y1 = y.saturating_add(rh).min(h as i32);
    for yy in y0..y1 {
        let row = (yy as usize) * w;
        for xx in x0..x1 {
            px[row + xx as usize] = color;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn fill_rounded_rect(
    px: &mut [u32],
    w: usize,
    h: usize,
    x: i32,
    y: i32,
    rw: i32,
    rh: i32,
    radius: i32,
    color: u32,
) {
    fill_rounded_rect_clipped(px, w, h, x, y, rw, rh, radius, color, 0, h as i32);
}

#[allow(clippy::too_many_arguments)]
fn fill_rounded_rect_clipped(
    px: &mut [u32],
    w: usize,
    h: usize,
    x: i32,
    y: i32,
    rw: i32,
    rh: i32,
    radius: i32,
    color: u32,
    clip_top: i32,
    clip_bottom: i32,
) {
    if rw <= 0 || rh <= 0 {
        return;
    }
    let r = radius.min(rw / 2).min(rh / 2).max(0);
    let r2 = r * r;
    let x0 = x.max(0);
    let x1 = x.saturating_add(rw).min(w as i32);
    let y0 = y.max(clip_top).max(0);
    let y1 = y.saturating_add(rh).min(clip_bottom).min(h as i32);
    for yy in y0..y1 {
        let ly = yy - y;
        for xx in x0..x1 {
            let lx = xx - x;
            let inside = if lx < r && ly < r {
                let dx = r - lx - 1;
                let dy = r - ly - 1;
                dx * dx + dy * dy <= r2
            } else if lx >= rw - r && ly < r {
                let dx = lx - (rw - r);
                let dy = r - ly - 1;
                dx * dx + dy * dy <= r2
            } else if lx < r && ly >= rh - r {
                let dx = r - lx - 1;
                let dy = ly - (rh - r);
                dx * dx + dy * dy <= r2
            } else if lx >= rw - r && ly >= rh - r {
                let dx = lx - (rw - r);
                let dy = ly - (rh - r);
                dx * dx + dy * dy <= r2
            } else {
                true
            };
            if inside {
                set_px(px, w, h, xx, yy, color);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn blit_argb_clipped(
    px: &mut [u32],
    w: usize,
    h: usize,
    dx: i32,
    dy: i32,
    sw: usize,
    sh: usize,
    src: &[u32],
    clip_top: i32,
    clip_bottom: i32,
) {
    if src.len() < sw * sh {
        return;
    }
    for sy in 0..sh {
        let ty = dy + sy as i32;
        if ty < clip_top || ty >= clip_bottom {
            continue;
        }
        for sx in 0..sw {
            blend_px(px, w, h, dx + sx as i32, ty, src[sy * sw + sx]);
        }
    }
}

fn wrap_bitmap_text(text: &str, max_chars: usize) -> Vec<String> {
    let limit = max_chars.max(1);
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut current_len = 0usize;
    for word in text.split_whitespace() {
        let word_len = word.chars().count();
        if current.is_empty() {
            current.push_str(word);
            current_len = word_len;
        } else if current_len + 1 + word_len <= limit {
            current.push(' ');
            current.push_str(word);
            current_len += 1 + word_len;
        } else {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
            current_len = word_len;
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

#[allow(clippy::too_many_arguments)]
fn draw_text(
    px: &mut [u32],
    w: usize,
    h: usize,
    x: i32,
    y: i32,
    text: &str,
    scale: i32,
    color: u32,
    max_width: i32,
) {
    draw_text_clipped(px, w, h, x, y, text, scale, color, max_width, 0, h as i32);
}

#[allow(clippy::too_many_arguments)]
fn draw_text_clipped(
    px: &mut [u32],
    w: usize,
    h: usize,
    x: i32,
    y: i32,
    text: &str,
    scale: i32,
    color: u32,
    max_width: i32,
    clip_top: i32,
    clip_bottom: i32,
) {
    let scale = scale.max(1);
    let adv = 6 * scale;
    let max_chars = (max_width / adv).max(0) as usize;
    if max_chars == 0 {
        return;
    }
    let mut idx = 0usize;
    for raw_ch in text.chars() {
        let mut draw_glyph = |ch: char, col: usize| {
            let rows = glyph_5x7_full(ch);
            let gx = x + (col as i32) * adv;
            for (ry, bits) in rows.iter().enumerate() {
                for rx in 0..5 {
                    if (bits & (1 << (4 - rx))) != 0 {
                        for sy in 0..scale {
                            let py = y + (ry as i32) * scale + sy;
                            if py < clip_top || py >= clip_bottom {
                                continue;
                            }
                            for sx in 0..scale {
                                set_px(px, w, h, gx + rx * scale + sx, py, color);
                            }
                        }
                    }
                }
            }
        };
        if raw_ch.is_ascii() {
            if idx >= max_chars {
                break;
            }
            draw_glyph(raw_ch, idx);
            idx += 1;
        } else if let Some(folded) = fold_latin_char(raw_ch) {
            for fc in folded.chars() {
                if idx >= max_chars {
                    break;
                }
                draw_glyph(fc, idx);
                idx += 1;
            }
        } else {
            if idx >= max_chars {
                break;
            }
            draw_glyph(raw_ch, idx);
            idx += 1;
        }
    }
}

/// Crisp 5x7 printable ASCII bitmap font (with distinct lowercase + uppercase
/// + digits + UI punctuation) for zero-dependency Wayland UI rendering.
fn glyph_5x7_full(ch: char) -> [u8; 7] {
    match ch {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0E],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        'a' => [0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F],
        'b' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E],
        'c' => [0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E],
        'd' => [0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F],
        'e' => [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E],
        'f' => [0x06, 0x08, 0x1E, 0x08, 0x08, 0x08, 0x08],
        'g' => [0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x0E],
        'h' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'i' => [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E],
        'j' => [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C],
        'k' => [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12],
        'l' => [0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'm' => [0x00, 0x00, 0x1A, 0x15, 0x15, 0x15, 0x15],
        'n' => [0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'o' => [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E],
        'p' => [0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10],
        'q' => [0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x01],
        'r' => [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10],
        's' => [0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E],
        't' => [0x08, 0x08, 0x1E, 0x08, 0x08, 0x09, 0x06],
        'u' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D],
        'v' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'w' => [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A],
        'x' => [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11],
        'y' => [0x00, 0x00, 0x11, 0x11, 0x0F, 0x01, 0x0E],
        'z' => [0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x01, 0x0E],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        '>' => [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08],
        '%' => [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03],
        '*' => [0x00, 0x15, 0x0E, 0x1F, 0x0E, 0x15, 0x00],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '\'' => [0x04, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00],
        '^' => [0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00],
        ' ' => [0x00; 7],
        _ => [0x00, 0x0E, 0x01, 0x06, 0x04, 0x00, 0x04],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_lifecycle::AppClosePolicy;
    use crate::dbus_bridge::Endian;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_policy_store(tag: &str) -> AppClosePolicyStore {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "wc-apps-mgr-policy-{}-{}-{n}.json",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_file(&path);
        AppClosePolicyStore::load(path)
    }

    fn sample_apps() -> Vec<RunningAppInfo> {
        vec![
            RunningAppInfo {
                pid: 4100,
                bundle_id: "com.apple.Safari".to_string(),
                name: "Safari".to_string(),
                bundle_path: Some("/Applications/Safari.app".to_string()),
                active: true,
                hidden: false,
                window_count: 2,
                phys_footprint_bytes: 245 * 1024 * 1024,
                resident_bytes: 312 * 1024 * 1024,
                compressed_swap_bytes: 24 * 1024 * 1024,
                cpu_time_ns: 2_000_000_000,
            },
            RunningAppInfo {
                pid: 4200,
                bundle_id: "com.apple.Notes".to_string(),
                name: "Notes".to_string(),
                bundle_path: Some("/System/Applications/Notes.app".to_string()),
                active: false,
                hidden: true,
                window_count: 0,
                phys_footprint_bytes: 96 * 1024 * 1024,
                resident_bytes: 110 * 1024 * 1024,
                compressed_swap_bytes: 4 * 1024 * 1024,
                cpu_time_ns: 500_000_000,
            },
        ]
    }

    #[test]
    fn sni_properties_and_tray_menu_generation() {
        let mut store = temp_policy_store("sni");
        store
            .set("com.apple.Notes", AppClosePolicy::KeepInBackground)
            .unwrap();
        let apps = sample_apps();

        // Check SNI Activate toggles manager.
        let mut act_body = DbusWriter::new_le();
        act_body.put_i32(100);
        act_body.put_i32(20);
        let act_msg = DbusMessage::method_call(
            1,
            "org.waycompose.MacWindowBridge",
            SNI_OBJECT_PATH,
            SNI_IFACE,
            "Activate",
            Some("ii"),
            act_body.into_bytes(),
        );
        let (reply, action) = dispatch_sni_dbus_call(&act_msg, apps.len(), false);
        assert!(matches!(reply, MenuDbusReply::Return { .. }));
        assert_eq!(action, Some(SniAction::ToggleManager));

        // Check SNI Menu property returns /StatusNotifierMenu.
        let mut prop_body = DbusWriter::new_le();
        prop_body.put_string(SNI_IFACE);
        prop_body.put_string("Menu");
        let prop_msg = DbusMessage::method_call(
            2,
            "org.waycompose.MacWindowBridge",
            SNI_OBJECT_PATH,
            DBUS_PROPERTIES_IFACE,
            "Get",
            Some("ss"),
            prop_body.into_bytes(),
        );
        let (reply, _) = dispatch_sni_dbus_call(&prop_msg, apps.len(), false);
        let MenuDbusReply::Return { body, .. } = reply else {
            panic!("expected Menu property return");
        };
        let mut r = DbusReader::new(&body, Endian::Little);
        assert_eq!(r.get_signature().unwrap(), "o");
        assert_eq!(r.get_string().unwrap(), STATUS_NOTIFIER_MENU_PATH);

        // Check tray menu lists Open Manager + both apps with RAM + sub-actions.
        let (menu_nodes, action_map) = build_tray_menu(&apps, &store, None);
        assert_eq!(menu_nodes.len(), 4); // Open Manager, sep, Safari, Notes
        assert!(menu_nodes[2].label.contains("Safari"));
        assert!(menu_nodes[2].label.contains("245 MiB"));
        assert!(menu_nodes[3].label.contains("Notes"));
        assert!(menu_nodes[3].label.contains(i18n::tr("manager.win.background")));
        assert!(action_map.values().any(|a| *a == TrayMenuAction::OpenManager));
        assert!(action_map
            .values()
            .any(|a| *a == TrayMenuAction::OpenAppMenu { pid: 4100 }));
        assert!(action_map.values().any(|a| {
            *a == TrayMenuAction::QuitApp {
                pid: 4200,
                force: true,
            }
        }));

        let _ = std::fs::remove_file(store.path());
    }

    #[test]
    fn manager_ui_hit_testing_hover_stats_and_inline_menu_popup() {
        let store = temp_policy_store("ui");
        let mut ui = AppsManagerUi::with_icon_dirs(Vec::new());
        let t0 = Instant::now();
        assert!(!ui.needs_refresh(t0), "closed manager must do 0 Hz idle work");

        ui.open();
        assert!(ui.needs_refresh(t0));
        let mut apps = sample_apps();
        ui.update_apps(apps.clone(), t0);
        assert!(!ui.needs_refresh(t0 + Duration::from_millis(500)));
        assert!(ui.needs_refresh(t0 + Duration::from_secs(2)));

        // Advance CPU time by 500ms over 2s wall time -> ~25% CPU.
        apps[0].cpu_time_ns += 500_000_000;
        ui.update_apps(apps, t0 + Duration::from_secs(2));
        let (line1, line2) = format_hover_stats(&ui.apps()[0], ui.cpu_percent(4100));
        assert!(line1.contains("245 MiB"), "{line1}");
        assert!(line1.contains("312 MiB"), "{line1}");
        assert!(line1.contains("24 MiB"), "{line1}");
        assert!(line1.contains("25.0%"), "{line1}");
        assert!(line2.contains("4100"), "{line2}");
        assert!(line2.contains("com.apple.Safari"), "{line2}");
        assert!(line2.contains(&format_window_badge(2)), "{line2}");

        // Render full pixel buffer cleanly (both CSD and SSD).
        let buf_csd = ui.render_argb8888(&store, true);
        assert_eq!(
            buf_csd.len(),
            (MANAGER_DEFAULT_WIDTH * MANAGER_DEFAULT_HEIGHT * 4) as usize
        );

        // Hit-test row 0 buttons directly from layout geometry.
        let row0 = ui.row_rect(0, true);
        let buttons = ui.row_button_rects(row0);
        for (expected_btn, rect) in buttons {
            let cx = (rect.x + rect.w / 2) as f64;
            let cy = (rect.y + rect.h / 2) as f64;
            assert_eq!(
                ui.hit_test(cx, cy, true),
                ManagerHit::RowButton(0, expected_btn)
            );
            assert!(ui.on_pointer_move(cx, cy, true));
            assert_eq!(ui.hovered_row(), Some(0));
            let (f1, _) = ui.hover_footer_lines();
            assert!(f1.contains("245 MiB"), "{f1}");
        }

        // Clicking [Menu] emits OpenAppMenu; opening inline popup and clicking leaf emits PressMenuItem.
        let menu_rect = buttons[0].1;
        let act = ui.on_click(
            (menu_rect.x + menu_rect.w / 2) as f64,
            (menu_rect.y + menu_rect.h / 2) as f64,
            true,
        );
        assert_eq!(
            act,
            Some(ManagerUiAction::OpenAppMenu {
                pid: 4100,
                app_name: "Safari".to_string(),
            })
        );

        ui.open_menu_popup(
            4100,
            "Safari".to_string(),
            vec![MenuNode {
                id: 1,
                path: vec![2],
                label: "File".to_string(),
                enabled: true,
                checked: false,
                is_separator: false,
                shortcut: None,
                children: vec![MenuNode {
                    id: 2,
                    path: vec![2, 0],
                    label: "New Window".to_string(),
                    enabled: true,
                    checked: false,
                    is_separator: false,
                    shortcut: Some("Cmd+N".to_string()),
                    children: Vec::new(),
                }],
            }],
        );
        let _popup_frame = ui.render_argb8888(&store, true);
        let pr = ui.popup_rect(true);
        let item_act = ui.on_click((pr.x + 40) as f64, (pr.y + 74) as f64, true);
        assert_eq!(
            item_act,
            Some(ManagerUiAction::PressMenuItem {
                pid: 4100,
                path: vec![2, 0],
            })
        );
        assert!(ui.menu_popup().is_none());

        let _ = std::fs::remove_file(store.path());
    }

    #[test]
    fn minimal_png_decoder_handles_stored_rgba_and_monogram_fallback() {
        // Construct a valid 1x1 RGBA PNG (red pixel) using uncompressed zlib stored block.
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let push_chunk = |out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]| {
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(body);
            out.extend_from_slice(&[0, 0, 0, 0]); // CRC ignored by lightweight decoder
        };
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes()); // w=1
        ihdr.extend_from_slice(&1u32.to_be_bytes()); // h=1
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
        push_chunk(&mut png, b"IHDR", &ihdr);
        // zlib header (0x78, 0x01) + final stored block (0x01, len=5, nlen=!5) + filter(0) + RGBA(255,0,0,255) + adler32
        let idat = [
            0x78, 0x01, 0x01, 0x05, 0x00, 0xFA, 0xFF, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0x00,
            0x00, 0x00,
        ];
        push_chunk(&mut png, b"IDAT", &idat);
        push_chunk(&mut png, b"IEND", &[]);

        let decoded = decode_png_bytes_to_argb_tile(&png, 4).unwrap();
        assert_eq!(decoded.len(), 16);
        assert!(decoded.iter().all(|&p| p == 0xFFFF_0000));

        let mono = render_monogram_tile("Safari", "com.apple.Safari");
        assert_eq!(mono.len(), ICON_SZ * ICON_SZ);
        assert!(mono.contains(&0xFFFF_FFFF));
    }

    #[test]
    fn permissions_banner_layout_hit_testing_and_sni_needs_attention() {
        use crate::macos_ax::TccPermissionState;

        let store = temp_policy_store("tcc-banner");
        let mut ui = AppsManagerUi::with_icon_dirs(Vec::new());
        let apps = sample_apps();
        ui.open();
        ui.update_apps(apps.clone(), Instant::now());

        let base_top = ui.content_top(true);
        let missing = TccPermissionsStatus {
            accessibility: TccPermissionState::Denied,
            screen_recording: TccPermissionState::Denied,
            location: TccPermissionState::NotDetermined,
            bluetooth: TccPermissionState::Granted,
            camera: TccPermissionState::NotDetermined,
            helper_app_path: "/Applications/WaycomposeHardwareHelper.app".to_string(),
        };
        ui.update_permissions(missing.clone());
        assert!(
            ui.content_top(true) > base_top + 100,
            "warning banner must push running app rows below banner"
        );

        // Render buffer cleanly with banner visible.
        let frame = ui.render_argb8888(&store, true);
        assert_eq!(
            frame.len(),
            (MANAGER_DEFAULT_WIDTH * MANAGER_DEFAULT_HEIGHT * 4) as usize
        );

        // Hit-test each missing permission button (Accessibility, Screen Recording, Location, Camera).
        let perm_btns = ui.permission_button_rects(true);
        assert_eq!(perm_btns.len(), 4);
        assert_eq!(perm_btns[0].0, "accessibility");
        assert_eq!(perm_btns[1].0, "screen_recording");
        assert_eq!(perm_btns[2].0, "location");
        assert_eq!(perm_btns[3].0, "camera");

        for (perm, rect, _) in &perm_btns {
            let cx = (rect.x + rect.w / 2) as f64;
            let cy = (rect.y + rect.h / 2) as f64;
            assert_eq!(
                ui.hit_test(cx, cy, true),
                ManagerHit::PermissionOpenSettings((*perm).to_string())
            );
            assert!(ui.on_pointer_move(cx, cy, true));
            assert_eq!(
                ui.on_click(cx, cy, true),
                Some(ManagerUiAction::OpenPermissionSettings {
                    permission: (*perm).to_string(),
                })
            );
        }

        // Once all permissions are Granted, warning banner collapses to compact green pill.
        ui.update_permissions(TccPermissionsStatus::all_granted());
        assert!(ui.permission_button_rects(true).is_empty());
        let _granted_frame = ui.render_argb8888(&store, true);

        // Verify StatusNotifierItem Status = "NeedsAttention" vs "Active".
        let mut status_body = DbusWriter::new_le();
        status_body.put_string(SNI_IFACE);
        status_body.put_string("Status");
        let status_msg = DbusMessage::method_call(
            10,
            "org.waycompose.MacWindowBridge",
            SNI_OBJECT_PATH,
            DBUS_PROPERTIES_IFACE,
            "Get",
            Some("ss"),
            status_body.into_bytes(),
        );
        let (reply_warn, _) = dispatch_sni_dbus_call(&status_msg, apps.len(), true);
        let MenuDbusReply::Return { body, .. } = reply_warn else {
            panic!("expected Status return");
        };
        let mut r = DbusReader::new(&body, Endian::Little);
        assert_eq!(r.get_signature().unwrap(), "s");
        assert_eq!(r.get_string().unwrap(), "NeedsAttention");

        let (reply_ok, _) = dispatch_sni_dbus_call(&status_msg, apps.len(), false);
        let MenuDbusReply::Return { body, .. } = reply_ok else {
            panic!("expected Status return");
        };
        let mut r2 = DbusReader::new(&body, Endian::Little);
        assert_eq!(r2.get_signature().unwrap(), "s");
        assert_eq!(r2.get_string().unwrap(), "Active");

        // Verify /StatusNotifierMenu top section has disabled header + per-permission Open items.
        let (menu_nodes, action_map) = build_tray_menu(&apps, &store, Some(&missing));
        assert_eq!(menu_nodes[0].label, i18n::tr("perm.missing_tray_header"));
        assert!(!menu_nodes[0].enabled);
        assert_eq!(
            menu_nodes[1].label,
            i18n::tr_fmt(
                "perm.open_settings_menu",
                &[("perm", i18n::tr("perm.name.accessibility"))]
            )
        );
        assert_eq!(
            menu_nodes[2].label,
            i18n::tr_fmt(
                "perm.open_settings_menu",
                &[("perm", i18n::tr("perm.name.screen_recording"))]
            )
        );
        assert_eq!(
            menu_nodes[3].label,
            i18n::tr_fmt(
                "perm.open_settings_menu",
                &[("perm", i18n::tr("perm.name.location"))]
            )
        );
        assert_eq!(
            menu_nodes[4].label,
            i18n::tr_fmt(
                "perm.open_settings_menu",
                &[("perm", i18n::tr("perm.name.camera"))]
            )
        );
        assert!(menu_nodes[5].is_separator);
        assert_eq!(menu_nodes[6].label, i18n::tr("tray.open_manager"));
        assert_eq!(
            action_map.get(&menu_nodes[1].id),
            Some(&TrayMenuAction::OpenPermissionSettings {
                permission: "accessibility".to_string(),
            })
        );
        assert_eq!(
            action_map.get(&menu_nodes[2].id),
            Some(&TrayMenuAction::OpenPermissionSettings {
                permission: "screen_recording".to_string(),
            })
        );
        assert_eq!(
            action_map.get(&menu_nodes[3].id),
            Some(&TrayMenuAction::OpenPermissionSettings {
                permission: "location".to_string(),
            })
        );
        assert_eq!(
            action_map.get(&menu_nodes[4].id),
            Some(&TrayMenuAction::OpenPermissionSettings {
                permission: "camera".to_string(),
            })
        );

        let _ = std::fs::remove_file(store.path());
    }

    #[test]
    fn task_manager_sortable_columns_and_no_refresh_button() {
        let mut store = temp_policy_store("sort-table");
        store
            .set("com.apple.Notes", AppClosePolicy::KeepInBackground)
            .unwrap();
        store
            .set("com.apple.Terminal", AppClosePolicy::QuitOnLastWindow)
            .unwrap();

        let mut ui = AppsManagerUi::with_icon_dirs(Vec::new());
        let t0 = Instant::now();
        ui.open();

        let mut apps = vec![
            RunningAppInfo {
                pid: 101,
                bundle_id: "com.apple.Safari".into(),
                name: "Safari".into(),
                bundle_path: None,
                active: true,
                hidden: false,
                window_count: 2,
                phys_footprint_bytes: 300 * 1024 * 1024,
                resident_bytes: 320 * 1024 * 1024,
                compressed_swap_bytes: 10 * 1024 * 1024,
                cpu_time_ns: 1_000_000_000,
            },
            RunningAppInfo {
                pid: 102,
                bundle_id: "com.apple.Notes".into(),
                name: "Notes".into(),
                bundle_path: None,
                active: false,
                hidden: true,
                window_count: 0,
                phys_footprint_bytes: 80 * 1024 * 1024,
                resident_bytes: 90 * 1024 * 1024,
                compressed_swap_bytes: 60 * 1024 * 1024,
                cpu_time_ns: 1_000_000_000,
            },
            RunningAppInfo {
                pid: 103,
                bundle_id: "com.apple.Terminal".into(),
                name: "Terminal".into(),
                bundle_path: None,
                active: false,
                hidden: false,
                window_count: 5,
                phys_footprint_bytes: 150 * 1024 * 1024,
                resident_bytes: 160 * 1024 * 1024,
                compressed_swap_bytes: 30 * 1024 * 1024,
                cpu_time_ns: 1_000_000_000,
            },
        ];
        ui.update_apps(apps.clone(), t0);
        // Advance CPU differently over 2s: Safari 10%, Notes 50%, Terminal 25%.
        apps[0].cpu_time_ns += 200_000_000;
        apps[1].cpu_time_ns += 1_000_000_000;
        apps[2].cpu_time_ns += 500_000_000;
        ui.update_apps(apps, t0 + Duration::from_secs(2));
        ui.sync_policies(&store);

        // Verify there is NO manual Refresh button in the top header area
        // (only the Extra Window Frame toggle chip is interactive there).
        let hdr_mid_y = (CSD_BAR_H + TOP_HEADER_H / 2) as f64;
        for x in (PAD_X..ui.width()).step_by(20) {
            let hit = ui.hit_test(x as f64, hdr_mid_y, true);
            assert!(
                matches!(hit, ManagerHit::None | ManagerHit::ToggleMacosDecorations),
                "top header must not contain a manual Refresh button at x={x}, got {hit:?}"
            );
        }

        // Default sort is RAM Desc: Safari (300), Terminal (150), Notes (80).
        assert_eq!(ui.sort_column(), SortColumn::Ram);
        assert_eq!(ui.sort_direction(), SortDirection::Desc);
        let names = |u: &AppsManagerUi| -> Vec<String> {
            u.apps().iter().map(|a| a.name.clone()).collect()
        };
        assert_eq!(names(&ui), vec!["Safari", "Terminal", "Notes"]);

        // Helper to click a column header by geometry.
        let click_col = |u: &mut AppsManagerUi, col: SortColumn| {
            let th_y = u.table_header_y(true);
            let cols = u.table_column_rects(th_y, TABLE_HEADER_H);
            let (_, rect) = cols.into_iter().find(|(c, _)| *c == col).unwrap();
            let cx = (rect.x + rect.w / 2) as f64;
            let cy = (rect.y + rect.h / 2) as f64;
            assert_eq!(u.hit_test(cx, cy, true), ManagerHit::ColumnHeader(col));
            let _ = u.on_pointer_move(cx, cy, true);
            assert_eq!(u.hovered_column, Some(col));
            assert_eq!(u.on_click(cx, cy, true), None);
        };

        // Click RAM again -> toggles to Asc: Notes (80), Terminal (150), Safari (300).
        click_col(&mut ui, SortColumn::Ram);
        assert_eq!(ui.sort_column(), SortColumn::Ram);
        assert_eq!(ui.sort_direction(), SortDirection::Asc);
        assert_eq!(names(&ui), vec!["Notes", "Terminal", "Safari"]);

        // Click Name -> defaults Asc (Notes, Safari, Terminal), then toggle Desc.
        click_col(&mut ui, SortColumn::Name);
        assert_eq!(ui.sort_column(), SortColumn::Name);
        assert_eq!(ui.sort_direction(), SortDirection::Asc);
        assert_eq!(names(&ui), vec!["Notes", "Safari", "Terminal"]);
        click_col(&mut ui, SortColumn::Name);
        assert_eq!(ui.sort_direction(), SortDirection::Desc);
        assert_eq!(names(&ui), vec!["Terminal", "Safari", "Notes"]);

        // Click Swap -> defaults Desc (Notes 60, Terminal 30, Safari 10), then toggle Asc.
        click_col(&mut ui, SortColumn::Swap);
        assert_eq!(ui.sort_column(), SortColumn::Swap);
        assert_eq!(ui.sort_direction(), SortDirection::Desc);
        assert_eq!(names(&ui), vec!["Notes", "Terminal", "Safari"]);
        click_col(&mut ui, SortColumn::Swap);
        assert_eq!(ui.sort_direction(), SortDirection::Asc);
        assert_eq!(names(&ui), vec!["Safari", "Terminal", "Notes"]);

        // Click CPU -> defaults Desc (Notes 50%, Terminal 25%, Safari 10%), then toggle Asc.
        click_col(&mut ui, SortColumn::Cpu);
        assert_eq!(ui.sort_column(), SortColumn::Cpu);
        assert_eq!(ui.sort_direction(), SortDirection::Desc);
        assert_eq!(names(&ui), vec!["Notes", "Terminal", "Safari"]);
        click_col(&mut ui, SortColumn::Cpu);
        assert_eq!(ui.sort_direction(), SortDirection::Asc);
        assert_eq!(names(&ui), vec!["Safari", "Terminal", "Notes"]);

        // Click Windows -> defaults Desc (Terminal 5, Safari 2, Notes 0), then toggle Asc.
        click_col(&mut ui, SortColumn::Windows);
        assert_eq!(ui.sort_column(), SortColumn::Windows);
        assert_eq!(ui.sort_direction(), SortDirection::Desc);
        assert_eq!(names(&ui), vec!["Terminal", "Safari", "Notes"]);
        click_col(&mut ui, SortColumn::Windows);
        assert_eq!(ui.sort_direction(), SortDirection::Asc);
        assert_eq!(names(&ui), vec!["Notes", "Safari", "Terminal"]);

        // Click Policy -> defaults Asc (Ask=Safari, Keep=Notes, Quit=Terminal), then toggle Desc.
        click_col(&mut ui, SortColumn::Policy);
        assert_eq!(ui.sort_column(), SortColumn::Policy);
        assert_eq!(ui.sort_direction(), SortDirection::Asc);
        assert_eq!(names(&ui), vec!["Safari", "Notes", "Terminal"]);
        click_col(&mut ui, SortColumn::Policy);
        assert_eq!(ui.sort_direction(), SortDirection::Desc);
        assert_eq!(names(&ui), vec!["Terminal", "Notes", "Safari"]);

        // Render full pixel buffer cleanly with active sort indicator.
        let frame = ui.render_argb8888(&store, true);
        assert_eq!(
            frame.len(),
            (MANAGER_DEFAULT_WIDTH * MANAGER_DEFAULT_HEIGHT * 4) as usize
        );

        let _ = std::fs::remove_file(store.path());
    }

    #[test]
    fn bitmap_localization_folds_latin_diacritics_and_falls_back_for_non_latin() {
        // Latin-script languages fold cleanly to ASCII without '?' boxes.
        assert_eq!(
            bitmap_tr_for("de", "print.printer_name"),
            "Uber macOS drucken"
        );
        assert_eq!(
            bitmap_tr_for("fr", "perm.name.accessibility"),
            "Accessibilite"
        );
        assert_eq!(bitmap_tr_for("pl", "manager.btn.quit"), "Zakoncz");

        // Non-Latin scripts (CJK, Arabic, Cyrillic, etc.) fall back cleanly to
        // English inside the 5x7 ASCII bitmap canvas while D-Bus/tray/title use
        // full UTF-8 translations.
        assert_eq!(
            bitmap_tr_for("zh-Hans", "manager.title"),
            "macOS Apps Manager"
        );
        assert_eq!(bitmap_tr_for("ar", "perm.all_granted"), "All macOS permissions granted");
        assert_eq!(bitmap_tr_for("ja", "manager.col.windows"), "Windows");
        assert_eq!(bitmap_tr_for("ru", "manager.btn.quit"), "Quit");
    }

    #[test]
    fn decorations_toggle_hit_test_hover_click_and_state_update() {
        let store = temp_policy_store("dec-toggle");
        let mut ui = AppsManagerUi::with_icon_dirs(Vec::new());
        ui.open();

        assert!(ui.macos_decorations_enabled());
        let label_on = decorations_toggle_label(true);
        let label_off = decorations_toggle_label(false);
        assert_eq!(label_on, "Extra Window Frame: ON");
        assert_eq!(label_off, "Extra Window Frame: OFF");
        assert!(!label_on.contains('_'));
        assert!(!label_off.contains('_'));

        for csd in [false, true] {
            let rect = ui.decorations_toggle_rect(csd);
            let cx = (rect.x + rect.w / 2) as f64;
            let cy = (rect.y + rect.h / 2) as f64;
            assert_eq!(ui.hit_test(cx, cy, csd), ManagerHit::ToggleMacosDecorations);
            assert!(ui.on_pointer_move(cx, cy, csd));
            assert!(ui.hovered_decorations_toggle);
            assert_eq!(
                ui.on_click(cx, cy, csd),
                Some(ManagerUiAction::ToggleMacosDecorations)
            );
            assert!(ui.on_pointer_leave());
            assert!(!ui.hovered_decorations_toggle);
        }

        // State updates mark dirty and change rendered pixels cleanly.
        ui.clear_dirty();
        let frame_on = ui.render_argb8888(&store, true);
        ui.set_macos_decorations_enabled(true);
        assert!(!ui.is_dirty(), "setting identical value must not mark dirty");
        ui.set_macos_decorations_enabled(false);
        assert!(ui.is_dirty());
        assert!(!ui.macos_decorations_enabled());
        let frame_off = ui.render_argb8888(&store, true);
        assert_ne!(frame_on, frame_off);

        // Narrow window width (460px) still places and renders toggle chip cleanly.
        ui.set_size(460, 320);
        let narrow_rect = ui.decorations_toggle_rect(false);
        assert!(narrow_rect.x >= PAD_X);
        assert!(narrow_rect.x + narrow_rect.w <= 460);
        let narrow_frame = ui.render_argb8888(&store, false);
        assert_eq!(narrow_frame.len(), 460 * 320 * 4);

        let _ = std::fs::remove_file(store.path());
    }

    #[test]
    fn protected_waycompose_apps_stay_visible_disable_quit_and_show_hover_tooltip() {
        let store = temp_policy_store("protected-ui");
        let mut ui = AppsManagerUi::with_icon_dirs(Vec::new());
        let t0 = Instant::now();
        ui.open();

        let apps = vec![
            RunningAppInfo {
                pid: 6001,
                bundle_id: "org.waycompose.hl-app.kwin".to_string(),
                name: "KDE Plasma".to_string(),
                bundle_path: None,
                active: true,
                hidden: false,
                window_count: 1,
                phys_footprint_bytes: 420 * 1024 * 1024,
                resident_bytes: 480 * 1024 * 1024,
                compressed_swap_bytes: 32 * 1024 * 1024,
                cpu_time_ns: 4_000_000_000,
            },
            RunningAppInfo {
                pid: 6002,
                bundle_id: "org.waycompose.hardware-helper".to_string(),
                name: "WaycomposeHardwareHelper".to_string(),
                bundle_path: None,
                active: false,
                hidden: false,
                window_count: 0,
                phys_footprint_bytes: 64 * 1024 * 1024,
                resident_bytes: 72 * 1024 * 1024,
                compressed_swap_bytes: 2 * 1024 * 1024,
                cpu_time_ns: 200_000_000,
            },
            RunningAppInfo {
                pid: 6003,
                bundle_id: "com.apple.Safari".to_string(),
                name: "Safari".to_string(),
                bundle_path: None,
                active: false,
                hidden: false,
                window_count: 2,
                phys_footprint_bytes: 200 * 1024 * 1024,
                resident_bytes: 240 * 1024 * 1024,
                compressed_swap_bytes: 10 * 1024 * 1024,
                cpu_time_ns: 1_000_000_000,
            },
        ];
        ui.update_apps(apps.clone(), t0);

        // Protected apps remain visible in the Task Manager table (sorted by RAM desc: KDE Plasma, Safari, Helper).
        assert_eq!(ui.apps().len(), 3);
        assert_eq!(ui.apps()[0].bundle_id, "org.waycompose.hl-app.kwin");
        assert_eq!(ui.apps()[1].bundle_id, "com.apple.Safari");
        assert_eq!(ui.apps()[2].bundle_id, "org.waycompose.hardware-helper");
        assert!(ui.is_row_protected(0));
        assert!(!ui.is_row_protected(1));
        assert!(ui.is_row_protected(2));

        let base_frame = ui.render_argb8888(&store, true);

        // Protected row 0: Quit and ForceQuit clicks MUST do nothing; hover activates tooltip.
        let row0 = ui.row_rect(0, true);
        let btns0 = ui.row_button_rects(row0);
        let quit_rect = btns0
            .iter()
            .find(|(b, _)| *b == RowButton::Quit)
            .unwrap()
            .1;
        let force_rect = btns0
            .iter()
            .find(|(b, _)| *b == RowButton::ForceQuit)
            .unwrap()
            .1;

        let qx = (quit_rect.x + quit_rect.w / 2) as f64;
        let qy = (quit_rect.y + quit_rect.h / 2) as f64;
        assert_eq!(ui.on_click(qx, qy, true), None);
        assert!(ui.on_pointer_move(qx, qy, true));
        assert_eq!(
            ui.protected_hover_tooltip().as_deref(),
            Some(PROTECTED_SYSTEM_APP_ERR)
        );
        let tooltip_frame = ui.render_argb8888(&store, true);
        assert_ne!(
            base_frame, tooltip_frame,
            "hovering disabled Quit must render the protected tooltip popover"
        );

        // Hovering disabled ForceQuit also keeps the tooltip active and ignores clicks.
        let fx = (force_rect.x + force_rect.w / 2) as f64;
        let fy = (force_rect.y + force_rect.h / 2) as f64;
        assert_eq!(ui.on_click(fx, fy, true), None);
        let _ = ui.on_pointer_move(fx, fy, true);
        assert_eq!(
            ui.protected_hover_tooltip().as_deref(),
            Some(PROTECTED_SYSTEM_APP_ERR)
        );

        // Hovering the non-button gap inside the protected row's action area also shows the tooltip.
        let gap_x = (quit_rect.x + quit_rect.w + 1) as f64;
        let _ = ui.on_pointer_move(gap_x, qy, true);
        assert_eq!(
            ui.protected_hover_tooltip().as_deref(),
            Some(PROTECTED_SYSTEM_APP_ERR)
        );

        // Moving to Safari (row 1) clears the protected tooltip and still allows Quit/ForceQuit clicks.
        let row1 = ui.row_rect(1, true);
        let btns1 = ui.row_button_rects(row1);
        let safari_quit = btns1
            .iter()
            .find(|(b, _)| *b == RowButton::Quit)
            .unwrap()
            .1;
        let sqx = (safari_quit.x + safari_quit.w / 2) as f64;
        let sqy = (safari_quit.y + safari_quit.h / 2) as f64;
        assert!(ui.on_pointer_move(sqx, sqy, true));
        assert_eq!(ui.protected_hover_tooltip(), None);
        assert_eq!(
            ui.on_click(sqx, sqy, true),
            Some(ManagerUiAction::QuitApp {
                pid: 6003,
                force: false,
            })
        );

        // Tray menu also keeps protected apps visible while disabling Quit / Force Quit.
        let (tray_nodes, tray_actions) = build_tray_menu(&apps, &store, None);
        let kwin_node = tray_nodes
            .iter()
            .find(|n| n.label.contains("KDE Plasma"))
            .expect("protected app must remain visible in tray menu");
        let kwin_quit = kwin_node
            .children
            .iter()
            .find(|c| c.label == i18n::tr("tray.quit"))
            .unwrap();
        let kwin_force = kwin_node
            .children
            .iter()
            .find(|c| c.label == i18n::tr("tray.force_quit"))
            .unwrap();
        assert!(!kwin_quit.enabled);
        assert!(!kwin_force.enabled);
        assert!(!tray_actions.values().any(|a| matches!(
            a,
            TrayMenuAction::QuitApp { pid, .. } if *pid == 6001 || *pid == 6002
        )));
        assert!(tray_actions.values().any(|a| {
            *a == TrayMenuAction::QuitApp {
                pid: 6003,
                force: false,
            }
        }));

        let _ = std::fs::remove_file(store.path());
    }

    #[test]
    fn permissions_checklist_rendering_hit_testing_and_restart_confirmation() {
        use crate::macos_ax::TccPermissionState;

        let store = temp_policy_store("perm-checklist");
        let mut ui = AppsManagerUi::with_icon_dirs(Vec::new());
        let partial = TccPermissionsStatus {
            accessibility: TccPermissionState::Granted,
            screen_recording: TccPermissionState::Denied,
            camera: TccPermissionState::NotDetermined,
            bluetooth: TccPermissionState::Granted,
            location: TccPermissionState::Denied,
            helper_app_path: "/Applications/WaycomposeHardwareHelper.app".to_string(),
        };
        ui.update_permissions(partial);
        ui.open();
        assert_eq!(ui.active_tab(), ManagerTab::Apps);

        // Switch to Permissions tab via top tab bar click.
        let tabs = ui.tab_rects(true);
        let perm_tab_rect = tabs[1].1;
        let tx = (perm_tab_rect.x + perm_tab_rect.w / 2) as f64;
        let ty = (perm_tab_rect.y + perm_tab_rect.h / 2) as f64;
        assert_eq!(ui.hit_test(tx, ty, true), ManagerHit::Tab(ManagerTab::Permissions));
        assert_eq!(ui.on_click(tx, ty, true), None);
        assert_eq!(ui.active_tab(), ManagerTab::Permissions);

        // Render Permissions Checklist cleanly.
        let frame = ui.render_argb8888(&store, true);
        assert_eq!(
            frame.len(),
            (MANAGER_DEFAULT_WIDTH * MANAGER_DEFAULT_HEIGHT * 4) as usize
        );

        // Hit-test all 5 per-permission [Open Settings] buttons in canonical order.
        let rows = ui.checklist_row_rects(true);
        assert_eq!(rows.len(), 5);
        let perms: Vec<&str> = rows.iter().map(|(p, _, _)| *p).collect();
        assert_eq!(
            perms,
            vec!["accessibility", "screen_recording", "camera", "bluetooth", "location"]
        );
        for (perm, _, btn) in &rows {
            let cx = (btn.x + btn.w / 2) as f64;
            let cy = (btn.y + btn.h / 2) as f64;
            assert_eq!(
                ui.hit_test(cx, cy, true),
                ManagerHit::PermissionOpenSettings((*perm).to_string())
            );
            assert_eq!(
                ui.on_click(cx, cy, true),
                Some(ManagerUiAction::OpenPermissionSettings {
                    permission: (*perm).to_string(),
                })
            );
        }

        // Clicking [Restart Hardware Helper] MUST open inline confirmation dialog, NOT restart immediately!
        let restart_btn = ui.restart_helper_button_rect(true);
        let rx = (restart_btn.x + restart_btn.w / 2) as f64;
        let ry = (restart_btn.y + restart_btn.h / 2) as f64;
        assert_eq!(ui.hit_test(rx, ry, true), ManagerHit::RestartHelperButton);
        assert!(!ui.is_restart_confirm_open());
        assert_eq!(ui.on_click(rx, ry, true), None);
        assert!(ui.is_restart_confirm_open());
        assert_eq!(ui.restart_state(), &HelperRestartState::Idle);

        // Render with confirmation dialog open.
        let dlg_frame = ui.render_argb8888(&store, true);
        assert_ne!(dlg_frame, frame, "confirmation dialog overlay must visually render");

        // Clicking [Cancel] dismisses the dialog without emitting RestartHelper.
        let (confirm_r, cancel_r) = ui.restart_confirm_button_rects(true);
        let cancel_x = (cancel_r.x + cancel_r.w / 2) as f64;
        let cancel_y = (cancel_r.y + cancel_r.h / 2) as f64;
        assert_eq!(ui.hit_test(cancel_x, cancel_y, true), ManagerHit::CancelRestartButton);
        assert_eq!(ui.on_click(cancel_x, cancel_y, true), None);
        assert!(!ui.is_restart_confirm_open());
        assert_eq!(ui.restart_state(), &HelperRestartState::Idle);

        // Re-open confirmation dialog and click [Confirm Restart] -> emits ManagerUiAction::RestartHelper!
        assert_eq!(ui.on_click(rx, ry, true), None);
        assert!(ui.is_restart_confirm_open());
        let confirm_x = (confirm_r.x + confirm_r.w / 2) as f64;
        let confirm_y = (confirm_r.y + confirm_r.h / 2) as f64;
        assert_eq!(
            ui.hit_test(confirm_x, confirm_y, true),
            ManagerHit::ConfirmRestartButton
        );
        assert_eq!(
            ui.on_click(confirm_x, confirm_y, true),
            Some(ManagerUiAction::RestartHelper)
        );
        assert!(!ui.is_restart_confirm_open());
        assert_eq!(ui.restart_state(), &HelperRestartState::Restarting);

        // Update permissions live to all granted and reconnected status -> renders cleanly.
        ui.update_permissions(TccPermissionsStatus::all_granted());
        ui.set_restart_state(HelperRestartState::Reconnected);
        let _ok_frame = ui.render_argb8888(&store, true);

        let _ = std::fs::remove_file(store.path());
    }

    #[test]
    fn protected_session_service_row_exposes_restart_button_and_confirmation_dialog() {
        let store = temp_policy_store("protected-service-restart");
        let mut ui = AppsManagerUi::with_icon_dirs(Vec::new());
        ui.open();
        let t0 = Instant::now();
        let apps = vec![
            RunningAppInfo {
                pid: 7001,
                bundle_id: "org.waycompose.hl-app.kwin".into(),
                name: "wc-compositor".into(),
                bundle_path: None,
                active: true,
                hidden: false,
                window_count: 1,
                phys_footprint_bytes: 500 * 1024 * 1024,
                resident_bytes: 500 * 1024 * 1024,
                compressed_swap_bytes: 0,
                cpu_time_ns: 0,
            },
            RunningAppInfo {
                pid: 7002,
                bundle_id: String::new(),
                name: "wc-macos-window-bridge".into(),
                bundle_path: None,
                active: false,
                hidden: false,
                window_count: 0,
                phys_footprint_bytes: 100 * 1024 * 1024,
                resident_bytes: 100 * 1024 * 1024,
                compressed_swap_bytes: 0,
                cpu_time_ns: 0,
            },
        ];
        ui.update_apps(apps, t0);

        // Row 0 = compositor (protected, NO Restart button).
        assert!(ui.is_row_protected(0));
        assert_eq!(ui.row_restart_service_id(0), None);
        let row0 = ui.row_rect(0, true);
        let btns0 = ui.row_button_rects_for_idx(0, row0);
        assert!(btns0.iter().all(|(b, _)| *b != RowButton::Restart));

        // Row 1 = wc-macos-window-bridge (protected, Quit/Force disabled, Restart button present).
        assert!(ui.is_row_protected(1));
        assert_eq!(ui.row_restart_service_id(1), Some("wc-macos-window-bridge"));
        let row1 = ui.row_rect(1, true);
        let btns1 = ui.row_button_rects_for_idx(1, row1);
        let restart_rect = btns1.iter().find(|(b, _)| *b == RowButton::Restart).unwrap().1;
        let quit_rect = btns1.iter().find(|(b, _)| *b == RowButton::Quit).unwrap().1;

        // Quit stays disabled and shows the session-infrastructure tooltip on hover.
        let qx = (quit_rect.x + quit_rect.w / 2) as f64;
        let qy = (quit_rect.y + quit_rect.h / 2) as f64;
        assert_eq!(ui.on_click(qx, qy, true), None);
        assert!(ui.on_pointer_move(qx, qy, true));
        assert_eq!(
            ui.protected_hover_tooltip().as_deref(),
            Some(PROTECTED_SESSION_SERVICE_TOOLTIP)
        );

        // Clicking [Restart] opens confirmation dialog, then Confirm emits RestartService.
        let rx = (restart_rect.x + restart_rect.w / 2) as f64;
        let ry = (restart_rect.y + restart_rect.h / 2) as f64;
        assert_eq!(ui.on_click(rx, ry, true), None);
        assert!(ui.is_restart_confirm_open());
        assert_eq!(ui.pending_restart_service(), Some("wc-macos-window-bridge"));
        let _dlg = ui.render_argb8888(&store, true);

        let (confirm_r, _) = ui.restart_confirm_button_rects(true);
        let cx = (confirm_r.x + confirm_r.w / 2) as f64;
        let cy = (confirm_r.y + confirm_r.h / 2) as f64;
        assert_eq!(
            ui.on_click(cx, cy, true),
            Some(ManagerUiAction::RestartService {
                service_id: "wc-macos-window-bridge".to_string(),
            })
        );
        assert!(!ui.is_restart_confirm_open());

        let _ = std::fs::remove_file(store.path());
    }

    #[test]
    fn png_decoder_rejects_oversubscribed_huffman_zero_target_and_icon_traversal() {
        // Over-subscribed Huffman tree (3 symbols of length 1) must be rejected.
        assert!(HuffTable::from_lengths(&[1, 1, 1]).is_none());
        // Valid 2-symbol length-1 Huffman tree succeeds.
        assert!(HuffTable::from_lengths(&[1, 1]).is_some());

        // Zero or huge target tile size returns None instead of panicking/OOMing.
        assert!(decode_png_bytes_to_argb_tile(b"\x89PNG\r\n\x1a\n", 0).is_none());
        assert!(decode_png_bytes_to_argb_tile(b"\x89PNG\r\n\x1a\n", 100_000).is_none());

        // Path traversal bundle IDs must never escape icon search directories.
        let dir = std::env::temp_dir().join(format!("wc-icon-trav-{}", std::process::id()));
        let sub = dir.join("icons");
        let _ = std::fs::create_dir_all(&sub);
        let outside = dir.join("secret.png");
        let _ = std::fs::write(&outside, b"not-a-png");
        assert!(load_synced_png_icon(&[sub.clone()], "../secret").is_none());
        assert!(load_synced_png_icon(&[sub], "/etc/passwd").is_none());
        let _ = std::fs::remove_dir_all(&dir);

        // Extreme compositor dimensions are safely clamped.
        let mut ui = AppsManagerUi::new();
        ui.set_size(i32::MAX, i32::MAX);
        assert!(ui.width() <= 8192 && ui.height() <= 8192);
    }
}
