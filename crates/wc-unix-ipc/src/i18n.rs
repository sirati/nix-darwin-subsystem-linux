//! Compile-time embedded 50-language localization (`i18n`) system with zero
//! external dependencies.
//!
//! All 50 locale files under `locales/<lang>.json` are embedded via
//! [`include_str!`] so lookups never depend on runtime filesystem paths inside
//! or outside containers.

use std::collections::BTreeMap;
use std::sync::OnceLock;

/// All 50 supported BCP-47 locale codes in canonical order.
pub const LOCALE_CODES: [&str; 50] = [
    "en", "zh-Hans", "zh-Hant", "es", "hi", "ar", "pt", "pt-BR", "bn", "ru", "ja", "de", "fr",
    "ko", "tr", "vi", "it", "pl", "uk", "nl", "id", "th", "sv", "cs", "ro", "el", "hu", "da", "fi",
    "nb", "sk", "bg", "hr", "sr", "sl", "lt", "lv", "et", "he", "fa", "ur", "ta", "te", "mr", "gu",
    "kn", "ml", "ms", "fil", "ca",
];

const EMBEDDED_LOCALES: [(&str, &str); 50] = [
    ("en", include_str!("../../../locales/en.json")),
    ("zh-Hans", include_str!("../../../locales/zh-Hans.json")),
    ("zh-Hant", include_str!("../../../locales/zh-Hant.json")),
    ("es", include_str!("../../../locales/es.json")),
    ("hi", include_str!("../../../locales/hi.json")),
    ("ar", include_str!("../../../locales/ar.json")),
    ("pt", include_str!("../../../locales/pt.json")),
    ("pt-BR", include_str!("../../../locales/pt-BR.json")),
    ("bn", include_str!("../../../locales/bn.json")),
    ("ru", include_str!("../../../locales/ru.json")),
    ("ja", include_str!("../../../locales/ja.json")),
    ("de", include_str!("../../../locales/de.json")),
    ("fr", include_str!("../../../locales/fr.json")),
    ("ko", include_str!("../../../locales/ko.json")),
    ("tr", include_str!("../../../locales/tr.json")),
    ("vi", include_str!("../../../locales/vi.json")),
    ("it", include_str!("../../../locales/it.json")),
    ("pl", include_str!("../../../locales/pl.json")),
    ("uk", include_str!("../../../locales/uk.json")),
    ("nl", include_str!("../../../locales/nl.json")),
    ("id", include_str!("../../../locales/id.json")),
    ("th", include_str!("../../../locales/th.json")),
    ("sv", include_str!("../../../locales/sv.json")),
    ("cs", include_str!("../../../locales/cs.json")),
    ("ro", include_str!("../../../locales/ro.json")),
    ("el", include_str!("../../../locales/el.json")),
    ("hu", include_str!("../../../locales/hu.json")),
    ("da", include_str!("../../../locales/da.json")),
    ("fi", include_str!("../../../locales/fi.json")),
    ("nb", include_str!("../../../locales/nb.json")),
    ("sk", include_str!("../../../locales/sk.json")),
    ("bg", include_str!("../../../locales/bg.json")),
    ("hr", include_str!("../../../locales/hr.json")),
    ("sr", include_str!("../../../locales/sr.json")),
    ("sl", include_str!("../../../locales/sl.json")),
    ("lt", include_str!("../../../locales/lt.json")),
    ("lv", include_str!("../../../locales/lv.json")),
    ("et", include_str!("../../../locales/et.json")),
    ("he", include_str!("../../../locales/he.json")),
    ("fa", include_str!("../../../locales/fa.json")),
    ("ur", include_str!("../../../locales/ur.json")),
    ("ta", include_str!("../../../locales/ta.json")),
    ("te", include_str!("../../../locales/te.json")),
    ("mr", include_str!("../../../locales/mr.json")),
    ("gu", include_str!("../../../locales/gu.json")),
    ("kn", include_str!("../../../locales/kn.json")),
    ("ml", include_str!("../../../locales/ml.json")),
    ("ms", include_str!("../../../locales/ms.json")),
    ("fil", include_str!("../../../locales/fil.json")),
    ("ca", include_str!("../../../locales/ca.json")),
];

/// Return all 50 embedded locale codes.
pub fn available_locales() -> &'static [&'static str] {
    &LOCALE_CODES
}

/// Return the raw embedded JSON text for a supported locale code.
pub fn raw_locale_json(locale: &str) -> Option<&'static str> {
    EMBEDDED_LOCALES
        .iter()
        .find(|(code, _)| *code == locale)
        .map(|(_, json)| *json)
}

/// Parse a flat JSON object (`{"key": "value", ...}`) into a `BTreeMap`.
///
/// Supports full RFC 8259 string escapes (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`,
/// `\r`, `\t`, and `\uXXXX` including UTF-16 surrogate pairs) with zero
/// external dependencies.
pub fn parse_flat_json_object(input: &str) -> Result<BTreeMap<String, String>, String> {
    let trimmed = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut parser = JsonParser {
        input: trimmed,
        bytes: trimmed.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.skip_ws();

    let mut map = BTreeMap::new();
    if parser.peek() == Some(b'}') {
        parser.pos += 1;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("trailing bytes at offset {}", parser.pos));
        }
        return Ok(map);
    }

    loop {
        parser.skip_ws();
        let key = parser.parse_string()?;
        parser.skip_ws();
        parser.expect_byte(b':')?;
        parser.skip_ws();
        let value = parser.parse_string()?;
        if map.insert(key.clone(), value).is_some() {
            return Err(format!("duplicate JSON key: {key}"));
        }
        parser.skip_ws();
        match parser.peek() {
            Some(b',') => {
                parser.pos += 1;
            }
            Some(b'}') => {
                parser.pos += 1;
                break;
            }
            Some(other) => {
                return Err(format!(
                    "expected ',' or '}}' at offset {}, found byte 0x{other:02x}",
                    parser.pos
                ));
            }
            None => return Err("unexpected EOF inside JSON object".to_string()),
        }
    }

    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes at offset {}", parser.pos));
    }
    Ok(map)
}

struct JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "expected '{}' at offset {}, found 0x{b:02x}",
                expected as char, self.pos
            )),
            None => Err(format!(
                "expected '{}' at offset {}, found EOF",
                expected as char, self.pos
            )),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self
                .peek()
                .ok_or_else(|| "unexpected EOF in \\u escape".to_string())?;
            self.pos += 1;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(format!(
                        "invalid hex digit 0x{b:02x} in \\u escape at offset {}",
                        self.pos.saturating_sub(1)
                    ));
                }
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "unexpected EOF after '\\'".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate: must be followed by \uDC00..\uDFFF.
                            if self
                                .pos
                                .checked_add(2)
                                .and_then(|end| self.bytes.get(self.pos..end))
                                != Some(b"\\u")
                            {
                                return Err(format!(
                                    "unpaired high surrogate \\u{code:04X} at offset {}",
                                    self.pos
                                ));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(format!(
                                    "invalid low surrogate \\u{low:04X} at offset {}",
                                    self.pos
                                ));
                            }
                            let combined = 0x10000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let ch = char::from_u32(combined).ok_or_else(|| {
                                format!("invalid Unicode scalar U+{combined:04X}")
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(format!(
                                "unexpected low surrogate \\u{code:04X} at offset {}",
                                self.pos
                            ));
                        } else {
                            let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                format!("invalid Unicode scalar U+{code:04X}")
                            })?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(format!(
                            "invalid escape '\\{}' at offset {}",
                            other as char,
                            self.pos.saturating_sub(1)
                        ));
                    }
                }
            } else if b < 0x20 {
                return Err(format!(
                    "unescaped control byte 0x{b:02x} at offset {}",
                    self.pos
                ));
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                // `self.input` is already valid UTF-8 and `self.pos` only advances
                // by ASCII bytes or full `char::len_utf8()`, so slicing here is O(1).
                let Some(rest) = self.input.get(self.pos..) else {
                    return Err(format!(
                        "invalid UTF-8 boundary inside JSON string at offset {}",
                        self.pos
                    ));
                };
                let Some(ch) = rest.chars().next() else {
                    return Err("unexpected EOF inside UTF-8 JSON string".to_string());
                };
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }
}

/// Normalize a POSIX or BCP-47 locale string (e.g. `de_DE.UTF-8`,
/// `zh_TW.UTF-8`, `pt_BR.UTF-8`, `no_NO`, `de_AT@euro`, `C`) to one of the 50
/// supported canonical locale codes, or `None` if unrecognized/empty.
pub fn normalize_locale(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Strip `@modifier` and `.codeset`.
    let no_mod = trimmed.split('@').next().unwrap_or(trimmed);
    let base = no_mod.split('.').next().unwrap_or(no_mod).trim();
    if base.is_empty() {
        return None;
    }

    if base.eq_ignore_ascii_case("c") || base.eq_ignore_ascii_case("posix") {
        return Some("en");
    }

    let normalized = base.replace('_', "-");
    let parts: Vec<String> = normalized
        .split('-')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let lang = parts.first()?.as_str();

    // Script / regional disambiguation for Chinese, Portuguese, Norwegian, and legacy ISO codes.
    match lang {
        "zh" => {
            for sub in parts.iter().skip(1) {
                match sub.as_str() {
                    "hant" | "tw" | "hk" | "mo" => return Some("zh-Hant"),
                    "hans" | "cn" | "sg" => return Some("zh-Hans"),
                    _ => {}
                }
            }
            return Some("zh-Hans");
        }
        "pt" => {
            if parts.iter().skip(1).any(|s| s == "br") {
                return Some("pt-BR");
            }
            return Some("pt");
        }
        "no" | "nb" | "nn" => return Some("nb"),
        "iw" => return Some("he"),
        "in" => return Some("id"),
        "tl" | "fil" => return Some("fil"),
        _ => {}
    }

    // Exact case-insensitive match against the 50 canonical codes.
    if let Some(&exact) = LOCALE_CODES
        .iter()
        .find(|code| code.eq_ignore_ascii_case(&normalized))
    {
        return Some(exact);
    }

    // Fall back to base language tag (e.g. de-AT -> de, es-MX -> es, fr-CA -> fr).
    LOCALE_CODES
        .iter()
        .find(|code| code.eq_ignore_ascii_case(lang))
        .copied()
}

/// Pure, testable locale detection from environment variable values.
///
/// Checks `WC_LANG`, `LC_ALL`, `LC_MESSAGES`, `LANG`, and `LANGUAGE` (which
/// may contain a colon-separated priority list) in order, falling back to
/// `"en"`.
pub fn detect_locale_from_env(
    wc_lang: Option<&str>,
    lc_all: Option<&str>,
    lc_messages: Option<&str>,
    lang: Option<&str>,
    language: Option<&str>,
) -> &'static str {
    for candidate in [wc_lang, lc_all, lc_messages, lang].into_iter().flatten() {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            continue;
        }
        let no_mod = trimmed.split('@').next().unwrap_or(trimmed);
        let base = no_mod.split('.').next().unwrap_or(no_mod).trim();
        if base.eq_ignore_ascii_case("c") || base.eq_ignore_ascii_case("posix") {
            return "en";
        }
        if let Some(code) = normalize_locale(trimmed) {
            return code;
        }
    }

    if let Some(lang_list) = language {
        for entry in lang_list.split(':') {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(code) = normalize_locale(trimmed) {
                return code;
            }
        }
    }

    "en"
}

#[cfg(target_os = "macos")]
fn detect_macos_preferred_locale() -> Option<&'static str> {
    if let Ok(output) = std::process::Command::new("/usr/bin/defaults")
        .args(["read", "-g", "AppleLocale"])
        .output()
        && output.status.success()
    {
        let raw = String::from_utf8_lossy(&output.stdout);
        if let Some(code) = normalize_locale(&raw) {
            return Some(code);
        }
    }
    if let Ok(output) = std::process::Command::new("/usr/bin/defaults")
        .args(["read", "-g", "AppleLanguages"])
        .output()
        && output.status.success()
    {
        let raw = String::from_utf8_lossy(&output.stdout);
        for line in raw.lines() {
            let cleaned = line
                .trim()
                .trim_end_matches(',')
                .trim_matches('"')
                .trim();
            if cleaned.is_empty() || cleaned == "(" || cleaned == ")" {
                continue;
            }
            if let Some(code) = normalize_locale(cleaned) {
                return Some(code);
            }
        }
    }
    None
}

/// Detect the preferred locale from the process environment (and macOS
/// user defaults when running on macOS with unset/empty locale env vars).
pub fn detect_locale() -> &'static str {
    let wc_lang = std::env::var("WC_LANG").ok();
    let lc_all = std::env::var("LC_ALL").ok();
    let lc_messages = std::env::var("LC_MESSAGES").ok();
    let lang = std::env::var("LANG").ok();
    let language = std::env::var("LANGUAGE").ok();

    let any_non_empty = [&wc_lang, &lc_all, &lc_messages, &lang, &language]
        .iter()
        .any(|v| v.as_deref().is_some_and(|s| !s.trim().is_empty()));

    if any_non_empty {
        let detected = detect_locale_from_env(
            wc_lang.as_deref(),
            lc_all.as_deref(),
            lc_messages.as_deref(),
            lang.as_deref(),
            language.as_deref(),
        );
        #[cfg(target_os = "macos")]
        {
            // On macOS, if only LANG=C/POSIX was inherited from launchd, check AppleLocale
            // unless WC_LANG explicitly pinned the locale.
            let wc_set = wc_lang.as_deref().is_some_and(|s| !s.trim().is_empty());
            let raw_posix = !wc_set
                && [lc_all.as_deref(), lc_messages.as_deref(), lang.as_deref()]
                    .into_iter()
                    .flatten()
                    .find(|s| !s.trim().is_empty())
                    .is_some_and(|s| {
                        let base = s.split('@').next().unwrap_or(s).split('.').next().unwrap_or(s);
                        base.eq_ignore_ascii_case("c") || base.eq_ignore_ascii_case("posix")
                    });
            if raw_posix && let Some(mac_loc) = detect_macos_preferred_locale() {
                return mac_loc;
            }
        }
        return detected;
    }

    #[cfg(target_os = "macos")]
    if let Some(mac_loc) = detect_macos_preferred_locale() {
        return mac_loc;
    }

    "en"
}

struct ActiveCatalog {
    locale: &'static str,
    active: BTreeMap<String, String>,
    english: BTreeMap<String, String>,
}

static ACTIVE_CATALOG: OnceLock<ActiveCatalog> = OnceLock::new();
static ALL_CATALOGS: OnceLock<BTreeMap<&'static str, BTreeMap<String, String>>> = OnceLock::new();

fn active_catalog() -> &'static ActiveCatalog {
    ACTIVE_CATALOG.get_or_init(|| {
        let locale = detect_locale();
        let english = raw_locale_json("en")
            .and_then(|json| parse_flat_json_object(json).ok())
            .unwrap_or_default();
        let active = if locale == "en" {
            BTreeMap::new()
        } else {
            raw_locale_json(locale)
                .and_then(|json| parse_flat_json_object(json).ok())
                .unwrap_or_default()
        };
        ActiveCatalog {
            locale,
            active,
            english,
        }
    })
}

fn all_catalogs() -> &'static BTreeMap<&'static str, BTreeMap<String, String>> {
    ALL_CATALOGS.get_or_init(|| {
        let mut out = BTreeMap::new();
        for &(code, json) in &EMBEDDED_LOCALES {
            if let Ok(parsed) = parse_flat_json_object(json) {
                out.insert(code, parsed);
            }
        }
        out
    })
}

/// Return the cached active locale code selected for this process.
pub fn active_locale() -> &'static str {
    active_catalog().locale
}

/// Look up a localized string for the active process locale, falling back to
/// English (`en`) and then to `key` if unknown.
pub fn tr(key: &str) -> &str {
    let cat = active_catalog();
    if let Some(val) = cat.active.get(key) {
        return val.as_str();
    }
    if let Some(val) = cat.english.get(key) {
        return val.as_str();
    }
    key
}

/// Look up a localized string for an explicit locale code (or POSIX/BCP-47
/// tag), falling back to English (`en`) and then to `key`.
pub fn tr_for<'a>(locale: &str, key: &'a str) -> &'a str {
    let code = normalize_locale(locale).unwrap_or("en");
    let catalogs = all_catalogs();
    if let Some(val) = catalogs.get(code).and_then(|m| m.get(key)) {
        return val.as_str();
    }
    if let Some(val) = catalogs.get("en").and_then(|m| m.get(key)) {
        return val.as_str();
    }
    key
}

/// Single-pass `{name}` template formatter (immune to double-substitution).
pub fn format_template(template: &str, args: &[(&str, &str)]) -> String {
    if args.is_empty() || !template.contains('{') {
        return template.to_string();
    }
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('}') {
            let name = &after_open[..close];
            if !name.contains('{')
                && let Some((_, val)) = args.iter().find(|(k, _)| *k == name)
            {
                out.push_str(val);
                rest = &after_open[close + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after_open;
    }
    out.push_str(rest);
    out
}

/// Look up a localized string for the active locale and interpolate `{name}`
/// placeholders.
pub fn tr_fmt(key: &str, args: &[(&str, &str)]) -> String {
    format_template(tr(key), args)
}

/// Look up a localized string for an explicit locale and interpolate `{name}`
/// placeholders.
pub fn tr_fmt_for(locale: &str, key: &str, args: &[(&str, &str)]) -> String {
    format_template(tr_for(locale, key), args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn extract_placeholders(s: &str) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        let mut rest = s;
        while let Some(open) = rest.find('{') {
            let after = &rest[open + 1..];
            if let Some(close) = after.find('}') {
                let name = &after[..close];
                if !name.is_empty() && !name.contains('{') {
                    set.insert(name.to_string());
                    rest = &after[close + 1..];
                    continue;
                }
            }
            rest = after;
        }
        set
    }

    #[test]
    fn all_50_embedded_locales_parse_cleanly_with_full_key_and_placeholder_parity() {
        let locales = available_locales();
        assert_eq!(locales.len(), 50, "must expose exactly 50 locales");
        let unique: BTreeSet<&str> = locales.iter().copied().collect();
        assert_eq!(unique.len(), 50, "locale codes must be unique");

        let en_raw = raw_locale_json("en").expect("en locale must exist");
        let en_map = parse_flat_json_object(en_raw).expect("en.json must parse cleanly");
        assert!(
            !en_map.is_empty(),
            "en.json must define translation keys"
        );
        let en_keys: BTreeSet<&str> = en_map.keys().map(String::as_str).collect();

        for &code in locales {
            let raw = raw_locale_json(code)
                .unwrap_or_else(|| panic!("missing embedded locale json for {code}"));
            let map = parse_flat_json_object(raw)
                .unwrap_or_else(|e| panic!("failed to parse locales/{code}.json: {e}"));
            let keys: BTreeSet<&str> = map.keys().map(String::as_str).collect();
            let missing: Vec<&&str> = en_keys.difference(&keys).collect();
            let extra: Vec<&&str> = keys.difference(&en_keys).collect();
            assert!(
                missing.is_empty(),
                "locales/{code}.json is missing keys: {missing:?}"
            );
            assert!(
                extra.is_empty(),
                "locales/{code}.json has unexpected extra keys: {extra:?}"
            );

            for (key, val) in &map {
                assert!(
                    !val.trim().is_empty(),
                    "locales/{code}.json has empty value for key '{key}'"
                );
                let en_placeholders = extract_placeholders(&en_map[key]);
                let loc_placeholders = extract_placeholders(val);
                assert_eq!(
                    loc_placeholders, en_placeholders,
                    "locales/{code}.json placeholder mismatch for key '{key}': got {loc_placeholders:?}, expected {en_placeholders:?}"
                );
            }

            // Printer display name must never contain underscores in any of the 50 languages.
            let printer_name = &map["print.printer_name"];
            assert!(
                !printer_name.contains('_'),
                "locales/{code}.json print.printer_name must not contain underscores: {printer_name}"
            );
        }

        // Spot-check real native translations across diverse scripts.
        assert_eq!(tr_for("en", "print.printer_name"), "Print via macOS");
        assert_eq!(tr_for("de", "print.printer_name"), "Über macOS drucken");
        assert_eq!(tr_for("zh-Hans", "print.printer_name"), "通过 macOS 打印");
        assert_eq!(tr_for("zh-Hant", "print.printer_name"), "透過 macOS 列印");
        assert_eq!(tr_for("ja", "print.printer_name"), "macOS経由で印刷");
        assert_eq!(tr_for("ar", "print.printer_name"), "الطباعة عبر macOS");
        assert_eq!(tr_for("ru", "print.printer_name"), "Печать через macOS");
        assert_eq!(tr_for("ko", "print.printer_name"), "macOS로 프린트");
        assert_eq!(tr_for("hi", "print.printer_name"), "macOS द्वारा प्रिंट करें");
        assert_eq!(tr_for("fr", "print.printer_name"), "Imprimer via macOS");
    }

    #[test]
    fn flat_json_parser_handles_escapes_surrogates_and_rejects_malformed() {
        let input = "\u{FEFF}{\n  \"a\": \"line1\\nline2\",\n  \"b\": \"quote: \\\"ok\\\" and \\\\\",\n  \"c\": \"\\u00DCber \\uD83D\\uDE00\"\n}\n";
        let map = parse_flat_json_object(input).expect("valid json");
        assert_eq!(map["a"], "line1\nline2");
        assert_eq!(map["b"], "quote: \"ok\" and \\");
        assert_eq!(map["c"], "Über 😀");

        assert!(parse_flat_json_object("{}").unwrap().is_empty());
        assert!(parse_flat_json_object("{\"a\":\"1\",}").is_err());
        assert!(parse_flat_json_object("{\"a\":\"1\",\"a\":\"2\"}").is_err());
        assert!(parse_flat_json_object("{\"a\":123}").is_err());
        assert!(parse_flat_json_object("{\"a\":\"bad\\q\"}").is_err());
        assert!(parse_flat_json_object("{\"a\":\"1\"} trailing").is_err());
    }

    #[test]
    fn detect_locale_from_env_resolves_posix_and_bcp47_locales() {
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("de_DE.UTF-8"), None),
            "de"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("de_AT@euro"), None),
            "de"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("es_MX.UTF-8"), None),
            "es"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("fr_CA.UTF-8"), None),
            "fr"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("zh_TW.UTF-8"), None),
            "zh-Hant"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("zh_HK.UTF-8"), None),
            "zh-Hant"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("zh_MO"), None),
            "zh-Hant"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("zh_CN.UTF-8"), None),
            "zh-Hans"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("zh_SG.UTF-8"), None),
            "zh-Hans"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("ja_JP.UTF-8"), None),
            "ja"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("pt_BR.UTF-8"), None),
            "pt-BR"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("pt_PT.UTF-8"), None),
            "pt"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("no_NO.UTF-8"), None),
            "nb"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("ar_SA.UTF-8"), None),
            "ar"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("tl_PH.UTF-8"), None),
            "fil"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("C"), None),
            "en"
        );
        assert_eq!(
            detect_locale_from_env(None, Some("POSIX"), None, Some("de_DE.UTF-8"), None),
            "en"
        );
        assert_eq!(
            detect_locale_from_env(Some("ja"), Some("de_DE.UTF-8"), None, Some("fr_FR"), None),
            "ja"
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, None, Some("xx_YY:ko_KR:en")),
            "ko"
        );
        assert_eq!(detect_locale_from_env(None, None, None, None, None), "en");
    }

    #[test]
    fn template_formatting_replaces_placeholders_in_single_pass() {
        let s = tr_fmt_for("en", "perm.open_settings", &[("perm", "Accessibility")]);
        assert_eq!(s, "Open Accessibility Settings");

        let de = tr_fmt_for(
            "de",
            "perm.open_settings",
            &[("perm", tr_for("de", "perm.name.accessibility"))],
        );
        assert_eq!(de, "Bedienungshilfen-Einstellungen öffnen");

        // Ensure single-pass substitution does not re-expand braces inside values.
        let safe = format_template("{a} -> {b}", &[("a", "{b}"), ("b", "ok")]);
        assert_eq!(safe, "{b} -> ok");
    }

    #[test]
    fn flat_json_parser_handles_large_non_ascii_linearly_and_rejects_bad_surrogates() {
        let big = "界".repeat(20_000);
        let json = format!("{{\"k\":\"{big}\"}}");
        let parsed = parse_flat_json_object(&json).expect("large non-ASCII json must parse");
        assert_eq!(parsed["k"], big);

        assert!(parse_flat_json_object(r#"{"a":"\uD800"}"#).is_err());
        assert!(parse_flat_json_object(r#"{"a":"\uDC00"}"#).is_err());
        assert!(parse_flat_json_object(r#"{"a":"\uD83D\u0041"}"#).is_err());
    }
}
