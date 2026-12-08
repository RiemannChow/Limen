//! Structured logging with no third-party logging stack.
//!
//! Every line is one event with a stable name and machine-readable fields, so a
//! collector can index `event`, `status` and `duration_ms` without a regex. Two
//! formats are supported:
//!
//! * `json` — one JSON object per line. This is what a container or a log
//!   shipper wants, and it is the default when stdout is not a terminal.
//! * `text` — a single human line. Default when stdout is a terminal, so
//!   `cargo run` stays readable.
//!
//! Level comes from `LIMEN_LOG_LEVEL` (`off`, `error`, `warn`, `info`, `debug`,
//! default `info`). Format comes from `LIMEN_LOG_FORMAT` (`json`, `text`,
//! `auto`). Both are read once at startup; a request never touches them.

use serde_json::{Map, Value};
use std::io::IsTerminal;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Severity, ordered so that filtering is a numeric comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }

    /// Parse a level name. `off` maps to `0`, which disables everything.
    pub fn parse(raw: &str) -> Option<u8> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "silent" => Some(0),
            "error" => Some(Level::Error as u8),
            "warn" | "warning" => Some(Level::Warn as u8),
            "info" => Some(Level::Info as u8),
            "debug" | "trace" => Some(Level::Debug as u8),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Text,
}

static LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);
static FORMAT: OnceLock<Format> = OnceLock::new();

/// Read `LIMEN_LOG_LEVEL` and `LIMEN_LOG_FORMAT` once. Unknown values are
/// ignored rather than fatal: a bad log level must not stop the gateway.
pub fn init() {
    if let Ok(raw) = std::env::var("LIMEN_LOG_LEVEL") {
        if let Some(level) = Level::parse(&raw) {
            LEVEL.store(level, Ordering::Relaxed);
        }
    }
    let format = match std::env::var("LIMEN_LOG_FORMAT")
        .unwrap_or_else(|_| "auto".to_string())
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "json" => Format::Json,
        "text" => Format::Text,
        _ => {
            if std::io::stdout().is_terminal() {
                Format::Text
            } else {
                Format::Json
            }
        }
    };
    let _ = FORMAT.set(format);
}

pub fn configured_level() -> u8 {
    LEVEL.load(Ordering::Relaxed)
}

/// Name for a numeric level, for log fields that echo the resolved setting.
pub fn level_name(level: u8) -> &'static str {
    match level {
        0 => "off",
        1 => "error",
        2 => "warn",
        3 => "info",
        4 => "debug",
        _ => "unknown",
    }
}

pub fn configured_format() -> Format {
    *FORMAT.get().unwrap_or(&Format::Json)
}

/// Would an event at `level` be emitted under `configured`?
pub fn level_enabled(configured: u8, level: Level) -> bool {
    configured != 0 && (level as u8) <= configured
}

pub fn enabled(level: Level) -> bool {
    level_enabled(configured_level(), level)
}

pub fn event(level: Level, name: &str, fields: Value) {
    if !enabled(level) {
        return;
    }
    println!(
        "{}",
        render(level, name, &fields, configured_format(), now_rfc3339())
    );
}

pub fn info(name: &str, fields: Value) {
    event(Level::Info, name, fields);
}

pub fn warn(name: &str, fields: Value) {
    event(Level::Warn, name, fields);
}

pub fn error(name: &str, fields: Value) {
    event(Level::Error, name, fields);
}

pub fn debug(name: &str, fields: Value) {
    event(Level::Debug, name, fields);
}

/// Render one event. Pure so the format is testable without touching globals.
///
/// `ts`, `level` and `event` are always present and always win over a field of
/// the same name, so a caller cannot accidentally rewrite the envelope.
pub fn render(level: Level, name: &str, fields: &Value, format: Format, ts: String) -> String {
    let mut object: Map<String, Value> = match fields {
        Value::Object(map) => map.clone(),
        Value::Null => Map::new(),
        other => {
            let mut map = Map::new();
            map.insert("detail".into(), other.clone());
            map
        }
    };
    object.insert("ts".into(), Value::String(ts.clone()));
    object.insert("level".into(), Value::String(level.as_str().into()));
    object.insert("event".into(), Value::String(name.into()));
    let object = Value::Object(object);

    match format {
        Format::Json => object.to_string(),
        Format::Text => {
            let mut line = format!("{ts} {:<5} {name}", level.as_str().to_uppercase());
            if let Value::Object(map) = &object {
                for (key, value) in map {
                    if key == "ts" || key == "level" || key == "event" {
                        continue;
                    }
                    line.push(' ');
                    line.push_str(key);
                    line.push('=');
                    line.push_str(&scalar(value));
                }
            }
            line
        }
    }
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "-".into(),
        other => other.to_string(),
    }
}

/// Current time as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn now_rfc3339() -> String {
    format_rfc3339(SystemTime::now())
}

pub fn format_rfc3339(time: SystemTime) -> String {
    let since_epoch = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since_epoch.as_secs() as i64;
    let millis = since_epoch.subsec_millis();
    let days = secs.div_euclid(86_400);
    let seconds_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's `civil_from_days`: days since the Unix epoch to a calendar
/// date, valid for the whole range we care about without pulling in a date crate.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn timestamp_matches_a_known_epoch() {
        let time = UNIX_EPOCH + Duration::from_millis(1_700_000_000_123);
        assert_eq!(format_rfc3339(time), "2023-11-14T22:13:20.123Z");
        assert_eq!(format_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        // Leap day, to exercise the calendar conversion rather than a fast path.
        let leap = UNIX_EPOCH + Duration::from_secs(1_709_164_800);
        assert_eq!(format_rfc3339(leap), "2024-02-29T00:00:00.000Z");
    }

    #[test]
    fn levels_parse_and_filter() {
        assert_eq!(Level::parse("INFO"), Some(3));
        assert_eq!(Level::parse(" warning "), Some(2));
        assert_eq!(Level::parse("off"), Some(0));
        assert_eq!(Level::parse("verbose"), None);

        assert!(level_enabled(Level::Info as u8, Level::Error));
        assert!(level_enabled(Level::Info as u8, Level::Info));
        assert!(!level_enabled(Level::Info as u8, Level::Debug));
        assert!(
            !level_enabled(0, Level::Error),
            "off must silence everything"
        );
        assert!(level_enabled(Level::Debug as u8, Level::Debug));
    }

    #[test]
    fn json_render_is_one_object_with_the_envelope() {
        let line = render(
            Level::Info,
            "http.request",
            &json!({"method": "POST", "status": 200}),
            Format::Json,
            "2026-01-01T00:00:00.000Z".into(),
        );
        assert!(!line.contains('\n'), "one event must be one line");
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["ts"], "2026-01-01T00:00:00.000Z");
        assert_eq!(parsed["level"], "info");
        assert_eq!(parsed["event"], "http.request");
        assert_eq!(parsed["method"], "POST");
        assert_eq!(parsed["status"], 200);
    }

    #[test]
    fn envelope_fields_cannot_be_overwritten_by_payload() {
        let line = render(
            Level::Warn,
            "gateway.start",
            &json!({"level": "debug", "event": "spoofed", "ts": "yesterday"}),
            Format::Json,
            "2026-01-01T00:00:00.000Z".into(),
        );
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["level"], "warn");
        assert_eq!(parsed["event"], "gateway.start");
        assert_eq!(parsed["ts"], "2026-01-01T00:00:00.000Z");
    }

    #[test]
    fn text_render_is_a_single_readable_line() {
        let line = render(
            Level::Error,
            "gateway.shutdown",
            &json!({"reason": "sigterm", "in_flight": 3}),
            Format::Text,
            "2026-01-01T00:00:00.000Z".into(),
        );
        assert!(line.starts_with("2026-01-01T00:00:00.000Z ERROR gateway.shutdown"));
        assert!(line.contains("reason=sigterm"));
        assert!(line.contains("in_flight=3"));
        assert!(!line.contains('\n'));
    }

    #[test]
    fn non_object_payloads_are_wrapped_not_dropped() {
        let line = render(
            Level::Info,
            "custom",
            &json!("just a string"),
            Format::Json,
            "t".into(),
        );
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["detail"], "just a string");
    }
}
