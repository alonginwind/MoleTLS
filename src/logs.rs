// In-memory log storage shared by connection, ACME and STUN logs.

use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum number of log entries kept per key (oldest evicted first).
pub const MAX_LOG_ENTRIES: usize = 1000;

/// Rule key used for requests that matched no sub-rule and got the default action.
pub const DEFAULT_RULE_KEY: &str = "";

#[derive(Clone, Serialize)]
pub struct ConnectionLog {
    pub time: String,
    pub client_ip: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: u64,
    // Extra detail for connection-level events (e.g. TLS handshake errors).
    pub note: String,
}

/// Level-tagged message entry used by ACME and STUN logs.
#[derive(Clone, Serialize)]
pub struct LogEntry {
    pub time: String,
    pub level: String,
    pub message: String,
}

pub fn log_entry(level: &str, message: String) -> LogEntry {
    LogEntry {
        time: format_time_local(now_millis()),
        level: level.to_string(),
        message,
    }
}

/// Bounded in-memory log buffer keyed by `K`, keeping the newest
/// `MAX_LOG_ENTRIES` entries per key.
pub struct LogBuffer<K, T> {
    entries: Mutex<HashMap<K, VecDeque<T>>>,
}

impl<K, T> Default for LogBuffer<K, T> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl<K: Eq + Hash + Clone, T: Clone> LogBuffer<K, T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an entry for `key`, evicting the oldest beyond the cap.
    pub fn push(&self, key: &K, entry: T) {
        let mut map = self.entries.lock().unwrap();
        let list = map.entry(key.clone()).or_default();
        if list.len() >= MAX_LOG_ENTRIES {
            list.pop_front();
        }
        list.push_back(entry);
    }

    /// Returns a key's entries, newest first.
    pub fn list(&self, key: &K) -> Vec<T> {
        let map = self.entries.lock().unwrap();
        map.get(key)
            .map(|list| list.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear(&self, key: &K) {
        self.entries.lock().unwrap().remove(key);
    }

    pub fn retain_keys(&self, mut keep: impl FnMut(&K) -> bool) {
        self.entries.lock().unwrap().retain(|k, _| keep(k));
    }
}

#[derive(Default)]
pub struct LogStore {
    entries: LogBuffer<(String, String), ConnectionLog>,
}

impl LogStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a log entry for a rule, evicting the oldest beyond the cap.
    pub fn record(&self, service: &str, rule: &str, log: ConnectionLog) {
        self.entries
            .push(&(service.to_string(), rule.to_string()), log);
    }

    /// Returns a rule's entries, newest first.
    pub fn list(&self, service: &str, rule: &str) -> Vec<ConnectionLog> {
        self.entries
            .list(&(service.to_string(), rule.to_string()))
    }

    pub fn clear(&self, service: &str, rule: &str) {
        self.entries
            .clear(&(service.to_string(), rule.to_string()));
    }

    pub fn remove_service(&self, service: &str) {
        self.entries.retain_keys(|(s, _)| s != service);
    }
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// OpenWrt/BusyBox keeps the timezone in `/etc/TZ`, which musl's
/// `localtime_r` ignores. Export it as `TZ` before the async runtime starts.
pub fn init_timezone() {
    #[cfg(unix)]
    {
        if std::env::var_os("TZ").is_some() {
            return;
        }
        if let Ok(tz) = std::fs::read_to_string("/etc/TZ") {
            let tz = tz.trim();
            if !tz.is_empty() {
                std::env::set_var("TZ", tz);
            }
        }
    }
}

/// Formats epoch milliseconds as `YYYY-MM-DD HH:MM:SS` in the local time zone
/// of the device running the service. Falls back to UTC if conversion fails.
pub fn format_time_local(epoch_ms: u64) -> String {
    let secs = (epoch_ms / 1000) as _;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ptr = unsafe { libc::localtime_r(&secs, &mut tm) };
    if ptr.is_null() {
        return format_time_utc(epoch_ms);
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// Formats epoch milliseconds as `YYYY-MM-DD HH:MM:SS` (UTC).
pub fn format_time_utc(epoch_ms: u64) -> String {
    let secs = (epoch_ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (hour, minute, second) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        year, month, day, hour, minute, second
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_time_utc_formats_known_timestamps() {
        assert_eq!(format_time_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_time_utc(1_000), "1970-01-01 00:00:01");
        assert_eq!(format_time_utc(1_700_000_000_000), "2023-11-14 22:13:20");
        assert_eq!(format_time_utc(1_709_164_800_000), "2024-02-29 00:00:00");
    }

    #[test]
    fn format_time_local_keeps_datetime_shape() {
        let formatted = format_time_local(0);
        assert_eq!(formatted.len(), 19);
        assert_eq!(&formatted[4..5], "-");
        assert_eq!(&formatted[7..8], "-");
        assert_eq!(&formatted[10..11], " ");
        assert_eq!(&formatted[13..14], ":");
        assert_eq!(&formatted[16..17], ":");
        let digits = |range: std::ops::Range<usize>| {
            formatted.as_bytes()[range]
                .iter()
                .all(|b| b.is_ascii_digit())
        };
        assert!(digits(0..4));
        assert!(digits(5..7));
        assert!(digits(8..10));
        assert!(digits(11..13));
        assert!(digits(14..16));
        assert!(digits(17..19));
    }
}
