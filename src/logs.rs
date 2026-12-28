// In-memory connection logs per web-service sub-rule.

use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum number of log entries kept per rule (oldest evicted first).
pub const MAX_LOGS_PER_RULE: usize = 1000;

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

#[derive(Default)]
pub struct LogStore {
    entries: Mutex<HashMap<(String, String), VecDeque<ConnectionLog>>>,
}

impl LogStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a log entry for a rule, evicting the oldest beyond the cap.
    pub fn record(&self, service: &str, rule: &str, log: ConnectionLog) {
        let mut map = self.entries.lock().unwrap();
        let list = map
            .entry((service.to_string(), rule.to_string()))
            .or_default();
        if list.len() >= MAX_LOGS_PER_RULE {
            list.pop_front();
        }
        list.push_back(log);
    }

    /// Returns a rule's entries, newest first.
    pub fn list(&self, service: &str, rule: &str) -> Vec<ConnectionLog> {
        let map = self.entries.lock().unwrap();
        map.get(&(service.to_string(), rule.to_string()))
            .map(|list| list.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear(&self, service: &str, rule: &str) {
        self.entries
            .lock()
            .unwrap()
            .remove(&(service.to_string(), rule.to_string()));
    }

    pub fn remove_service(&self, service: &str) {
        self.entries
            .lock()
            .unwrap()
            .retain(|(s, _), _| s != service);
    }
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Formats epoch milliseconds as `YYYY-MM-DD HH:MM:SS` in the local time zone
/// of the device running the service. Falls back to UTC if conversion fails.
pub fn format_time_local(epoch_ms: u64) -> String {
    let secs = (epoch_ms / 1000) as libc::time_t;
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
