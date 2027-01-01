// IP whitelist: one permanent list (persisted to disk) and one temporary list
// (memory only) with a FIFO entry cap, plus a manual token link on the admin
// port that adds the visitor's source IP to the temporary list.

use crate::api::api_error;
use crate::proxy::AppState;
use axum::{
    body::Body,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path as FsPath;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

// Persisted whitelist file (relative to the working directory).
const WHITELIST_FILE: &str = "ip_whitelist.json";
const DEFAULT_MAX_ENTRIES: usize = 100;
const MAX_ENTRIES_LIMIT: usize = 100_000;

#[derive(Clone, Serialize, Deserialize)]
pub struct WhitelistEntry {
    pub ip: String,
    pub added_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistentWhitelist {
    token: String,
    permanent_entries: Vec<WhitelistEntry>,
    temporary_max_entries: usize,
}

impl Default for PersistentWhitelist {
    fn default() -> Self {
        Self {
            token: String::new(),
            permanent_entries: Vec::new(),
            temporary_max_entries: DEFAULT_MAX_ENTRIES,
        }
    }
}

#[derive(Serialize)]
pub struct WhitelistEntryView {
    pub ip: String,
    pub added_at: String,
}

#[derive(Serialize)]
pub struct WhitelistOverview {
    pub token_set: bool,
    pub permanent_entries: Vec<WhitelistEntryView>,
    pub temporary_entries: Vec<WhitelistEntryView>,
    pub temporary_max_entries: usize,
}

#[derive(Clone)]
struct TemporaryWhitelist {
    max_entries: usize,
    entries: Vec<WhitelistEntry>,
}

#[derive(Deserialize)]
pub struct AddEntryRequest {
    pub ip: String,
}

#[derive(Deserialize)]
pub struct UpdateTemporaryRequest {
    pub max_entries: usize,
}

#[derive(Deserialize)]
pub struct UpdateTokenRequest {
    pub token: String,
}

/// Permanent entries/token (persisted) plus the in-memory temporary list.
pub struct WhitelistState {
    persistent: RwLock<PersistentWhitelist>,
    temporary: RwLock<TemporaryWhitelist>,
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn format_timestamp(secs: i64) -> String {
    crate::logs::format_time_local(secs.max(0) as u64 * 1000)
}

/// Parses an IP literal and normalizes IPv4-mapped IPv6 addresses to IPv4.
fn normalize_ip(raw: &str) -> Option<String> {
    let ip: IpAddr = raw.trim().parse().ok()?;
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    };
    Some(ip.to_string())
}

fn valid_token(token: &str) -> bool {
    token.is_empty()
        || (token.len() <= 64
            && token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
}

fn save_persistent(data: &PersistentWhitelist) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(data).unwrap();
    crate::storage::write_atomic(WHITELIST_FILE, json.as_bytes(), true)
}

fn collect_entry(
    value: &serde_json::Value,
    entries: &mut Vec<WhitelistEntry>,
    seen: &mut HashSet<String>,
) {
    if let Ok(entry) = serde_json::from_value::<WhitelistEntry>(value.clone()) {
        if seen.insert(entry.ip.clone()) {
            entries.push(entry);
        }
    }
}

/// Migrates the older array file formats (plain entry list or grouped list).
fn migrate_array_entries(items: &[serde_json::Value]) -> Vec<WhitelistEntry> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if let Some(list) = obj.get("entries").and_then(|v| v.as_array()) {
            // Older grouped format: keep permanent groups' entries, skip
            // temporary groups which were never meant to persist.
            if obj.get("kind").and_then(|v| v.as_str()) == Some("temporary") {
                continue;
            }
            for entry in list {
                collect_entry(entry, &mut entries, &mut seen);
            }
        } else if obj.contains_key("ip") {
            collect_entry(item, &mut entries, &mut seen);
        }
    }
    entries
}

/// Loads persisted data; also migrates older array file formats.
fn load_persistent() -> Result<PersistentWhitelist, String> {
    if !FsPath::new(WHITELIST_FILE).exists() {
        return Ok(PersistentWhitelist::default());
    }
    let raw = fs::read_to_string(WHITELIST_FILE)
        .map_err(|e| format!("failed to read {WHITELIST_FILE}: {e}"))?;
    if raw.trim().is_empty() {
        return Ok(PersistentWhitelist::default());
    }
    let value: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("failed to parse {WHITELIST_FILE}: {e}"))?;
    if let Some(items) = value.as_array() {
        return Ok(PersistentWhitelist {
            token: String::new(),
            permanent_entries: migrate_array_entries(items),
            temporary_max_entries: DEFAULT_MAX_ENTRIES,
        });
    }
    if value.is_object() {
        let mut store: PersistentWhitelist = serde_json::from_value(value)
            .map_err(|e| format!("failed to parse {WHITELIST_FILE}: {e}"))?;
        store.token = store.token.trim().to_string();
        if !valid_token(&store.token) {
            store.token = String::new();
        }
        if store.temporary_max_entries == 0 || store.temporary_max_entries > MAX_ENTRIES_LIMIT {
            store.temporary_max_entries = DEFAULT_MAX_ENTRIES;
        }
        let mut seen = HashSet::new();
        store
            .permanent_entries
            .retain(|e| seen.insert(e.ip.clone()));
        return Ok(store);
    }
    Err(format!(
        "failed to parse {WHITELIST_FILE}: unexpected format"
    ))
}

fn to_views(entries: Vec<WhitelistEntry>) -> Vec<WhitelistEntryView> {
    entries
        .into_iter()
        .map(|e| WhitelistEntryView {
            ip: e.ip,
            added_at: format_timestamp(e.added_at),
        })
        .collect()
}

impl WhitelistState {
    /// Loads permanent entries/token and the temporary entry cap from disk;
    /// temporary entries themselves start empty.
    pub fn load_or_init() -> Result<Self, String> {
        let persistent = load_persistent()?;
        let max_entries = persistent.temporary_max_entries;
        Ok(Self {
            persistent: RwLock::new(persistent),
            temporary: RwLock::new(TemporaryWhitelist {
                max_entries,
                entries: Vec::new(),
            }),
        })
    }

    pub fn token(&self) -> String {
        self.persistent.read().unwrap().token.clone()
    }

    pub fn overview(&self) -> WhitelistOverview {
        let persistent = self.persistent.read().unwrap().clone();
        let temporary = self.temporary.read().unwrap();
        WhitelistOverview {
            token_set: !persistent.token.is_empty(),
            permanent_entries: to_views(persistent.permanent_entries),
            temporary_entries: to_views(temporary.entries.clone()),
            temporary_max_entries: temporary.max_entries,
        }
    }

    /// Returns true when `peer` is listed in the permanent or temporary list.
    pub fn is_whitelisted(&self, peer: IpAddr) -> bool {
        let Some(ip) = normalize_ip(&peer.to_string()) else {
            return false;
        };
        if self
            .persistent
            .read()
            .unwrap()
            .permanent_entries
            .iter()
            .any(|e| e.ip == ip)
        {
            return true;
        }
        self.temporary
            .read()
            .unwrap()
            .entries
            .iter()
            .any(|e| e.ip == ip)
    }

    fn add_permanent(&self, ip: String, now: i64) -> Result<(), &'static str> {
        let mut persistent = self.persistent.write().unwrap();
        if persistent.permanent_entries.iter().any(|e| e.ip == ip) {
            return Ok(());
        }
        let mut candidate = persistent.clone();
        candidate
            .permanent_entries
            .push(WhitelistEntry { ip, added_at: now });
        if let Err(e) = save_persistent(&candidate) {
            tracing::error!("failed to persist {WHITELIST_FILE}: {}", e);
            return Err("save_failed");
        }
        *persistent = candidate;
        Ok(())
    }

    fn delete_permanent(&self, ip: &str) -> Result<(), &'static str> {
        let mut persistent = self.persistent.write().unwrap();
        let Some(pos) = persistent.permanent_entries.iter().position(|e| e.ip == ip) else {
            return Err("whitelist_entry_not_found");
        };
        let mut candidate = persistent.clone();
        candidate.permanent_entries.remove(pos);
        if let Err(e) = save_persistent(&candidate) {
            tracing::error!("failed to persist {WHITELIST_FILE}: {}", e);
            return Err("save_failed");
        }
        *persistent = candidate;
        Ok(())
    }

    fn set_token(&self, token: String) -> Result<(), &'static str> {
        let token = token.trim().to_string();
        if !valid_token(&token) {
            return Err("whitelist_token_invalid");
        }
        let mut persistent = self.persistent.write().unwrap();
        if persistent.token == token {
            return Ok(());
        }
        let mut candidate = persistent.clone();
        candidate.token = token;
        if let Err(e) = save_persistent(&candidate) {
            tracing::error!("failed to persist {WHITELIST_FILE}: {}", e);
            return Err("save_failed");
        }
        *persistent = candidate;
        Ok(())
    }

    fn add_temporary(&self, ip: String, now: i64) -> Result<bool, &'static str> {
        if self
            .persistent
            .read()
            .unwrap()
            .permanent_entries
            .iter()
            .any(|e| e.ip == ip)
        {
            return Ok(false);
        }
        let mut temporary = self.temporary.write().unwrap();
        if temporary.entries.iter().any(|e| e.ip == ip) {
            return Ok(false);
        }
        let added_ip = ip.clone();
        temporary.entries.push(WhitelistEntry { ip, added_at: now });
        let limit = temporary.max_entries.max(1);
        while temporary.entries.len() > limit {
            let evicted = temporary.entries.remove(0);
            tracing::info!(
                "ip whitelist: temporary list full ({}), added {} and evicted oldest {}",
                limit,
                added_ip,
                evicted.ip
            );
        }
        Ok(true)
    }

    fn delete_temporary(&self, ip: &str) -> Result<(), &'static str> {
        let mut temporary = self.temporary.write().unwrap();
        let Some(pos) = temporary.entries.iter().position(|e| e.ip == ip) else {
            return Err("whitelist_entry_not_found");
        };
        temporary.entries.remove(pos);
        Ok(())
    }

    fn set_temporary_max_entries(&self, limit: usize) -> Result<(), &'static str> {
        let mut persistent = self.persistent.write().unwrap();
        let mut candidate = persistent.clone();
        candidate.temporary_max_entries = limit;
        if let Err(e) = save_persistent(&candidate) {
            tracing::error!("failed to persist {WHITELIST_FILE}: {}", e);
            return Err("save_failed");
        }
        let mut temporary = self.temporary.write().unwrap();
        *persistent = candidate;
        temporary.max_entries = limit;
        let excess = temporary.entries.len().saturating_sub(limit);
        if excess > 0 {
            temporary.entries.drain(0..excess);
        }
        Ok(())
    }
}

pub async fn get_overview(State(state): State<AppState>) -> Json<WhitelistOverview> {
    Json(state.ip_whitelist.overview())
}

pub async fn add_permanent_entry(
    State(state): State<AppState>,
    Json(req): Json<AddEntryRequest>,
) -> Response<Body> {
    let Some(ip) = normalize_ip(&req.ip) else {
        return api_error(StatusCode::BAD_REQUEST, "whitelist_ip_invalid");
    };
    if let Err(code) = state.ip_whitelist.add_permanent(ip.clone(), now_secs()) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, code);
    }
    tracing::info!("ip whitelist: manually added {} to permanent list", ip);
    (StatusCode::OK, Json(state.ip_whitelist.overview())).into_response()
}

pub async fn delete_permanent_entry(
    State(state): State<AppState>,
    Path(ip): Path<String>,
) -> Response<Body> {
    let Some(ip) = normalize_ip(&ip) else {
        return api_error(StatusCode::NOT_FOUND, "whitelist_entry_not_found");
    };
    if let Err(code) = state.ip_whitelist.delete_permanent(&ip) {
        let status = if code == "whitelist_entry_not_found" {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        return api_error(status, code);
    }
    tracing::info!("ip whitelist: removed {} from permanent list", ip);
    (StatusCode::OK, Json(state.ip_whitelist.overview())).into_response()
}

pub async fn add_temporary_entry(
    State(state): State<AppState>,
    Json(req): Json<AddEntryRequest>,
) -> Response<Body> {
    let Some(ip) = normalize_ip(&req.ip) else {
        return api_error(StatusCode::BAD_REQUEST, "whitelist_ip_invalid");
    };
    match state.ip_whitelist.add_temporary(ip.clone(), now_secs()) {
        Ok(true) => tracing::info!("ip whitelist: manually added {} to temporary list", ip),
        Ok(false) => tracing::info!(
            "ip whitelist: {} already whitelisted, skipped temporary add",
            ip
        ),
        Err(code) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, code),
    }
    (StatusCode::OK, Json(state.ip_whitelist.overview())).into_response()
}

pub async fn delete_temporary_entry(
    State(state): State<AppState>,
    Path(ip): Path<String>,
) -> Response<Body> {
    let Some(ip) = normalize_ip(&ip) else {
        return api_error(StatusCode::NOT_FOUND, "whitelist_entry_not_found");
    };
    if let Err(code) = state.ip_whitelist.delete_temporary(&ip) {
        return api_error(StatusCode::NOT_FOUND, code);
    }
    tracing::info!("ip whitelist: removed {} from temporary list", ip);
    (StatusCode::OK, Json(state.ip_whitelist.overview())).into_response()
}

pub async fn update_temporary(
    State(state): State<AppState>,
    Json(req): Json<UpdateTemporaryRequest>,
) -> Response<Body> {
    if req.max_entries == 0 || req.max_entries > MAX_ENTRIES_LIMIT {
        return api_error(StatusCode::BAD_REQUEST, "whitelist_max_entries_invalid");
    }
    if let Err(code) = state
        .ip_whitelist
        .set_temporary_max_entries(req.max_entries)
    {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, code);
    }
    tracing::info!(
        "ip whitelist: temporary max entries set to {}",
        req.max_entries
    );
    (StatusCode::OK, Json(state.ip_whitelist.overview())).into_response()
}

pub async fn update_token(
    State(state): State<AppState>,
    Json(req): Json<UpdateTokenRequest>,
) -> Response<Body> {
    if let Err(code) = state.ip_whitelist.set_token(req.token) {
        let status = if code == "whitelist_token_invalid" {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        return api_error(status, code);
    }
    tracing::info!("ip whitelist: token link updated");
    (StatusCode::OK, Json(state.ip_whitelist.overview())).into_response()
}

/// Authenticated link on the admin port: GET /api/addip/:token adds the request
/// source IP to the temporary whitelist when the token matches the configured
/// one.
pub async fn addip_by_token(
    State(state): State<AppState>,
    Path(token): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response<Body> {
    // Behind the local reverse proxy the TCP peer is loopback; reuse the same
    // trusted client-IP resolution as auth (X-Forwarded-For is only honored for
    // loopback peers, since proxy_to overwrites any client-supplied value).
    let source_ip = crate::auth::client_ip(&headers, peer);
    let configured = state.ip_whitelist.token();
    if configured.is_empty() || token != configured {
        tracing::warn!("ip whitelist: token link rejected from {}", source_ip);
        return api_error(StatusCode::FORBIDDEN, "whitelist_token_invalid");
    }
    let Some(ip) = normalize_ip(&source_ip.to_string()) else {
        return api_error(StatusCode::BAD_REQUEST, "whitelist_ip_invalid");
    };
    let added = match state.ip_whitelist.add_temporary(ip.clone(), now_secs()) {
        Ok(added) => added,
        Err(code) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, code),
    };
    if !added {
        tracing::info!(
            "ip whitelist: {} already whitelisted, skipped token link add",
            ip
        );
        return (StatusCode::OK, "IP already in whitelist").into_response();
    }
    tracing::info!(
        "ip whitelist: {} added to temporary list via token link",
        ip
    );
    (StatusCode::OK, "IP added to temporary whitelist").into_response()
}
