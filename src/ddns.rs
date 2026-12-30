// DDNS: periodically probe the public IPv4 address over HTTPS and keep
// Cloudflare A records in sync, updating only when the record differs.

use crate::api::api_error;
use crate::dns::cloudflare;
use crate::dns::settings::{DnsProviderKind, DnsState};
use crate::logs::{format_time_local, log_entry, now_millis, LogBuffer, LogEntry};
use crate::proxy::AppState;
use crate::storage::write_atomic;
use axum::{
    body::Body,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::sync::RwLock;
use std::time::Duration;

const DDNS_FILE: &str = "ddns.json";
const DDNS_PROBES_FILE: &str = "ddns_probes.json";
const CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

// Default public IP echo endpoints; the first valid IPv4 response wins.
const DEFAULT_IP_PROBES: &[&str] = &[
    "https://api.ipify.org",
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://ipv4.icanhazip.com",
];

fn default_probes() -> Vec<String> {
    DEFAULT_IP_PROBES.iter().map(|s| s.to_string()).collect()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DdnsRecord {
    pub domain: String,
    pub proxied: bool,
    pub enabled: bool,
}

#[derive(Clone, Default)]
struct DdnsRuntime {
    checking: bool,
    public_ip: Option<String>,
    record_ip: Option<String>,
    synced_proxied: Option<bool>,
    zone_id: Option<String>,
    record_id: Option<String>,
    last_synced: Option<String>,
    error: Option<String>,
}

pub struct DdnsState {
    records: RwLock<Vec<DdnsRecord>>,
    probes: RwLock<Vec<String>>,
    runtime: RwLock<HashMap<String, DdnsRuntime>>,
    logs: LogBuffer<String, LogEntry>,
}

#[derive(Serialize)]
pub struct DdnsView {
    pub domain: String,
    pub proxied: bool,
    pub enabled: bool,
    pub status: &'static str,
    pub public_ip: Option<String>,
    pub record_ip: Option<String>,
    pub last_synced: Option<String>,
    pub error: Option<String>,
}

#[derive(Deserialize)]
pub struct AddRecordRequest {
    pub domain: String,
    pub proxied: bool,
}

#[derive(Deserialize)]
pub struct UpdateRecordRequest {
    pub enabled: Option<bool>,
    pub proxied: Option<bool>,
}

#[derive(Deserialize)]
pub struct UpdateProbesRequest {
    pub probes: Vec<String>,
}

fn record_status(record: &DdnsRecord, runtime: &DdnsRuntime) -> &'static str {
    if !record.enabled {
        "disabled"
    } else if runtime.checking {
        "checking"
    } else if runtime.error.is_some() {
        "error"
    } else if runtime.record_ip.is_some() {
        "synced"
    } else {
        "pending"
    }
}

impl DdnsState {
    pub fn new() -> Self {
        let records = load_records();
        let mut runtime = HashMap::new();
        for record in &records {
            runtime.insert(record.domain.clone(), DdnsRuntime::default());
        }
        Self {
            records: RwLock::new(records),
            probes: RwLock::new(load_probes()),
            runtime: RwLock::new(runtime),
            logs: LogBuffer::new(),
        }
    }

    fn record_log(&self, domain: &str, level: &str, message: String) {
        match level {
            "warn" => tracing::warn!("DDNS {}: {}", domain, message),
            "error" => tracing::error!("DDNS {}: {}", domain, message),
            _ => tracing::info!("DDNS {}: {}", domain, message),
        }
        self.logs
            .push(&domain.to_string(), log_entry(level, message));
    }

    fn list_logs(&self, domain: &str) -> Vec<LogEntry> {
        self.logs.list(&domain.to_string())
    }

    fn clear_logs(&self, domain: &str) {
        self.logs.clear(&domain.to_string());
    }

    fn exists(&self, domain: &str) -> bool {
        self.records
            .read()
            .unwrap()
            .iter()
            .any(|r| r.domain == domain)
    }

    fn probes(&self) -> Vec<String> {
        let probes = self.probes.read().unwrap();
        if probes.is_empty() {
            default_probes()
        } else {
            probes.clone()
        }
    }

    fn update_probes(&self, raw: Vec<String>) -> Result<Vec<String>, &'static str> {
        let probes = normalize_probe_list(raw)?;
        let save_result = {
            let mut stored = self.probes.write().unwrap();
            let result = save_probes(&probes);
            if result.is_ok() {
                *stored = probes.clone();
            }
            result
        };
        if save_result.is_err() {
            return Err("save_failed");
        }
        Ok(probes)
    }

    fn views(&self) -> Vec<DdnsView> {
        let records = self.records.read().unwrap().clone();
        let runtime = self.runtime.read().unwrap();
        records
            .iter()
            .map(|record| {
                let rt = runtime.get(&record.domain).cloned().unwrap_or_default();
                DdnsView {
                    domain: record.domain.clone(),
                    proxied: record.proxied,
                    enabled: record.enabled,
                    status: record_status(record, &rt),
                    public_ip: rt.public_ip,
                    record_ip: rt.record_ip,
                    last_synced: rt.last_synced,
                    error: rt.error,
                }
            })
            .collect()
    }

    fn add(&self, req: AddRecordRequest) -> Result<DdnsView, &'static str> {
        let Some(domain) = normalize_record_domain(&req.domain) else {
            return Err("domain_invalid");
        };
        let record = DdnsRecord {
            domain: domain.clone(),
            proxied: req.proxied,
            enabled: true,
        };
        let save_result = {
            let mut records = self.records.write().unwrap();
            if records.iter().any(|r| r.domain == domain) {
                return Err("record_exists");
            }
            let mut updated = records.clone();
            updated.push(record.clone());
            let result = save_records(&updated);
            if result.is_ok() {
                *records = updated;
            }
            result
        };
        if save_result.is_err() {
            return Err("save_failed");
        }
        self.runtime
            .write()
            .unwrap()
            .insert(domain.clone(), DdnsRuntime::default());
        self.views()
            .into_iter()
            .find(|v| v.domain == domain)
            .ok_or("save_failed")
    }

    fn update(
        &self,
        domain: &str,
        req: UpdateRecordRequest,
    ) -> Result<Vec<DdnsView>, &'static str> {
        let save_result = {
            let mut records = self.records.write().unwrap();
            let Some(pos) = records.iter().position(|r| r.domain == domain) else {
                return Err("record_not_found");
            };
            let mut updated = records.clone();
            let record = &mut updated[pos];
            if let Some(enabled) = req.enabled {
                record.enabled = enabled;
            }
            if let Some(proxied) = req.proxied {
                record.proxied = proxied;
            }
            let result = save_records(&updated);
            if result.is_ok() {
                *records = updated;
            }
            result
        };
        if save_result.is_err() {
            return Err("save_failed");
        }
        Ok(self.views())
    }

    fn delete(&self, domain: &str) -> Result<Vec<DdnsView>, &'static str> {
        let save_result = {
            let mut records = self.records.write().unwrap();
            let Some(pos) = records.iter().position(|r| r.domain == domain) else {
                return Err("record_not_found");
            };
            let mut updated = records.clone();
            updated.remove(pos);
            let result = save_records(&updated);
            if result.is_ok() {
                *records = updated;
            }
            result
        };
        if save_result.is_err() {
            return Err("save_failed");
        }
        self.runtime.write().unwrap().remove(domain);
        self.clear_logs(domain);
        Ok(self.views())
    }
}

/// Lower-cases and validates a DNS hostname for an A record (wildcards allowed).
fn normalize_record_domain(raw: &str) -> Option<String> {
    crate::acme::normalize_domain(raw)
}

fn load_records() -> Vec<DdnsRecord> {
    match fs::read_to_string(DDNS_FILE) {
        Ok(raw) => match serde_json::from_str::<Vec<DdnsRecord>>(&raw) {
            Ok(records) => records,
            Err(e) => {
                tracing::error!("failed to parse {DDNS_FILE}: {e}; starting with no records");
                Vec::new()
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            tracing::error!("failed to read {DDNS_FILE}: {e}; starting with no records");
            Vec::new()
        }
    }
}

fn save_records(records: &[DdnsRecord]) -> std::io::Result<()> {
    let data = serde_json::to_string_pretty(records).unwrap();
    write_atomic(DDNS_FILE, data.as_bytes(), true)
}

fn load_probes() -> Vec<String> {
    match fs::read_to_string(DDNS_PROBES_FILE) {
        Ok(raw) => match serde_json::from_str::<Vec<String>>(&raw) {
            Ok(probes) if !probes.is_empty() => probes,
            Ok(_) => default_probes(),
            Err(e) => {
                tracing::error!(
                    "failed to parse {DDNS_PROBES_FILE}: {e}; using default probe endpoints"
                );
                default_probes()
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => default_probes(),
        Err(e) => {
            tracing::error!(
                "failed to read {DDNS_PROBES_FILE}: {e}; using default probe endpoints"
            );
            default_probes()
        }
    }
}

fn save_probes(probes: &[String]) -> std::io::Result<()> {
    let data = serde_json::to_string_pretty(probes).unwrap();
    write_atomic(DDNS_PROBES_FILE, data.as_bytes(), true)
}

fn normalize_probe_url(raw: &str) -> Option<String> {
    let url = raw.trim();
    if url.is_empty() || url.chars().any(char::is_whitespace) {
        return None;
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    if rest.is_empty() || rest.starts_with('/') {
        return None;
    }
    Some(url.to_string())
}

fn normalize_probe_list(raw: Vec<String>) -> Result<Vec<String>, &'static str> {
    let mut probes: Vec<String> = Vec::new();
    for item in raw {
        if item.trim().is_empty() {
            continue;
        }
        let Some(url) = normalize_probe_url(&item) else {
            return Err("probe_url_invalid");
        };
        if !probes.contains(&url) {
            probes.push(url);
        }
    }
    if probes.is_empty() {
        return Err("probes_required");
    }
    Ok(probes)
}

/// Extracts the IPv4 address from an echo endpoint response body.
///
/// Accepts a body that is just an IPv4 address (e.g. api.ipify.org) or a
/// key=value trace response containing an `ip=` line (e.g. cdn-cgi/trace).
fn parse_probe_body(body: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = body.trim().parse::<Ipv4Addr>() {
        return Some(ip);
    }
    body.lines()
        .find_map(|line| line.strip_prefix("ip="))
        .and_then(|raw| raw.trim().parse::<Ipv4Addr>().ok())
}

async fn probe_public_ip(url: &str) -> Result<Ipv4Addr, String> {
    let resp = tokio::time::timeout(PROBE_TIMEOUT, crate::dns::http_client().get(url).send())
        .await
        .map_err(|_| format!("{url}: request timed out"))?
        .map_err(|e| format!("{url}: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("{url}: HTTP {}", status.as_u16()));
    }
    let body = tokio::time::timeout(PROBE_TIMEOUT, resp.text())
        .await
        .map_err(|_| format!("{url}: response timed out"))?
        .map_err(|e| format!("{url}: failed to read response: {e}"))?;
    parse_probe_body(&body).ok_or_else(|| format!("{url}: no IPv4 address in response"))
}

/// Tries each probe endpoint in order until one returns a valid IPv4 address.
async fn detect_public_ip(probes: &[String]) -> Result<Ipv4Addr, String> {
    let mut errors = Vec::new();
    for url in probes {
        match probe_public_ip(url).await {
            Ok(ip) => return Ok(ip),
            Err(e) => errors.push(e),
        }
    }
    Err(errors.join("; "))
}

/// Starts a background check for `domain` unless one is already running.
/// `force` bypasses the local unchanged-state shortcut (manual "check now").
pub fn trigger_check(state: AppState, domain: String, force: bool) -> Result<(), &'static str> {
    {
        let records = state.ddns.records.read().unwrap();
        let Some(record) = records.iter().find(|r| r.domain == domain) else {
            return Err("record_not_found");
        };
        if !record.enabled {
            return Err("record_disabled");
        }
    }
    {
        let mut runtime = state.ddns.runtime.write().unwrap();
        let entry = runtime.entry(domain.clone()).or_default();
        if entry.checking {
            return Err("already_checking");
        }
        entry.checking = true;
    }
    tokio::spawn(async move {
        let result = run_check(&state.ddns, &state.dns, &domain, force).await;
        let still_exists = state
            .ddns
            .records
            .read()
            .unwrap()
            .iter()
            .any(|r| r.domain == domain);
        let mut runtime = state.ddns.runtime.write().unwrap();
        if still_exists {
            let entry = runtime.entry(domain).or_default();
            entry.checking = false;
            if let Err(error) = result {
                entry.error = Some(error);
            }
        } else {
            runtime.remove(&domain);
        }
    });
    Ok(())
}

async fn run_check(
    state: &DdnsState,
    dns_settings: &DnsState,
    domain: &str,
    force: bool,
) -> Result<(), String> {
    let record = {
        let records = state.records.read().unwrap();
        records.iter().find(|r| r.domain == domain).cloned()
    };
    let Some(record) = record else {
        return Err("record_not_found".to_string());
    };
    let Some(entry) = dns_settings.provider_for(&record.domain) else {
        let message = format!("No DNS provider configured for {}", record.domain);
        state.record_log(domain, "warn", message.clone());
        return Err(message);
    };
    let token = match entry.provider {
        DnsProviderKind::Cloudflare => entry.cf_api_token.trim().to_string(),
    };
    if token.is_empty() {
        let message = "Cloudflare API token is not configured".to_string();
        state.record_log(domain, "warn", message.clone());
        return Err(message);
    }

    let ip = match detect_public_ip(&state.probes()).await {
        Ok(ip) => ip.to_string(),
        Err(e) => {
            state.record_log(domain, "warn", format!("public IP detection failed: {e}"));
            return Err(format!("public IP detection failed: {e}"));
        }
    };
    {
        let mut runtime = state.runtime.write().unwrap();
        runtime.entry(record.domain.clone()).or_default().public_ip = Some(ip.clone());
    }

    // Sync only when the locally known state differs: the first check after
    // startup (nothing known yet), a new public IP, a changed proxied flag, or
    // a retry after a failed sync. Unchanged rounds make no Cloudflare API
    // requests at all.
    let (synced_ip, synced_proxied) = {
        let runtime = state.runtime.read().unwrap();
        runtime
            .get(&record.domain)
            .map(|rt| (rt.record_ip.clone(), rt.synced_proxied))
            .unwrap_or((None, None))
    };
    if !force && synced_ip.as_deref() == Some(ip.as_str()) && synced_proxied == Some(record.proxied)
    {
        let mut runtime = state.runtime.write().unwrap();
        runtime.entry(record.domain.clone()).or_default().error = None;
        return Ok(());
    }

    let now = format_time_local(now_millis());
    // Fast path: when zone/record ids from a previous sync are known, push the
    // change with a direct PUT and no Cloudflare reads.
    let cached = {
        let runtime = state.runtime.read().unwrap();
        runtime
            .get(&record.domain)
            .map(|rt| (rt.zone_id.clone(), rt.record_id.clone()))
            .unwrap_or((None, None))
    };
    if let (Some(zone_id), Some(record_id)) = cached {
        match cloudflare::save_a_record(
            &token,
            &zone_id,
            Some(&record_id),
            &record.domain,
            &ip,
            record.proxied,
        )
        .await
        {
            Ok(_) => {
                mark_synced(
                    state,
                    domain,
                    &ip,
                    record.proxied,
                    &now,
                    &zone_id,
                    Some(&record_id),
                );
                state.record_log(domain, "info", format!("A record updated: {ip}"));
                return Ok(());
            }
            Err(_) => {
                // Cached ids may be stale (record deleted or recreated); clear
                // them and fall back to rediscovering the record below.
                let mut runtime = state.runtime.write().unwrap();
                let entry = runtime.entry(record.domain.clone()).or_default();
                entry.zone_id = None;
                entry.record_id = None;
            }
        }
    }

    let zone_id = match cloudflare::find_zone_id(&token, &record.domain).await {
        Ok(id) => id,
        Err(e) => {
            state.record_log(domain, "warn", e.clone());
            return Err(e);
        }
    };
    let existing = match cloudflare::list_a_records(&token, &zone_id, &record.domain).await {
        Ok(list) => list,
        Err(e) => {
            state.record_log(domain, "warn", e.clone());
            return Err(e);
        }
    };

    match existing.first() {
        Some(current) if current.content == ip && current.proxied == record.proxied => {
            mark_synced(
                state,
                domain,
                &current.content,
                record.proxied,
                &now,
                &zone_id,
                Some(&current.id),
            );
            Ok(())
        }
        Some(current) => {
            let record_id = current.id.clone();
            if let Err(e) = cloudflare::save_a_record(
                &token,
                &zone_id,
                Some(&record_id),
                &record.domain,
                &ip,
                record.proxied,
            )
            .await
            {
                state.record_log(domain, "warn", e.clone());
                return Err(e);
            }
            mark_synced(
                state,
                domain,
                &ip,
                record.proxied,
                &now,
                &zone_id,
                Some(&record_id),
            );
            state.record_log(
                domain,
                "info",
                format!("A record updated: {} -> {}", current.content, ip),
            );
            Ok(())
        }
        None => {
            let created = match cloudflare::save_a_record(
                &token,
                &zone_id,
                None,
                &record.domain,
                &ip,
                record.proxied,
            )
            .await
            {
                Ok(id) => id,
                Err(e) => {
                    state.record_log(domain, "warn", e.clone());
                    return Err(e);
                }
            };
            mark_synced(
                state,
                domain,
                &ip,
                record.proxied,
                &now,
                &zone_id,
                created.as_deref(),
            );
            state.record_log(
                domain,
                "info",
                format!("A record created: {} -> {}", record.domain, ip),
            );
            Ok(())
        }
    }
}

fn mark_synced(
    state: &DdnsState,
    domain: &str,
    ip: &str,
    proxied: bool,
    now: &str,
    zone_id: &str,
    record_id: Option<&str>,
) {
    let mut runtime = state.runtime.write().unwrap();
    let entry = runtime.entry(domain.to_string()).or_default();
    entry.public_ip = Some(ip.to_string());
    entry.record_ip = Some(ip.to_string());
    entry.synced_proxied = Some(proxied);
    entry.zone_id = Some(zone_id.to_string());
    if let Some(id) = record_id {
        entry.record_id = Some(id.to_string());
    }
    entry.last_synced = Some(now.to_string());
    entry.error = None;
}

/// Background task: checks every enabled record immediately, then every 5 minutes.
pub async fn run_loop(state: AppState) {
    let mut interval = tokio::time::interval(CHECK_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let domains: Vec<String> = state
            .ddns
            .records
            .read()
            .unwrap()
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.domain.clone())
            .collect();
        for domain in domains {
            let _ = trigger_check(state.clone(), domain, false);
        }
    }
}

pub async fn list_records(State(state): State<AppState>) -> Json<Vec<DdnsView>> {
    Json(state.ddns.views())
}

pub async fn get_probes(State(state): State<AppState>) -> Json<Vec<String>> {
    Json(state.ddns.probes())
}

pub async fn update_probes(
    State(state): State<AppState>,
    Json(req): Json<UpdateProbesRequest>,
) -> Response<Body> {
    match state.ddns.update_probes(req.probes) {
        Ok(probes) => (StatusCode::OK, Json(probes)).into_response(),
        Err("save_failed") => api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed"),
        Err(code) => api_error(StatusCode::BAD_REQUEST, code),
    }
}

pub async fn add_record(
    State(state): State<AppState>,
    Json(req): Json<AddRecordRequest>,
) -> Response<Body> {
    match state.ddns.add(req) {
        Ok(view) => {
            let _ = trigger_check(state.clone(), view.domain, false);
            (StatusCode::OK, Json(state.ddns.views())).into_response()
        }
        Err(code) => {
            let status = match code {
                "record_exists" => StatusCode::CONFLICT,
                "save_failed" => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::BAD_REQUEST,
            };
            api_error(status, code)
        }
    }
}

pub async fn update_record(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    Json(req): Json<UpdateRecordRequest>,
) -> Response<Body> {
    match state.ddns.update(&domain, req) {
        Ok(_) => {
            let _ = trigger_check(state.clone(), domain, false);
            (StatusCode::OK, Json(state.ddns.views())).into_response()
        }
        Err("record_not_found") => api_error(StatusCode::NOT_FOUND, "record_not_found"),
        Err("save_failed") => api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed"),
        Err(code) => api_error(StatusCode::BAD_REQUEST, code),
    }
}

pub async fn check_record(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Response<Body> {
    match trigger_check(state.clone(), domain, true) {
        Ok(()) => (StatusCode::OK, Json(state.ddns.views())).into_response(),
        Err("record_not_found") => api_error(StatusCode::NOT_FOUND, "record_not_found"),
        Err("record_disabled") => api_error(StatusCode::BAD_REQUEST, "record_disabled"),
        Err("already_checking") => api_error(StatusCode::CONFLICT, "already_checking"),
        Err(code) => api_error(StatusCode::INTERNAL_SERVER_ERROR, code),
    }
}

pub async fn delete_record(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Response<Body> {
    match state.ddns.delete(&domain) {
        Ok(views) => (StatusCode::OK, Json(views)).into_response(),
        Err("record_not_found") => api_error(StatusCode::NOT_FOUND, "record_not_found"),
        Err(code) => api_error(StatusCode::INTERNAL_SERVER_ERROR, code),
    }
}

pub async fn list_record_logs(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Response<Body> {
    if !state.ddns.exists(&domain) {
        return api_error(StatusCode::NOT_FOUND, "record_not_found");
    }
    Json(state.ddns.list_logs(&domain)).into_response()
}

pub async fn clear_record_logs(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Response<Body> {
    if !state.ddns.exists(&domain) {
        return api_error(StatusCode::NOT_FOUND, "record_not_found");
    }
    state.ddns.clear_logs(&domain);
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_probe_body_handles_plain_and_trace_responses() {
        assert_eq!(
            parse_probe_body(" 203.0.113.7\n"),
            Some("203.0.113.7".parse().unwrap())
        );
        let trace = "fl=22f\nh=www.cloudflare.com\nip=198.51.100.9\nts=123\n";
        assert_eq!(
            parse_probe_body(trace),
            Some("198.51.100.9".parse().unwrap())
        );
        assert_eq!(parse_probe_body("not-an-ip"), None);
        assert_eq!(parse_probe_body("ip=2001:db8::1"), None);
        assert_eq!(parse_probe_body(""), None);
    }

    #[test]
    fn normalize_probe_list_trims_dedupes_and_validates() {
        assert_eq!(
            normalize_probe_list(vec![
                " https://api.ipify.org ".to_string(),
                "".to_string(),
                "https://api.ipify.org".to_string(),
                "http://ip.example.com/ip".to_string(),
            ]),
            Ok(vec![
                "https://api.ipify.org".to_string(),
                "http://ip.example.com/ip".to_string()
            ])
        );
        assert_eq!(normalize_probe_list(Vec::new()), Err("probes_required"));
        assert_eq!(
            normalize_probe_list(vec![" ".to_string()]),
            Err("probes_required")
        );
        assert_eq!(
            normalize_probe_list(vec!["ftp://example.com".to_string()]),
            Err("probe_url_invalid")
        );
        assert_eq!(
            normalize_probe_list(vec!["https://".to_string()]),
            Err("probe_url_invalid")
        );
        assert_eq!(
            normalize_probe_list(vec!["https://example.com/a b".to_string()]),
            Err("probe_url_invalid")
        );
    }

    #[test]
    fn normalize_record_domain_accepts_hosts_and_wildcards() {
        assert_eq!(
            normalize_record_domain(" Home.Example.COM. "),
            Some("home.example.com".to_string())
        );
        assert_eq!(
            normalize_record_domain("*.alonginwind.eu.org"),
            Some("*.alonginwind.eu.org".to_string())
        );
        assert_eq!(normalize_record_domain("*.com"), None);
        assert_eq!(normalize_record_domain("a.*.example.com"), None);
        assert_eq!(normalize_record_domain("localhost"), None);
        assert_eq!(normalize_record_domain(""), None);
        assert_eq!(normalize_record_domain("bad_host.example.com"), None);
    }

    #[test]
    fn record_status_reflects_runtime_state() {
        let mut record = DdnsRecord {
            domain: "home.example.com".to_string(),
            proxied: false,
            enabled: true,
        };
        let mut runtime = DdnsRuntime::default();
        assert_eq!(record_status(&record, &runtime), "pending");
        runtime.checking = true;
        assert_eq!(record_status(&record, &runtime), "checking");
        runtime.checking = false;
        runtime.record_ip = Some("203.0.113.7".to_string());
        assert_eq!(record_status(&record, &runtime), "synced");
        runtime.error = Some("boom".to_string());
        assert_eq!(record_status(&record, &runtime), "error");
        record.enabled = false;
        assert_eq!(record_status(&record, &runtime), "disabled");
    }
}
