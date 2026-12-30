// Per-domain DNS provider settings shared by ACME DNS-01 and DDNS.

use crate::api::api_error;
use crate::proxy::AppState;
use crate::storage::write_atomic;
use axum::{
    body::Body,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::sync::RwLock;

// Settings file (relative to the working directory).
const SETTINGS_FILE: &str = "dns.json";

/// Supported DNS providers (only Cloudflare for now).
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsProviderKind {
    Cloudflare,
}

impl DnsProviderKind {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cloudflare" => Some(Self::Cloudflare),
            _ => None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DnsEntry {
    pub domain: String,
    pub provider: DnsProviderKind,
    pub cf_api_token: String,
}

pub struct DnsState {
    entries: RwLock<Vec<DnsEntry>>,
}

#[derive(Serialize)]
pub struct DnsView {
    pub domain: String,
    pub provider: DnsProviderKind,
    pub has_cf_api_token: bool,
}

#[derive(Deserialize)]
pub struct AddDnsEntryRequest {
    pub domain: String,
    pub provider: String,
    pub cf_api_token: String,
}

#[derive(Deserialize)]
pub struct UpdateDnsEntryRequest {
    // None or empty keeps the stored value; tokens are never echoed back.
    pub cf_api_token: Option<String>,
}

impl DnsState {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(load_entries()),
        }
    }

    /// Returns the entry whose domain is the longest suffix match for `domain`
    /// (wildcards match by their base domain).
    pub fn provider_for(&self, domain: &str) -> Option<DnsEntry> {
        match_entry(&self.entries.read().unwrap(), domain).cloned()
    }

    /// Whether any DNS provider entry is configured at all.
    pub fn has_entries(&self) -> bool {
        !self.entries.read().unwrap().is_empty()
    }

    fn views(&self) -> Vec<DnsView> {
        self.entries
            .read()
            .unwrap()
            .iter()
            .map(|entry| DnsView {
                domain: entry.domain.clone(),
                provider: entry.provider,
                has_cf_api_token: !entry.cf_api_token.trim().is_empty(),
            })
            .collect()
    }

    fn add(&self, req: AddDnsEntryRequest) -> Result<Vec<DnsView>, &'static str> {
        let Some(domain) = normalize_entry_domain(&req.domain) else {
            return Err("domain_invalid");
        };
        let Some(provider) = DnsProviderKind::parse(&req.provider) else {
            return Err("provider_invalid");
        };
        let token = req.cf_api_token.trim().to_string();
        if token.is_empty() {
            return Err("token_required");
        }
        let entry = DnsEntry {
            domain: domain.clone(),
            provider,
            cf_api_token: token,
        };
        let save_result = {
            let mut entries = self.entries.write().unwrap();
            if entries.iter().any(|e| e.domain == domain) {
                return Err("domain_exists");
            }
            let mut updated = entries.clone();
            updated.push(entry);
            let result = save_entries(&updated);
            if result.is_ok() {
                *entries = updated;
            }
            result
        };
        if save_result.is_err() {
            return Err("save_failed");
        }
        Ok(self.views())
    }

    fn update(
        &self,
        domain: &str,
        req: UpdateDnsEntryRequest,
    ) -> Result<Vec<DnsView>, &'static str> {
        let new_token = req
            .cf_api_token
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string);
        let save_result = {
            let mut entries = self.entries.write().unwrap();
            let Some(pos) = entries.iter().position(|e| e.domain == domain) else {
                return Err("entry_not_found");
            };
            let mut updated = entries.clone();
            if let Some(token) = new_token {
                updated[pos].cf_api_token = token;
            }
            let result = save_entries(&updated);
            if result.is_ok() {
                *entries = updated;
            }
            result
        };
        if save_result.is_err() {
            return Err("save_failed");
        }
        Ok(self.views())
    }

    fn delete(&self, domain: &str) -> Result<Vec<DnsView>, &'static str> {
        let save_result = {
            let mut entries = self.entries.write().unwrap();
            let Some(pos) = entries.iter().position(|e| e.domain == domain) else {
                return Err("entry_not_found");
            };
            let mut updated = entries.clone();
            updated.remove(pos);
            let result = save_entries(&updated);
            if result.is_ok() {
                *entries = updated;
            }
            result
        };
        if save_result.is_err() {
            return Err("save_failed");
        }
        Ok(self.views())
    }
}

/// Finds the entry whose domain is the longest suffix match for `domain`.
fn match_entry<'a>(entries: &'a [DnsEntry], domain: &str) -> Option<&'a DnsEntry> {
    let host = domain
        .strip_prefix("*.")
        .unwrap_or(domain)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    entries
        .iter()
        .filter(|e| host == e.domain || host.ends_with(&format!(".{}", e.domain)))
        .max_by_key(|e| e.domain.len())
}

/// Lower-cases and validates a DNS provider domain entry (wildcards rejected).
fn normalize_entry_domain(raw: &str) -> Option<String> {
    let domain = crate::acme::normalize_domain(raw)?;
    if domain.contains('*') {
        return None;
    }
    Some(domain)
}

fn load_entries() -> Vec<DnsEntry> {
    match fs::read_to_string(SETTINGS_FILE) {
        Ok(raw) => match serde_json::from_str::<Vec<DnsEntry>>(&raw) {
            Ok(entries) => entries,
            Err(e) => {
                tracing::error!(
                    "failed to parse {}: {}; starting with no DNS providers",
                    SETTINGS_FILE,
                    e
                );
                Vec::new()
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            tracing::error!(
                "failed to read {}: {}; starting with no DNS providers",
                SETTINGS_FILE,
                e
            );
            Vec::new()
        }
    }
}

fn save_entries(entries: &[DnsEntry]) -> std::io::Result<()> {
    let data = serde_json::to_string_pretty(entries).unwrap();
    // Contains Cloudflare API tokens: owner-only on Unix.
    write_atomic(SETTINGS_FILE, data.as_bytes(), true)
}

pub async fn list_entries(State(state): State<AppState>) -> Json<Vec<DnsView>> {
    Json(state.dns.views())
}

pub async fn add_entry(
    State(state): State<AppState>,
    Json(req): Json<AddDnsEntryRequest>,
) -> Response<Body> {
    match state.dns.add(req) {
        Ok(views) => (StatusCode::OK, Json(views)).into_response(),
        Err("domain_exists") => api_error(StatusCode::CONFLICT, "domain_exists"),
        Err("save_failed") => api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed"),
        Err(code) => api_error(StatusCode::BAD_REQUEST, code),
    }
}

pub async fn update_entry(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    Json(req): Json<UpdateDnsEntryRequest>,
) -> Response<Body> {
    match state.dns.update(&domain, req) {
        Ok(views) => (StatusCode::OK, Json(views)).into_response(),
        Err("entry_not_found") => api_error(StatusCode::NOT_FOUND, "entry_not_found"),
        Err(code) => api_error(StatusCode::INTERNAL_SERVER_ERROR, code),
    }
}

pub async fn delete_entry(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Response<Body> {
    match state.dns.delete(&domain) {
        Ok(views) => (StatusCode::OK, Json(views)).into_response(),
        Err("entry_not_found") => api_error(StatusCode::NOT_FOUND, "entry_not_found"),
        Err(code) => api_error(StatusCode::INTERNAL_SERVER_ERROR, code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(domain: &str) -> DnsEntry {
        DnsEntry {
            domain: domain.to_string(),
            provider: DnsProviderKind::Cloudflare,
            cf_api_token: "token".to_string(),
        }
    }

    #[test]
    fn match_entry_uses_longest_suffix() {
        let entries = vec![entry("example.com"), entry("sub.example.com")];
        assert_eq!(
            match_entry(&entries, "a.sub.example.com").map(|e| e.domain.as_str()),
            Some("sub.example.com")
        );
        assert_eq!(
            match_entry(&entries, "home.example.com").map(|e| e.domain.as_str()),
            Some("example.com")
        );
        assert_eq!(
            match_entry(&entries, "*.example.com").map(|e| e.domain.as_str()),
            Some("example.com")
        );
        assert_eq!(
            match_entry(&entries, "Example.COM.").map(|e| e.domain.as_str()),
            Some("example.com")
        );
        assert!(match_entry(&entries, "notexample.com").is_none());
        assert!(match_entry(&entries, "example.org").is_none());
        assert!(match_entry(&[], "example.com").is_none());
    }

    #[test]
    fn normalize_entry_domain_rejects_wildcards() {
        assert_eq!(
            normalize_entry_domain(" Example.COM. "),
            Some("example.com".to_string())
        );
        assert_eq!(normalize_entry_domain("*.example.com"), None);
        assert_eq!(normalize_entry_domain("localhost"), None);
        assert_eq!(normalize_entry_domain(""), None);
    }
}
