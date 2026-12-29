// ACME (RFC 8555) certificate automation: Cloudflare DNS-01 validation, issuance and management API.

use crate::api::api_error;
use crate::logs::{format_time_local, log_entry, LogBuffer, LogEntry};
use crate::proxy::AppState;
use crate::storage::write_atomic;
use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use axum::{
    body::Body,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// All ACME state lives under certs/ (relative to the working directory).
pub(crate) const CERTS_DIR: &str = "certs";

/// Maps a certificate domain to its storage directory name. Wildcards use `_`
/// instead of `*` (`*.example.com` -> `_.example.com`) because `_` is not a
/// valid host label, so the name cannot collide with a real domain.
pub(crate) fn cert_dir_name(domain: &str) -> String {
    match domain.strip_prefix("*.") {
        Some(base) => format!("_.{base}"),
        None => domain.to_string(),
    }
}
const CONFIG_FILE: &str = "certs/config.json";
const ACCOUNT_KEY_FILE: &str = "certs/account_key.pem";
const POLL_ATTEMPTS: u32 = 30;
// Order signing can sit in "processing" longer than authorization validation.
const FINALIZE_POLL_ATTEMPTS: u32 = 60;
const POLL_INTERVAL: Duration = Duration::from_secs(2);
// Renew shortly before expiry; CA-issued certificate lifetimes are moving to 30 days.
const RENEW_BEFORE_SECS: i64 = 2 * 24 * 60 * 60;
const RENEW_CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);

static ACME_HTTP: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .user_agent("mole-tls")
        .timeout(Duration::from_secs(30))
        .build()
        .expect("failed to build ACME HTTP client")
});

#[derive(Clone, Serialize, Deserialize)]
pub struct AcmeConfig {
    pub directory_url: String,
    pub eab_kid: String,
    pub eab_hmac_key: String,
    pub cf_api_token: String,
    pub domains: Vec<String>,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            directory_url: String::new(),
            eab_kid: String::new(),
            eab_hmac_key: String::new(),
            cf_api_token: String::new(),
            domains: Vec::new(),
        }
    }
}

impl AcmeConfig {
    pub fn load_or_init() -> Self {
        match fs::read_to_string(CONFIG_FILE) {
            Ok(raw) => match serde_json::from_str::<AcmeConfig>(&raw) {
                Ok(config) => config,
                Err(e) => {
                    tracing::error!(
                        "failed to parse {}: {}; using defaults in memory",
                        CONFIG_FILE,
                        e
                    );
                    Self::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let config = Self::default();
                if let Err(e) = config.save() {
                    tracing::error!("failed to write {}: {}", CONFIG_FILE, e);
                }
                config
            }
            Err(e) => {
                tracing::error!(
                    "failed to read {}: {}; using defaults in memory",
                    CONFIG_FILE,
                    e
                );
                Self::default()
            }
        }
    }

    pub fn save(&self) -> std::io::Result<()> {
        fs::create_dir_all(CERTS_DIR)?;
        let data = serde_json::to_string_pretty(self).unwrap();
        // Contains the Cloudflare API token and EAB HMAC key: owner-only on Unix.
        write_atomic(CONFIG_FILE, data.as_bytes(), true)
    }
}

#[derive(Clone, Default)]
struct RuntimeStatus {
    issuing: bool,
    error: Option<String>,
}

pub struct AcmeState {
    config: RwLock<AcmeConfig>,
    status: RwLock<HashMap<String, RuntimeStatus>>,
    logs: LogBuffer<String, LogEntry>,
    // Serialises issuance so concurrent requests don't race on the account nonce.
    issue_lock: tokio::sync::Mutex<()>,
}

impl AcmeState {
    pub fn new() -> Self {
        Self {
            config: RwLock::new(AcmeConfig::load_or_init()),
            status: RwLock::new(HashMap::new()),
            logs: LogBuffer::new(),
            issue_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Appends a log entry for a certificate domain, evicting the oldest beyond the cap.
    pub fn record_log(&self, domain: &str, level: &str, message: String) {
        self.logs
            .push(&domain.to_string(), log_entry(level, message));
    }

    /// Returns a domain's log entries, newest first.
    pub fn list_logs(&self, domain: &str) -> Vec<LogEntry> {
        self.logs.list(&domain.to_string())
    }

    pub fn clear_logs(&self, domain: &str) {
        self.logs.clear(&domain.to_string());
    }
}

/// Per-domain issuance log sink: mirrors messages to tracing and the in-memory store.
#[derive(Clone, Copy)]
struct IssueLog<'a> {
    state: &'a AcmeState,
    domain: &'a str,
}

impl IssueLog<'_> {
    fn record(&self, level: &str, message: String) {
        match level {
            "warn" => tracing::warn!("ACME[{}]: {}", self.domain, message),
            "error" => tracing::error!("ACME[{}]: {}", self.domain, message),
            _ => tracing::info!("ACME[{}]: {}", self.domain, message),
        }
        self.state.record_log(self.domain, level, message);
    }

    fn info(&self, message: impl Into<String>) {
        self.record("info", message.into());
    }
}

fn write_file(path: &str, data: &[u8]) -> Result<(), String> {
    write_atomic(path, data, false).map_err(|e| format!("failed to write {path}: {e}"))
}

/// Atomically writes a secret file, readable by the owner only on Unix.
fn write_private_file(path: &str, data: &[u8]) -> Result<(), String> {
    write_atomic(path, data, true).map_err(|e| format!("failed to save {path}: {e}"))
}

/// P-256 account key used to sign JWS requests.
struct AccountKey {
    key_pair: EcdsaKeyPair,
    jwk: Value,
    thumbprint: String,
}

impl AccountKey {
    fn load_or_create() -> Result<Self, String> {
        let der = match fs::read_to_string(ACCOUNT_KEY_FILE) {
            Ok(pem_text) => {
                let parsed = pem::parse(pem_text.as_bytes())
                    .map_err(|e| format!("invalid account key {ACCOUNT_KEY_FILE}: {e}"))?;
                parsed.contents
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let rng = SystemRandom::new();
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(|e| format!("failed to generate account key: {e}"))?;
                let der = doc.as_ref().to_vec();
                fs::create_dir_all(CERTS_DIR)
                    .map_err(|e| format!("failed to create {CERTS_DIR}: {e}"))?;
                let pem_text = pem::encode(&pem::Pem {
                    tag: "PRIVATE KEY".to_string(),
                    contents: der.clone(),
                });
                write_private_file(ACCOUNT_KEY_FILE, pem_text.as_bytes())?;
                der
            }
            Err(e) => return Err(format!("failed to read {ACCOUNT_KEY_FILE}: {e}")),
        };
        Self::from_pkcs8(&der)
    }

    fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der)
            .map_err(|e| format!("invalid account key: {e}"))?;
        let public: &[u8] = key_pair.public_key().as_ref();
        if public.len() != 65 || public[0] != 4 {
            return Err("unexpected account public key format".to_string());
        }
        let x = URL_SAFE_NO_PAD.encode(&public[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&public[33..65]);
        let jwk = json!({
            "crv": "P-256",
            "kty": "EC",
            "x": x,
            "y": y,
        });
        // RFC 7638 thumbprint: SHA-256 over the canonical JWK member order.
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#, x, y);
        let thumbprint = URL_SAFE_NO_PAD.encode(digest(&SHA256, canonical.as_bytes()).as_ref());
        Ok(Self {
            key_pair,
            jwk,
            thumbprint,
        })
    }

    /// ES256 JWS signature (fixed 64-byte r||s, base64url-encoded by the caller).
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let rng = SystemRandom::new();
        let signature = self
            .key_pair
            .sign(&rng, message)
            .map_err(|e| format!("failed to sign ACME request: {e}"))?;
        Ok(signature.as_ref().to_vec())
    }
}

struct JwsResponse {
    location: Option<String>,
    body: String,
}

struct AcmeSession<'a> {
    key: AccountKey,
    new_nonce_url: String,
    new_account_url: String,
    new_order_url: String,
    eab_kid: String,
    eab_hmac_key: String,
    nonce: Option<String>,
    kid: Option<String>,
    log: IssueLog<'a>,
}

fn header_value(resp: &reqwest::Response, name: &str) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

fn problem_message(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("detail")
                .and_then(|d| d.as_str())
                .or_else(|| v.get("type").and_then(|t| t.as_str()))
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| body.trim().to_string())
}

async fn fetch_directory(directory_url: &str) -> Result<(String, String, String), String> {
    let resp = ACME_HTTP
        .get(directory_url)
        .send()
        .await
        .map_err(|e| format!("directory request failed: {e}"))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read directory: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "directory returned HTTP {}: {}",
            status.as_u16(),
            problem_message(&body)
        ));
    }
    let value: Value =
        serde_json::from_str(&body).map_err(|e| format!("invalid directory JSON: {e}"))?;
    let get = |key: &str| {
        value
            .get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("directory missing {key}"))
    };
    Ok((get("newNonce")?, get("newAccount")?, get("newOrder")?))
}

impl<'a> AcmeSession<'a> {
    async fn new(
        directory_url: &str,
        eab_kid: String,
        eab_hmac_key: String,
        log: IssueLog<'a>,
    ) -> Result<Self, String> {
        let key = AccountKey::load_or_create()?;
        log.info(format!("fetching directory {directory_url}"));
        let (new_nonce_url, new_account_url, new_order_url) =
            fetch_directory(directory_url).await?;
        log.info("directory loaded");
        Ok(Self {
            key,
            new_nonce_url,
            new_account_url,
            new_order_url,
            eab_kid,
            eab_hmac_key,
            nonce: None,
            kid: None,
            log,
        })
    }

    async fn ensure_nonce(&mut self) -> Result<String, String> {
        if let Some(nonce) = self.nonce.take() {
            return Ok(nonce);
        }
        let resp = ACME_HTTP
            .head(&self.new_nonce_url)
            .send()
            .await
            .map_err(|e| format!("newNonce request failed: {e}"))?;
        let nonce = header_value(&resp, "replay-nonce")
            .ok_or_else(|| "newNonce response missing replay-nonce".to_string())?;
        if !resp.status().is_success() {
            return Err(format!("newNonce returned HTTP {}", resp.status().as_u16()));
        }
        Ok(nonce)
    }

    /// Sends a flattened JWS request. `None` payload means POST-as-GET (RFC 8555 §6.3).
    async fn post(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        use_jwk: bool,
    ) -> Result<JwsResponse, String> {
        let mut retried = false;
        loop {
            let nonce = self.ensure_nonce().await?;
            let mut protected = serde_json::Map::new();
            protected.insert("alg".to_string(), json!("ES256"));
            protected.insert("nonce".to_string(), json!(nonce));
            protected.insert("url".to_string(), json!(url));
            if use_jwk {
                protected.insert("jwk".to_string(), self.key.jwk.clone());
            } else {
                let kid = self
                    .kid
                    .clone()
                    .ok_or_else(|| "ACME account not registered".to_string())?;
                protected.insert("kid".to_string(), json!(kid));
            }
            let protected_b64 = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&Value::Object(protected))
                    .map_err(|e| format!("failed to encode protected header: {e}"))?,
            );
            let payload_b64 = match payload {
                Some(value) => URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(value)
                        .map_err(|e| format!("failed to encode payload: {e}"))?,
                ),
                None => String::new(),
            };
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let signature_b64 = URL_SAFE_NO_PAD.encode(self.key.sign(signing_input.as_bytes())?);
            let body = json!({
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": signature_b64,
            });

            let resp = ACME_HTTP
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
                .body(serde_json::to_string(&body).map_err(|e| e.to_string())?)
                .send()
                .await
                .map_err(|e| format!("ACME request to {url} failed: {e}"))?;
            let status = resp.status();
            if let Some(fresh) = header_value(&resp, "replay-nonce") {
                self.nonce = Some(fresh);
            }
            let location = header_value(&resp, "location");
            let text = resp
                .text()
                .await
                .map_err(|e| format!("failed to read ACME response: {e}"))?;
            if status.is_success() {
                return Ok(JwsResponse {
                    location,
                    body: text,
                });
            }
            // Stale nonce: retry once with the fresh nonce from the error response.
            if !retried && text.contains("badNonce") {
                retried = true;
                continue;
            }
            return Err(format!(
                "ACME error (HTTP {}): {}",
                status.as_u16(),
                problem_message(&text)
            ));
        }
    }

    async fn ensure_account(&mut self) -> Result<(), String> {
        let mut payload = serde_json::Map::new();
        payload.insert("termsOfServiceAgreed".to_string(), json!(true));
        if !self.eab_kid.is_empty() && !self.eab_hmac_key.is_empty() {
            let binding = eab_binding(
                &self.key.jwk,
                &self.new_account_url,
                &self.eab_kid,
                &self.eab_hmac_key,
            )?;
            payload.insert("externalAccountBinding".to_string(), binding);
        }
        let url = self.new_account_url.clone();
        let payload = Value::Object(payload);
        let resp = self.post(&url, Some(&payload), true).await?;
        let kid = resp
            .location
            .ok_or_else(|| "newAccount response missing Location header".to_string())?;
        self.kid = Some(kid);
        self.log.info("account ready");
        Ok(())
    }

    async fn new_order(&mut self, domain: &str) -> Result<PendingOrder, String> {
        let payload = json!({
            "identifiers": [{ "type": "dns", "value": domain }],
        });
        let url = self.new_order_url.clone();
        let resp = self.post(&url, Some(&payload), false).await?;
        let order_url = resp
            .location
            .ok_or_else(|| "newOrder response missing Location header".to_string())?;
        let order: Value =
            serde_json::from_str(&resp.body).map_err(|e| format!("invalid order JSON: {e}"))?;
        let authorizations = order
            .get("authorizations")
            .and_then(|v| v.as_array())
            .map(|list| {
                list.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if authorizations.is_empty() {
            return Err("order returned no authorizations".to_string());
        }
        self.log.info(format!(
            "order created for {} ({} authorization(s))",
            domain,
            authorizations.len()
        ));
        let finalize = order
            .get("finalize")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "order missing finalize URL".to_string())?
            .to_string();
        Ok(PendingOrder {
            url: order_url,
            authorizations,
            finalize,
        })
    }

    async fn complete_authorization(
        &mut self,
        authz_url: &str,
        domain: &str,
        dns: &crate::dns::DnsProvider,
    ) -> Result<(), String> {
        let resp = self.post(authz_url, None, false).await?;
        let authz: Value = serde_json::from_str(&resp.body)
            .map_err(|e| format!("invalid authorization JSON: {e}"))?;
        let status = authz
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if status == "valid" {
            self.log
                .info(format!("authorization for {} already valid", domain));
            return Ok(());
        }
        let challenge = authz
            .get("challenges")
            .and_then(|v| v.as_array())
            .and_then(|list| {
                list.iter()
                    .find(|c| c.get("type").and_then(|t| t.as_str()) == Some("dns-01"))
            })
            .ok_or_else(|| "no dns-01 challenge offered by the ACME server".to_string())?;
        let token = challenge
            .get("token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "dns-01 challenge missing token".to_string())?
            .to_string();
        let challenge_url = challenge
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "dns-01 challenge missing url".to_string())?
            .to_string();
        let key_authorization = format!("{}.{}", token, self.key.thumbprint);
        let digest_value =
            URL_SAFE_NO_PAD.encode(digest(&SHA256, key_authorization.as_bytes()).as_ref());
        // RFC 8555: a wildcard order (`*.example.com`) is validated with a TXT
        // record at the base domain (`_acme-challenge.example.com`), and the
        // authorization identifier is usually already returned without `*.`.
        let authz_identifier = authz
            .get("identifier")
            .and_then(|i| i.get("value"))
            .and_then(|v| v.as_str())
            .unwrap_or(domain);
        let base_domain = authz_identifier
            .strip_prefix("*.")
            .unwrap_or(authz_identifier);
        let record_name = format!("_acme-challenge.{base_domain}");
        self.log.info(format!(
            "creating DNS TXT record {} for {}",
            record_name, domain
        ));
        let record = dns
            .create_txt(base_domain, &record_name, &digest_value)
            .await?;
        self.log
            .info(format!("DNS TXT record {} created", record_name));

        let log = self.log;
        let result: Result<(), String> = async {
            crate::dns::wait_for_txt(&record_name, &digest_value, |level, message| {
                log.record(level, message);
            })
            .await?;
            log.info(format!(
                "TXT record {} propagated; triggering dns-01 challenge",
                record_name
            ));
            let trigger_payload = json!({});
            self.post(&challenge_url, Some(&trigger_payload), false)
                .await?;
            log.info(format!(
                "dns-01 challenge submitted for {}; waiting for validation",
                domain
            ));
            self.poll_authorization(authz_url).await
        }
        .await;

        if let Err(e) = dns.delete_txt(&record).await {
            self.log.record(
                "warn",
                format!("failed to remove DNS TXT record {}: {}", record_name, e),
            );
        }
        result
    }

    async fn poll_authorization(&mut self, authz_url: &str) -> Result<(), String> {
        for attempt in 1..=POLL_ATTEMPTS {
            tokio::time::sleep(POLL_INTERVAL).await;
            let resp = self.post(authz_url, None, false).await?;
            let authz: Value = serde_json::from_str(&resp.body)
                .map_err(|e| format!("invalid authorization JSON: {e}"))?;
            let status = authz
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            self.log.info(format!(
                "authorization poll {}/{}: {}",
                attempt,
                POLL_ATTEMPTS,
                if status.is_empty() { "unknown" } else { status }
            ));
            match status {
                "valid" => return Ok(()),
                "pending" | "processing" => continue,
                other => {
                    let detail = authz
                        .get("challenges")
                        .and_then(|v| v.as_array())
                        .and_then(|list| {
                            list.iter().find_map(|c| {
                                c.get("error")
                                    .and_then(|e| e.get("detail"))
                                    .and_then(|d| d.as_str())
                                    .map(String::from)
                            })
                        })
                        .unwrap_or_else(|| format!("authorization status: {other}"));
                    return Err(detail);
                }
            }
        }
        Err("timed out waiting for DNS-01 validation".to_string())
    }

    async fn finalize_order(
        &mut self,
        domain: &str,
        order: &PendingOrder,
    ) -> Result<(String, String), String> {
        self.log.info(format!("finalizing order for {}", domain));
        let (csr_der, key_pem) = generate_csr(domain)?;
        let payload = json!({ "csr": URL_SAFE_NO_PAD.encode(&csr_der) });
        let resp = self.post(&order.finalize, Some(&payload), false).await?;
        let mut order_state: Value =
            serde_json::from_str(&resp.body).map_err(|e| format!("invalid order JSON: {e}"))?;
        let mut status = order_state
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        self.log.info(format!(
            "finalize accepted for {}: order status {}",
            domain,
            if status.is_empty() {
                "unknown"
            } else {
                status.as_str()
            }
        ));
        let mut last_logged = status.clone();
        let mut polls = 0;
        while status != "valid" {
            if status == "invalid" {
                return Err(order_error(&order_state)
                    .unwrap_or_else(|| "certificate order became invalid".to_string()));
            }
            if polls >= FINALIZE_POLL_ATTEMPTS {
                return Err(format!(
                    "timed out waiting for certificate issuance (last order status: {})",
                    if status.is_empty() {
                        "unknown"
                    } else {
                        status.as_str()
                    }
                ));
            }
            polls += 1;
            tokio::time::sleep(POLL_INTERVAL).await;
            let resp = self.post(&order.url, None, false).await?;
            order_state =
                serde_json::from_str(&resp.body).map_err(|e| format!("invalid order JSON: {e}"))?;
            status = order_state
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if status != last_logged {
                self.log.info(format!(
                    "order status for {} changed to {} (poll {}/{})",
                    domain,
                    if status.is_empty() {
                        "unknown"
                    } else {
                        status.as_str()
                    },
                    polls,
                    FINALIZE_POLL_ATTEMPTS
                ));
                last_logged = status.clone();
            } else if polls % 5 == 0 {
                self.log.info(format!(
                    "waiting for {}: order status {} (poll {}/{})",
                    domain,
                    if status.is_empty() {
                        "unknown"
                    } else {
                        status.as_str()
                    },
                    polls,
                    FINALIZE_POLL_ATTEMPTS
                ));
            }
        }
        let cert_url = order_state
            .get("certificate")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "order missing certificate URL".to_string())?
            .to_string();
        self.log.info(format!(
            "order valid for {}; downloading certificate",
            domain
        ));
        let resp = self.post(&cert_url, None, false).await?;
        let cert_pem = resp.body;
        if !cert_pem.contains("-----BEGIN CERTIFICATE-----") {
            return Err("certificate download did not return PEM data".to_string());
        }
        self.log.info(format!(
            "certificate downloaded for {} ({} bytes)",
            domain,
            cert_pem.len()
        ));
        Ok((cert_pem, key_pem))
    }
}

struct PendingOrder {
    url: String,
    authorizations: Vec<String>,
    finalize: String,
}

fn order_error(order: &Value) -> Option<String> {
    order
        .get("error")
        .and_then(|e| {
            e.get("detail")
                .and_then(|d| d.as_str())
                .or_else(|| e.get("type").and_then(|t| t.as_str()))
        })
        .map(String::from)
}

/// Generates a fresh P-256 key and CSR for the certificate, returning `(csr_der, key_pem)`.
fn generate_csr(domain: &str) -> Result<(Vec<u8>, String), String> {
    let key_pair = rcgen::KeyPair::generate()
        .map_err(|e| format!("failed to generate certificate key: {e}"))?;
    let key_pem = key_pair.serialize_pem();
    let params = rcgen::CertificateParams::new(vec![domain.to_string()])
        .map_err(|e| format!("failed to build CSR: {e}"))?;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| format!("failed to serialise CSR: {e}"))?;
    Ok((csr.der().to_vec(), key_pem))
}

fn decode_eab_key(raw: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(raw)
        .or_else(|_| URL_SAFE.decode(raw))
        .or_else(|_| STANDARD.decode(raw))
        .ok()
}

/// Builds the RFC 8555 §7.3.4 externalAccountBinding JWS (HS256).
fn eab_binding(jwk: &Value, url: &str, kid: &str, hmac_key: &str) -> Result<Value, String> {
    let secret = decode_eab_key(hmac_key).ok_or_else(|| "invalid EAB HMAC key".to_string())?;
    let protected = json!({
        "alg": "HS256",
        "kid": kid,
        "url": url,
    });
    let protected_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&protected).map_err(|e| format!("failed to encode EAB header: {e}"))?,
    );
    let payload_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(jwk).map_err(|e| format!("failed to encode EAB payload: {e}"))?);
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    let tag = hmac::sign(&key, signing_input.as_bytes());
    Ok(json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": URL_SAFE_NO_PAD.encode(tag.as_ref()),
    }))
}

fn save_certificate(domain: &str, cert_pem: &str, key_pem: &str) -> Result<(), String> {
    let dir = format!("{CERTS_DIR}/{}", cert_dir_name(domain));
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create {dir}: {e}"))?;
    write_file(&format!("{dir}/fullchain.pem"), cert_pem.as_bytes())?;
    write_private_file(&format!("{dir}/privkey.pem"), key_pem.as_bytes())?;
    crate::tls::invalidate(domain);
    Ok(())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Background task that renews certificates when they have less than two days
/// left (or are already expired). Runs once immediately, then every 12 hours.
pub async fn renewal_loop(state: AppState) {
    let mut interval = tokio::time::interval(RENEW_CHECK_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        renew_due_certificates(&state).await;
    }
}

async fn renew_due_certificates(state: &AppState) {
    {
        let config = state.acme.config.read().unwrap();
        if config.directory_url.trim().is_empty() || config.cf_api_token.trim().is_empty() {
            tracing::debug!(
                "ACME auto-renewal skipped: directory URL or Cloudflare API token not configured"
            );
            return;
        }
    }
    let domains = { state.acme.config.read().unwrap().domains.clone() };
    for domain in domains {
        let Some(expiry) = cert_expiry_for(&domain) else {
            continue;
        };
        let remaining = expiry - now_unix();
        if remaining >= RENEW_BEFORE_SECS {
            continue;
        }
        {
            let mut status = state.acme.status.write().unwrap();
            let entry = status.entry(domain.clone()).or_default();
            if entry.issuing {
                continue;
            }
            entry.issuing = true;
            entry.error = None;
        }
        tracing::info!(
            "ACME auto-renewal starting for {} (expires in {}s)",
            domain,
            remaining
        );
        let result = {
            let _guard = state.acme.issue_lock.lock().await;
            // Re-check after waiting for the lock: the domain may have been
            // removed or renewed by a manual request in the meantime.
            let still_configured = state
                .acme
                .config
                .read()
                .unwrap()
                .domains
                .iter()
                .any(|d| d == &domain);
            let still_due = still_configured
                && cert_expiry_for(&domain)
                    .map(|ts| ts - now_unix() < RENEW_BEFORE_SECS)
                    .unwrap_or(false);
            if still_due {
                Some(run_issuance(&state.acme, &domain).await)
            } else {
                None
            }
        };
        let mut status = state.acme.status.write().unwrap();
        let entry = status.entry(domain.clone()).or_default();
        entry.issuing = false;
        if let Some(result) = result {
            entry.error = result.as_ref().err().cloned();
            match &result {
                Ok(()) => {
                    state
                        .acme
                        .record_log(&domain, "info", "auto-renewal succeeded".to_string());
                    tracing::info!("ACME auto-renewal succeeded for {}", domain)
                }
                Err(e) => {
                    state
                        .acme
                        .record_log(&domain, "error", format!("auto-renewal failed: {e}"));
                    tracing::warn!("ACME auto-renewal failed for {}: {}", domain, e)
                }
            }
        }
    }
}

async fn run_issuance(state: &AcmeState, domain: &str) -> Result<(), String> {
    let log = IssueLog { state, domain };
    let (directory_url, eab_kid, eab_hmac_key, cf_api_token) = {
        let config = state.config.read().unwrap();
        (
            config.directory_url.trim().to_string(),
            config.eab_kid.trim().to_string(),
            config.eab_hmac_key.trim().to_string(),
            config.cf_api_token.trim().to_string(),
        )
    };
    if directory_url.is_empty() {
        return Err("ACME directory URL is not configured".to_string());
    }
    if cf_api_token.is_empty() {
        return Err("Cloudflare API token is not configured".to_string());
    }
    log.info(format!("ordering certificate via {directory_url}"));
    let dns = crate::dns::DnsProvider::Cloudflare {
        api_token: cf_api_token,
    };
    let mut session = AcmeSession::new(&directory_url, eab_kid, eab_hmac_key, log).await?;
    session.ensure_account().await?;
    let order = session.new_order(domain).await?;
    for authz_url in &order.authorizations {
        session
            .complete_authorization(authz_url, domain, &dns)
            .await?;
    }
    let (cert_pem, key_pem) = session.finalize_order(domain, &order).await?;
    save_certificate(domain, &cert_pem, &key_pem)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Management API
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct DomainView {
    pub domain: String,
    pub status: &'static str,
    pub expires_at: Option<String>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct CertsResponse {
    pub directory_url: String,
    pub has_eab_kid: bool,
    pub has_eab_hmac_key: bool,
    pub has_cf_api_token: bool,
    pub domains: Vec<DomainView>,
}

#[derive(Deserialize)]
pub struct UpdateSettingsRequest {
    pub directory_url: String,
    // None or empty keeps the stored value unchanged; EAB credentials and
    // secrets are never echoed back.
    pub eab_kid: Option<String>,
    pub eab_hmac_key: Option<String>,
    pub cf_api_token: Option<String>,
}

#[derive(Deserialize)]
pub struct AddDomainRequest {
    pub domain: String,
}

fn cert_expiry_for(domain: &str) -> Option<i64> {
    let pem_text = fs::read_to_string(format!(
        "{CERTS_DIR}/{}/fullchain.pem",
        cert_dir_name(domain)
    ))
    .ok()?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem_text.as_bytes()).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents).ok()?;
    Some(cert.validity().not_after.timestamp())
}

/// Formats a Unix timestamp as `YYYY-MM-DD HH:MM:SS` in the local time zone.
fn format_expiry(timestamp: i64) -> String {
    format_time_local(timestamp.max(0) as u64 * 1000)
}

fn build_response(state: &AcmeState) -> CertsResponse {
    let config = state.config.read().unwrap().clone();
    let runtime: HashMap<String, RuntimeStatus> = state.status.read().unwrap().clone();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let domains = config
        .domains
        .iter()
        .map(|domain| {
            let rt = runtime.get(domain).cloned().unwrap_or_default();
            let expiry = cert_expiry_for(domain);
            let error = rt.error.clone();
            let status = if rt.issuing {
                "issuing"
            } else if error.is_some() {
                "error"
            } else {
                match expiry {
                    Some(ts) if ts <= now => "expired",
                    Some(_) => "valid",
                    None => "unissued",
                }
            };
            DomainView {
                domain: domain.clone(),
                status,
                expires_at: expiry.map(format_expiry),
                error,
            }
        })
        .collect();
    CertsResponse {
        directory_url: config.directory_url,
        has_eab_kid: !config.eab_kid.is_empty(),
        has_eab_hmac_key: !config.eab_hmac_key.is_empty(),
        has_cf_api_token: !config.cf_api_token.is_empty(),
        domains,
    }
}

/// Lower-cases and validates a DNS hostname; rejects wildcards, paths and invalid labels.
fn normalize_domain(raw: &str) -> Option<String> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    // Wildcards are only allowed as the leftmost label and need a base domain
    // with at least two labels (`*.example.com`).
    let start = if labels[0] == "*" { 1 } else { 0 };
    if start == 1 && labels.len() < 3 {
        return None;
    }
    for label in &labels[start..] {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return None;
        }
    }
    Some(domain)
}

pub async fn get_certs(State(state): State<AppState>) -> Json<CertsResponse> {
    Json(build_response(&state.acme))
}

pub async fn update_settings(
    State(state): State<AppState>,
    Json(req): Json<UpdateSettingsRequest>,
) -> Response<Body> {
    let directory_url = req.directory_url.trim().to_string();
    if !(directory_url.starts_with("http://") || directory_url.starts_with("https://")) {
        return api_error(StatusCode::BAD_REQUEST, "invalid_directory");
    }
    // Empty EAB fields mean "keep the existing value"; they are never echoed back.
    let new_eab_kid = req
        .eab_kid
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let new_eab_hmac_key = req
        .eab_hmac_key
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let new_cf_api_token = req
        .cf_api_token
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let save_result = {
        let mut config = state.acme.config.write().unwrap();
        let mut candidate = config.clone();
        let invalid_eab = {
            let effective_eab_kid = new_eab_kid.as_deref().unwrap_or(candidate.eab_kid.as_str());
            let effective_eab_key = new_eab_hmac_key
                .as_deref()
                .unwrap_or(candidate.eab_hmac_key.as_str());
            effective_eab_kid.is_empty() != effective_eab_key.is_empty()
                || (!effective_eab_key.is_empty() && decode_eab_key(effective_eab_key).is_none())
        };
        if invalid_eab {
            return api_error(StatusCode::BAD_REQUEST, "invalid_eab");
        }
        candidate.directory_url = directory_url;
        if let Some(kid) = new_eab_kid {
            candidate.eab_kid = kid;
        }
        if let Some(key) = new_eab_hmac_key {
            candidate.eab_hmac_key = key;
        }
        if let Some(token) = new_cf_api_token {
            candidate.cf_api_token = token;
        }
        let result = candidate.save();
        if result.is_ok() {
            *config = candidate;
        }
        result
    };
    if let Err(e) = save_result {
        tracing::error!("failed to persist {}: {}", CONFIG_FILE, e);
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
    }
    tracing::info!("ACME settings updated");
    (StatusCode::OK, Json(build_response(&state.acme))).into_response()
}

pub async fn add_domain(
    State(state): State<AppState>,
    Json(req): Json<AddDomainRequest>,
) -> Response<Body> {
    let Some(domain) = normalize_domain(&req.domain) else {
        return api_error(StatusCode::BAD_REQUEST, "domain_invalid");
    };
    let save_result = {
        let mut config = state.acme.config.write().unwrap();
        if config.domains.iter().any(|d| d == &domain) {
            return api_error(StatusCode::CONFLICT, "domain_exists");
        }
        config.domains.push(domain.clone());
        let result = config.save();
        if result.is_err() {
            config.domains.retain(|d| d != &domain);
        }
        result
    };
    if let Err(e) = save_result {
        tracing::error!("failed to persist {}: {}", CONFIG_FILE, e);
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
    }
    tracing::info!("ACME domain added: {}", domain);
    (StatusCode::OK, Json(build_response(&state.acme))).into_response()
}

pub async fn delete_domain(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Response<Body> {
    let (save_result, removed) = {
        let mut config = state.acme.config.write().unwrap();
        let Some(pos) = config.domains.iter().position(|d| d == &domain) else {
            return api_error(StatusCode::NOT_FOUND, "domain_not_found");
        };
        let removed = config.domains.remove(pos);
        let result = config.save();
        if result.is_err() {
            config.domains.insert(pos, removed.clone());
        }
        (result, removed)
    };
    if let Err(e) = save_result {
        tracing::error!("failed to persist {}: {}", CONFIG_FILE, e);
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
    }
    state.acme.status.write().unwrap().remove(&removed);
    state.acme.clear_logs(&removed);
    let dir = format!("{CERTS_DIR}/{}", cert_dir_name(&removed));
    if let Err(e) = fs::remove_dir_all(&dir) {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!("failed to remove {}: {}", dir, e);
        }
    }
    crate::tls::invalidate(&removed);
    tracing::info!("ACME domain removed: {}", removed);
    (StatusCode::OK, Json(build_response(&state.acme))).into_response()
}

pub async fn issue_cert(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Response<Body> {
    {
        let config = state.acme.config.read().unwrap();
        if !config.domains.iter().any(|d| d == &domain) {
            return api_error(StatusCode::NOT_FOUND, "domain_not_found");
        }
    }
    {
        let mut status = state.acme.status.write().unwrap();
        let entry = status.entry(domain.clone()).or_default();
        if entry.issuing {
            return api_error(StatusCode::CONFLICT, "already_issuing");
        }
        entry.issuing = true;
        entry.error = None;
    }

    tracing::info!("starting ACME issuance for {}", domain);
    // Run issuance in a detached task: a handler future polled by hyper is
    // dropped when the browser request disconnects, which would silently
    // abort issuance halfway through.
    let acme = state.acme.clone();
    let task_domain = domain.clone();
    tokio::spawn(async move {
        let result = {
            let _guard = acme.issue_lock.lock().await;
            run_issuance(&acme, &task_domain).await
        };
        {
            let mut status = acme.status.write().unwrap();
            let entry = status.entry(task_domain.clone()).or_default();
            entry.issuing = false;
            entry.error = result.as_ref().err().cloned();
        }
        match &result {
            Ok(()) => {
                acme.record_log(&task_domain, "info", "certificate issued".to_string());
                tracing::info!("ACME certificate issued for {}", task_domain)
            }
            Err(e) => {
                acme.record_log(&task_domain, "error", format!("issuance failed: {e}"));
                tracing::warn!("ACME issuance failed for {}: {}", task_domain, e)
            }
        }
    });
    (StatusCode::OK, Json(build_response(&state.acme))).into_response()
}

fn domain_exists(state: &AcmeState, domain: &str) -> bool {
    state
        .config
        .read()
        .unwrap()
        .domains
        .iter()
        .any(|d| d == domain)
}

pub async fn list_domain_logs(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Response<Body> {
    if !domain_exists(&state.acme, &domain) {
        return api_error(StatusCode::NOT_FOUND, "domain_not_found");
    }
    Json(state.acme.list_logs(&domain)).into_response()
}

pub async fn clear_domain_logs(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Response<Body> {
    if !domain_exists(&state.acme, &domain) {
        return api_error(StatusCode::NOT_FOUND, "domain_not_found");
    }
    state.acme.clear_logs(&domain);
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_domain_accepts_and_lowercases() {
        assert_eq!(
            normalize_domain(" Example.COM. "),
            Some("example.com".to_string())
        );
        assert_eq!(
            normalize_domain("*.Example.com"),
            Some("*.example.com".to_string())
        );
        assert_eq!(
            normalize_domain("a-b.example.com"),
            Some("a-b.example.com".to_string())
        );
    }

    #[test]
    fn normalize_domain_rejects_invalid_names() {
        assert_eq!(normalize_domain(""), None);
        assert_eq!(normalize_domain("localhost"), None);
        assert_eq!(normalize_domain("*.com"), None);
        assert_eq!(normalize_domain("a.*.example.com"), None);
        assert_eq!(normalize_domain("a..example.com"), None);
        assert_eq!(normalize_domain("-bad.example.com"), None);
        assert_eq!(normalize_domain("bad-.example.com"), None);
        assert_eq!(normalize_domain("foo_bar.example.com"), None);
        let too_long = format!("{}.com", "a".repeat(64));
        assert_eq!(normalize_domain(&too_long), None);
    }

    #[test]
    fn cert_dir_name_encodes_wildcard_prefix() {
        assert_eq!(cert_dir_name("*.example.com"), "_.example.com");
        assert_eq!(cert_dir_name("example.com"), "example.com");
    }
}
