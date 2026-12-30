// DNS-01 challenge helpers: provider abstraction and shared TXT propagation check.

pub mod cloudflare;
pub mod settings;

use serde_json::Value;
use std::time::Duration;

const POLL_ATTEMPTS: u32 = 30;
const POLL_INTERVAL: Duration = Duration::from_secs(2);

static DNS_HTTP: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    reqwest::Client::builder()
        .user_agent("mole-tls")
        .timeout(Duration::from_secs(30))
        .build()
        .expect("failed to build DNS HTTP client")
});

pub(crate) fn http_client() -> &'static reqwest::Client {
    &DNS_HTTP
}

/// Credentials for the configured DNS provider.
pub enum DnsProvider {
    Cloudflare { api_token: String },
}

/// Identifiers needed to remove a TXT record created for validation.
pub struct TxtRecordHandle {
    pub zone: String,
    pub id: String,
}

impl DnsProvider {
    /// Creates a TXT record and returns the handle needed to delete it later.
    pub async fn create_txt(
        &self,
        domain: &str,
        record_name: &str,
        content: &str,
    ) -> Result<TxtRecordHandle, String> {
        match self {
            DnsProvider::Cloudflare { api_token } => {
                let zone = cloudflare::find_zone_id(api_token, domain).await?;
                let id = cloudflare::create_txt(api_token, &zone, record_name, content).await?;
                Ok(TxtRecordHandle { zone, id })
            }
        }
    }

    pub async fn delete_txt(&self, handle: &TxtRecordHandle) -> Result<(), String> {
        match self {
            DnsProvider::Cloudflare { api_token } => {
                cloudflare::delete_txt(api_token, &handle.zone, &handle.id).await
            }
        }
    }
}

/// Checks TXT records through Cloudflare's public DNS-over-HTTPS endpoint.
async fn txt_record_visible(record_name: &str, expected: &str) -> Result<bool, String> {
    let url = format!("https://cloudflare-dns.com/dns-query?name={record_name}&type=TXT");
    let resp = http_client()
        .get(&url)
        .header("accept", "application/dns-json")
        .send()
        .await
        .map_err(|e| format!("DoH request failed: {e}"))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read DoH response: {e}"))?;
    if !status.is_success() {
        return Err(format!("DoH returned HTTP {}", status.as_u16()));
    }
    let value: Value = serde_json::from_str(&body).map_err(|e| format!("invalid DoH JSON: {e}"))?;
    Ok(value
        .get("Answer")
        .and_then(|a| a.as_array())
        .map(|answers| {
            answers.iter().any(|a| {
                a.get("data")
                    .and_then(|d| d.as_str())
                    .map(|s| s.trim_matches('"').contains(expected))
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false))
}

/// Waits until the TXT record is visible through public DNS resolvers, reporting
/// each attempt through `log(level, message)`.
pub async fn wait_for_txt(
    record_name: &str,
    expected: &str,
    mut log: impl FnMut(&str, String),
) -> Result<(), String> {
    for attempt in 1..=POLL_ATTEMPTS {
        tokio::time::sleep(POLL_INTERVAL).await;
        match txt_record_visible(record_name, expected).await {
            Ok(true) => {
                log(
                    "info",
                    format!(
                        "TXT record {} visible (attempt {}/{})",
                        record_name, attempt, POLL_ATTEMPTS
                    ),
                );
                return Ok(());
            }
            Ok(false) => log(
                "info",
                format!(
                    "waiting for TXT record {} to propagate (attempt {}/{})",
                    record_name, attempt, POLL_ATTEMPTS
                ),
            ),
            Err(e) => log(
                "warn",
                format!(
                    "TXT check for {} failed (attempt {}/{}): {}",
                    record_name, attempt, POLL_ATTEMPTS, e
                ),
            ),
        }
    }
    Err(format!(
        "DNS record {record_name} did not propagate in time"
    ))
}
