// DNS-01 challenge helpers: provider abstraction and shared TXT propagation check.

pub mod cloudflare;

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
async fn txt_record_visible(record_name: &str, expected: &str) -> bool {
    let url = format!("https://cloudflare-dns.com/dns-query?name={record_name}&type=TXT");
    let resp = match http_client()
        .get(&url)
        .header("accept", "application/dns-json")
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(_) => return false,
    };
    let body = match resp.text().await {
        Ok(body) => body,
        Err(_) => return false,
    };
    let value: Value = match serde_json::from_str(&body) {
        Ok(value) => value,
        Err(_) => return false,
    };
    value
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
        .unwrap_or(false)
}

/// Waits until the TXT record is visible through public DNS resolvers.
pub async fn wait_for_txt(record_name: &str, expected: &str) -> Result<(), String> {
    for _ in 0..POLL_ATTEMPTS {
        tokio::time::sleep(POLL_INTERVAL).await;
        if txt_record_visible(record_name, expected).await {
            return Ok(());
        }
    }
    Err(format!(
        "DNS record {record_name} did not propagate in time"
    ))
}
