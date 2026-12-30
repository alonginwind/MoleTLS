// Cloudflare DNS provider for DNS-01 validation.

use serde_json::{json, Value};

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

fn cf_error(body: &str) -> String {
    let message = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("errors").and_then(|e| e.as_array()).map(|list| {
                list.iter()
                    .filter_map(|e| e.get("message").and_then(|m| m.as_str()))
                    .collect::<Vec<_>>()
                    .join("; ")
            })
        })
        .filter(|s| !s.is_empty());
    message.unwrap_or_else(|| body.trim().to_string())
}

/// Finds the Cloudflare zone that owns `domain` by trying its suffixes from longest to shortest.
pub async fn find_zone_id(token: &str, domain: &str) -> Result<String, String> {
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(format!("cannot determine Cloudflare zone for {domain}"));
    }
    for i in 0..=labels.len() - 2 {
        let candidate = labels[i..].join(".");
        let url = format!("{CF_API_BASE}/zones?name={candidate}");
        let resp = super::http_client()
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("Cloudflare zone lookup failed: {e}"))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| format!("failed to read Cloudflare zone response: {e}"))?;
        let value: Value = serde_json::from_str(&body)
            .map_err(|e| format!("invalid Cloudflare zone JSON: {e}"))?;
        if !status.is_success() || value.get("success").and_then(|s| s.as_bool()) != Some(true) {
            return Err(format!(
                "Cloudflare zone lookup HTTP {}: {}",
                status.as_u16(),
                cf_error(&body)
            ));
        }
        if let Some(zone_id) = value
            .get("result")
            .and_then(|r| r.as_array())
            .and_then(|list| {
                list.iter()
                    .find_map(|z| z.get("id").and_then(|id| id.as_str()).map(String::from))
            })
        {
            return Ok(zone_id);
        }
    }
    Err(format!("no Cloudflare zone found for {domain}"))
}

pub async fn create_txt(
    token: &str,
    zone_id: &str,
    name: &str,
    content: &str,
) -> Result<String, String> {
    let url = format!("{CF_API_BASE}/zones/{zone_id}/dns_records");
    let payload = json!({
        "type": "TXT",
        "name": name,
        "content": content,
        "ttl": 120,
    });
    let resp = super::http_client()
        .post(&url)
        .bearer_auth(token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_string(&payload).map_err(|e| e.to_string())?)
        .send()
        .await
        .map_err(|e| format!("Cloudflare create record failed: {e}"))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read Cloudflare create record response: {e}"))?;
    let value: Value = serde_json::from_str(&body)
        .map_err(|e| format!("invalid Cloudflare create record JSON: {e}"))?;
    if !status.is_success() || value.get("success").and_then(|s| s.as_bool()) != Some(true) {
        return Err(format!(
            "Cloudflare create record HTTP {}: {}",
            status.as_u16(),
            cf_error(&body)
        ));
    }
    value
        .get("result")
        .and_then(|r| r.get("id"))
        .and_then(|id| id.as_str())
        .map(String::from)
        .ok_or_else(|| "Cloudflare create record response missing id".to_string())
}

pub async fn delete_txt(token: &str, zone_id: &str, record_id: &str) -> Result<(), String> {
    let url = format!("{CF_API_BASE}/zones/{zone_id}/dns_records/{record_id}");
    let resp = super::http_client()
        .delete(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("Cloudflare delete record failed: {e}"))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read Cloudflare delete response: {e}"))?;
    let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    if !status.is_success() || value.get("success").and_then(|s| s.as_bool()) != Some(true) {
        return Err(format!(
            "Cloudflare delete record HTTP {}: {}",
            status.as_u16(),
            cf_error(&body)
        ));
    }
    Ok(())
}

/// Existing A record content and proxy flag for DDNS comparison.
pub struct ARecord {
    pub id: String,
    pub content: String,
    pub proxied: bool,
}

pub async fn list_a_records(
    token: &str,
    zone_id: &str,
    name: &str,
) -> Result<Vec<ARecord>, String> {
    let url = format!("{CF_API_BASE}/zones/{zone_id}/dns_records");
    let resp = super::http_client()
        .get(&url)
        .query(&[("type", "A"), ("name", name)])
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("Cloudflare list records failed: {e}"))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read Cloudflare list records response: {e}"))?;
    let value: Value = serde_json::from_str(&body)
        .map_err(|e| format!("invalid Cloudflare list records JSON: {e}"))?;
    if !status.is_success() || value.get("success").and_then(|s| s.as_bool()) != Some(true) {
        return Err(format!(
            "Cloudflare list records HTTP {}: {}",
            status.as_u16(),
            cf_error(&body)
        ));
    }
    Ok(value
        .get("result")
        .and_then(|r| r.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|item| {
                    Some(ARecord {
                        id: item.get("id")?.as_str()?.to_string(),
                        content: item.get("content")?.as_str()?.to_string(),
                        proxied: item
                            .get("proxied")
                            .and_then(|p| p.as_bool())
                            .unwrap_or(false),
                    })
                })
                .collect()
        })
        .unwrap_or_default())
}

/// Creates (when `record_id` is None) or replaces an A record; returns the
/// record id reported by the Cloudflare API response when present.
pub async fn save_a_record(
    token: &str,
    zone_id: &str,
    record_id: Option<&str>,
    name: &str,
    content: &str,
    proxied: bool,
) -> Result<Option<String>, String> {
    let payload = json!({
        "type": "A",
        "name": name,
        "content": content,
        // ttl 1 = auto; required value for proxied records.
        "ttl": 1,
        "proxied": proxied,
    });
    let (method, url, action) = match record_id {
        Some(id) => (
            reqwest::Method::PUT,
            format!("{CF_API_BASE}/zones/{zone_id}/dns_records/{id}"),
            "update",
        ),
        None => (
            reqwest::Method::POST,
            format!("{CF_API_BASE}/zones/{zone_id}/dns_records"),
            "create",
        ),
    };
    let resp = super::http_client()
        .request(method, &url)
        .bearer_auth(token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_string(&payload).map_err(|e| e.to_string())?)
        .send()
        .await
        .map_err(|e| format!("Cloudflare {action} record failed: {e}"))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read Cloudflare {action} record response: {e}"))?;
    let value: Value = serde_json::from_str(&body)
        .map_err(|e| format!("invalid Cloudflare {action} record JSON: {e}"))?;
    if !status.is_success() || value.get("success").and_then(|s| s.as_bool()) != Some(true) {
        return Err(format!(
            "Cloudflare {action} record HTTP {}: {}",
            status.as_u16(),
            cf_error(&body)
        ));
    }
    Ok(value
        .get("result")
        .and_then(|r| r.get("id"))
        .and_then(|id| id.as_str())
        .map(String::from))
}
