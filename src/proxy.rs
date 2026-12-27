// Domain-based reverse proxy: shared config state and request forwarding.

use axum::{
    body::Body,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use crate::acme::AcmeState;
use crate::auth::{Account, AuthState};
use crate::listeners::Listeners;
use crate::stun::StunState;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, RwLock};

// Proxy entries file (relative to the working directory).
const PROXIES_FILE: &str = "proxies.json";

// Reuse a single client for connection pooling
static HTTP_CLIENT: LazyLock<Client<hyper_util::client::legacy::connect::HttpConnector, Body>> =
    LazyLock::new(|| Client::builder(TokioExecutor::new()).build_http());

#[derive(Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub name: String,
    pub domain: String,
    pub target_url: String,
    pub port: u16,
    pub tls: bool,
}

#[derive(Clone)]
pub struct AppState {
    pub proxies: Arc<RwLock<Vec<ProxyConfig>>>,
    pub listeners: Listeners,
    pub account: Arc<RwLock<Account>>,
    pub auth: Arc<AuthState>,
    pub acme: Arc<AcmeState>,
    pub stun: Arc<StunState>,
    pub admin_bind: std::net::SocketAddr,
}

/// Loads the persisted proxy entries; a missing file means no entries yet.
fn load_proxies() -> Vec<ProxyConfig> {
    match fs::read_to_string(PROXIES_FILE) {
        Ok(raw) => match serde_json::from_str::<Vec<ProxyConfig>>(&raw) {
            Ok(proxies) => proxies,
            Err(e) => {
                tracing::error!("failed to parse {PROXIES_FILE}: {e}; starting with no proxies");
                Vec::new()
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            tracing::error!("failed to read {PROXIES_FILE}: {e}; starting with no proxies");
            Vec::new()
        }
    }
}

/// Persists the proxy entries atomically.
pub fn save_proxies(proxies: &[ProxyConfig]) -> std::io::Result<()> {
    let tmp = format!("{PROXIES_FILE}.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(proxies).unwrap())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, PROXIES_FILE)
}

impl AppState {
    pub fn new() -> Result<Self, String> {
        let account = Account::load_or_init()?;
        Ok(AppState {
            proxies: Arc::new(RwLock::new(load_proxies())),
            listeners: Listeners::default(),
            account: Arc::new(RwLock::new(account)),
            auth: Arc::new(AuthState::new()),
            acme: Arc::new(AcmeState::new()),
            stun: Arc::new(StunState::new()),
            admin_bind: crate::status::admin_bind_addr(),
        })
    }
}

/// Returns true when `host` is covered by `pattern`. A `*.` prefix matches
/// exactly one extra label (`*.example.com` matches `a.example.com`, but not
/// `example.com` or `a.b.example.com`). Comparison is case-insensitive.
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let Some(base) = pattern.strip_prefix("*.") else {
        return pattern == host;
    };
    if !base.contains('.') {
        return false;
    }
    match host.strip_suffix(base).and_then(|rest| rest.strip_suffix('.')) {
        Some(label) => !label.is_empty() && !label.contains('.'),
        None => false,
    }
}

fn find_proxy_by_domain<'a>(
    configs: &'a [ProxyConfig],
    host: &str,
    port: u16,
) -> Option<&'a ProxyConfig> {
    // Exact domain entries take precedence over wildcard entries on the same port.
    configs
        .iter()
        .find(|c| c.port == port && !c.domain.starts_with("*.") && domain_matches(&c.domain, host))
        .or_else(|| {
            configs
                .iter()
                .find(|c| c.port == port && domain_matches(&c.domain, host))
        })
}

/// Extracts the Host header without its port suffix.
pub fn host_header(req: &Request) -> String {
    req.headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string()
}

async fn proxy_to(req: Request, config: &ProxyConfig, peer: IpAddr) -> impl IntoResponse {
    let method = req.method().clone();
    let path = req.uri().path();
    let query = req.uri().query().unwrap_or("");

    let target_base = config.target_url.trim_end_matches('/');
    let uri = if query.is_empty() {
        format!("{}{}", target_base, path)
    } else {
        format!("{}{}?{}", target_base, path, query)
    };

    tracing::info!("{} {} -> {}", method, path, uri);

    let (parts, body) = req.into_parts();
    let target_host = config.target_url.split("://").nth(1).unwrap_or(&config.target_url);
    let target_host = target_host.split('/').next().unwrap_or(target_host);

    let mut builder = hyper::Request::builder().method(method).uri(&uri);
    for (k, v) in &parts.headers {
        if k != "host" && k != "x-forwarded-proto" && k != "x-forwarded-for" {
            builder = builder.header(k, v);
        }
    }
    builder = builder.header("Host", target_host);
    // Tells the admin API whether the client connected to us over TLS.
    builder = builder.header(
        "X-Forwarded-Proto",
        if config.tls { "https" } else { "http" },
    );
    // Overwrite any client-supplied X-Forwarded-For with the socket peer so the
    // admin API can rate limit by the real client IP.
    builder = builder.header("X-Forwarded-For", peer.to_string());

    let outbound = match builder.body(body) {
        Ok(req) => req,
        Err(e) => {
            tracing::error!("Failed to build request: {}", e);
            return StatusCode::BAD_REQUEST.into_response();
        }
    };

    match HTTP_CLIENT.request(outbound).await {
        Ok(resp) => resp.into_response(),
        Err(e) => {
            tracing::error!("Backend request failed: {}", e);
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

/// Forward the request to the proxy entry matching `req_host` on listener `port`.
/// Returns `None` when no domain matches so the caller can fall through.
pub async fn forward(
    req: Request,
    state: &AppState,
    req_host: &str,
    port: u16,
    peer: IpAddr,
) -> Option<Response<Body>> {
    let configs = state.proxies.read().unwrap().clone();
    let config = find_proxy_by_domain(&configs, req_host, port)?;

    tracing::info!("{} {} -> {}", req_host, req.uri().path(), config.target_url);
    Some(proxy_to(req, config, peer).await.into_response())
}

/// Entry point for a per-port proxy listener: matches the Host header among
/// proxy entries bound to `port`, otherwise logs and returns 404.
pub async fn handle_on_port(
    req: Request,
    state: AppState,
    port: u16,
    peer: IpAddr,
) -> Response<Body> {
    let req_host = host_header(&req);
    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();

    if let Some(resp) = forward(req, &state, &req_host, port, peer).await {
        return resp;
    }

    tracing::warn!(
        "no proxy matched: {} {} (host: {}, port: {})",
        method,
        raw_path,
        req_host,
        port
    );
    StatusCode::NOT_FOUND.into_response()
}
