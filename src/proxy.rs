// Domain-based reverse proxy: grouped web services and request forwarding.

use crate::acme::AcmeState;
use crate::auth::{Account, AuthState};
use crate::ddns::DdnsState;
use crate::dns::settings::DnsState;
use crate::listeners::Listeners;
use crate::logs::{self, ConnectionLog, LogStore, DEFAULT_RULE_KEY};
use crate::status::LISTEN_PORT;
use crate::stun::StunState;
use axum::{
    body::Body,
    extract::Request,
    http::{header, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, RwLock};

// Proxy entries file (relative to the working directory).
const PROXIES_FILE: &str = "proxies.json";

// Reuse a single client for connection pooling
static HTTP_CLIENT: LazyLock<Client<hyper_util::client::legacy::connect::HttpConnector, Body>> =
    LazyLock::new(|| Client::builder(TokioExecutor::new()).build_http());

/// One sub-rule under a web service, matching a host and forwarding to a backend.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProxyRule {
    pub name: String,
    // Subdomain prefix combined with the group's `domain_suffix`, or a full
    // domain when the suffix is empty. `@` / empty mean the suffix itself.
    pub host: String,
    // Optional request path prefix (e.g. `/ws/id`) matched on segment
    // boundaries. Empty matches every path under the host.
    pub path_prefix: String,
    pub target_url: String,
    // By default the client's Host header is passed through so backends that
    // check Host/Origin consistency see the public domain. Enable this to
    // rewrite it to the target URL's host instead.
    pub rewrite_host: bool,
    // Require a valid client certificate issued by the built-in mTLS CA
    // (only meaningful when the web service has TLS enabled).
    pub mtls: bool,
    // When enabled, every IP whitelist group participates: matching requests
    // add the source IP to all groups. Mutually exclusive with `mtls`.
    pub whitelist: bool,
}

/// A web service groups sub-rules sharing one listener port, TLS switch and
/// common domain suffix, plus a default action for unmatched hosts/SNI.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProxyGroup {
    pub name: String,
    pub port: u16,
    pub tls: bool,
    pub domain_suffix: String,
    // "close" (404 + Connection: close) or "redirect" (302).
    pub default_action: String,
    // Redirect URL template when default_action == "redirect" ({host}/{port}).
    pub default_target: String,
    pub rules: Vec<ProxyRule>,
}

/// Legacy flat proxy entry format, migrated automatically on first load.
#[derive(Deserialize)]
struct LegacyProxyConfig {
    name: String,
    domain: String,
    target_url: String,
    port: u16,
    tls: bool,
}

#[derive(Clone)]
pub struct AppState {
    pub proxies: Arc<RwLock<Vec<ProxyGroup>>>,
    pub listeners: Listeners,
    pub account: Arc<RwLock<Account>>,
    pub auth: Arc<AuthState>,
    pub acme: Arc<AcmeState>,
    pub mtls: Arc<crate::mtls::MtlsState>,
    pub ip_whitelist: Arc<crate::whitelist::WhitelistState>,
    pub dns: Arc<DnsState>,
    pub ddns: Arc<DdnsState>,
    pub stun: Arc<StunState>,
    pub logs: Arc<LogStore>,
    pub admin_bind: std::net::SocketAddr,
    pub restart: Arc<crate::update::RestartState>,
    pub updating: Arc<std::sync::atomic::AtomicBool>,
}

/// Returns the effective domain for `rule` inside `group`: `{host}.{suffix}`,
/// the suffix itself for empty/`@`, or the full host when the suffix is empty.
/// A host that already ends with the suffix is used as-is.
pub fn rule_domain(group: &ProxyGroup, rule: &ProxyRule) -> String {
    let host = rule.host.trim().trim_end_matches('.').to_ascii_lowercase();
    let suffix = group
        .domain_suffix
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if suffix.is_empty() {
        return host;
    }
    if host.is_empty() || host == "@" {
        return suffix;
    }
    if host == suffix || host.ends_with(&format!(".{suffix}")) {
        return host;
    }
    format!("{host}.{suffix}")
}

fn migrate_legacy(legacy: Vec<LegacyProxyConfig>) -> Vec<ProxyGroup> {
    let mut groups: Vec<ProxyGroup> = Vec::new();
    for entry in legacy {
        let pos = match groups
            .iter()
            .position(|g| g.port == entry.port && g.tls == entry.tls)
        {
            Some(pos) => pos,
            None => {
                let base = format!("service-{}", entry.port);
                let mut name = base.clone();
                let mut n = 2;
                while groups.iter().any(|g| g.name == name) {
                    name = format!("{base}-{n}");
                    n += 1;
                }
                groups.push(ProxyGroup {
                    name,
                    port: entry.port,
                    tls: entry.tls,
                    domain_suffix: String::new(),
                    default_action: "close".to_string(),
                    default_target: String::new(),
                    rules: Vec::new(),
                });
                groups.len() - 1
            }
        };
        let group = &mut groups[pos];
        let domain = entry
            .domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if group.rules.iter().any(|r| {
            r.host
                .trim()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&domain)
        }) {
            tracing::warn!(
                "skipping duplicate legacy proxy domain `{}` on port {}",
                domain,
                entry.port
            );
            continue;
        }
        let mut rule_name = entry.name.trim().to_string();
        if rule_name.is_empty() {
            rule_name = format!("rule-{}", group.rules.len() + 1);
        }
        let base = rule_name.clone();
        let mut n = 2;
        while group.rules.iter().any(|r| r.name == rule_name) {
            rule_name = format!("{base}-{n}");
            n += 1;
        }
        group.rules.push(ProxyRule {
            name: rule_name,
            host: domain,
            path_prefix: String::new(),
            target_url: entry.target_url,
            rewrite_host: false,
            mtls: false,
            whitelist: false,
        });
    }
    groups
}

/// Loads the persisted web services; a missing file means none yet. Legacy
/// flat entries are grouped by port and saved in the new format.
fn load_proxies() -> Vec<ProxyGroup> {
    match fs::read_to_string(PROXIES_FILE) {
        Ok(raw) => match serde_json::from_str::<Vec<ProxyGroup>>(&raw) {
            Ok(proxies) => proxies,
            Err(e) => match serde_json::from_str::<Vec<LegacyProxyConfig>>(&raw) {
                Ok(legacy) => {
                    let legacy_count = legacy.len();
                    let groups = migrate_legacy(legacy);
                    if let Err(se) = save_proxies(&groups) {
                        tracing::warn!("failed to persist migrated {PROXIES_FILE}: {se}");
                    }
                    tracing::info!(
                        "migrated {} legacy proxy entries into {} web services",
                        legacy_count,
                        groups.len()
                    );
                    groups
                }
                Err(_) => {
                    tracing::error!(
                        "failed to parse {PROXIES_FILE}: {e}; starting with no proxies"
                    );
                    Vec::new()
                }
            },
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            tracing::error!("failed to read {PROXIES_FILE}: {e}; starting with no proxies");
            Vec::new()
        }
    }
}

/// Persists the proxy entries atomically.
pub fn save_proxies(proxies: &[ProxyGroup]) -> std::io::Result<()> {
    let data = serde_json::to_string_pretty(proxies).unwrap();
    crate::storage::write_atomic(PROXIES_FILE, data.as_bytes(), true)
}

impl AppState {
    pub fn new() -> Result<Self, String> {
        let account = Account::load_or_init()?;
        let mtls = crate::mtls::MtlsState::load_or_init()?;
        let ip_whitelist = crate::whitelist::WhitelistState::load_or_init()?;
        Ok(AppState {
            proxies: Arc::new(RwLock::new(load_proxies())),
            listeners: Listeners::default(),
            account: Arc::new(RwLock::new(account)),
            auth: Arc::new(AuthState::new()),
            acme: Arc::new(AcmeState::new()),
            mtls: Arc::new(mtls),
            ip_whitelist: Arc::new(ip_whitelist),
            dns: Arc::new(DnsState::new()),
            ddns: Arc::new(DdnsState::new()),
            stun: Arc::new(StunState::new()),
            logs: Arc::new(LogStore::new()),
            admin_bind: crate::status::admin_bind_addr(),
            restart: Arc::new(crate::update::RestartState::default()),
            updating: Arc::new(std::sync::atomic::AtomicBool::new(false)),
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
    match host
        .strip_suffix(base)
        .and_then(|rest| rest.strip_suffix('.'))
    {
        Some(label) => !label.is_empty() && !label.contains('.'),
        None => false,
    }
}

/// Returns true when request `path` is covered by `prefix` on a segment
/// boundary: `/ws/id` matches `/ws/id`, `/ws/id/...` but not `/ws/id2`.
/// An empty prefix matches every path.
pub(crate) fn path_matches(prefix: &str, path: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .map(|rest| rest.starts_with('/'))
            .unwrap_or(false)
}

fn best_path_rule<'a, I: Iterator<Item = &'a ProxyRule>>(
    rules: I,
    path: &str,
) -> Option<&'a ProxyRule> {
    let mut best: Option<&ProxyRule> = None;
    for rule in rules {
        if !path_matches(&rule.path_prefix, path) {
            continue;
        }
        if best.map_or(true, |b| rule.path_prefix.len() > b.path_prefix.len()) {
            best = Some(rule);
        }
    }
    best
}

/// Matches a host and request path: exact domains take precedence over
/// wildcard rules, and within the same tier the longest path prefix wins.
pub(crate) fn find_rule_for_path<'a>(
    group: &'a ProxyGroup,
    host: &str,
    path: &str,
) -> Option<&'a ProxyRule> {
    best_path_rule(
        group.rules.iter().filter(|r| {
            let domain = rule_domain(group, r);
            !domain.starts_with("*.") && domain_matches(&domain, host)
        }),
        path,
    )
    .or_else(|| {
        best_path_rule(
            group
                .rules
                .iter()
                .filter(|r| domain_matches(&rule_domain(group, r), host)),
            path,
        )
    })
}

/// Host-only match used where no request path is available (CONNECT/SNI and
/// connection-event attribution). Exact domains take precedence over
/// wildcard rules; a catch-all rule (empty path) is preferred within a tier.
pub(crate) fn find_rule<'a>(group: &'a ProxyGroup, host: &str) -> Option<&'a ProxyRule> {
    let pick = |rules: &mut dyn Iterator<Item = &'a ProxyRule>| -> Option<&'a ProxyRule> {
        let mut first: Option<&ProxyRule> = None;
        for rule in rules {
            if rule.path_prefix.is_empty() {
                return Some(rule);
            }
            if first.is_none() {
                first = Some(rule);
            }
        }
        first
    };
    pick(&mut group.rules.iter().filter(|r| {
        let domain = rule_domain(group, r);
        !domain.starts_with("*.") && domain_matches(&domain, host)
    }))
    .or_else(|| {
        pick(
            &mut group
                .rules
                .iter()
                .filter(|r| domain_matches(&rule_domain(group, r), host)),
        )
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

/// Parses a `tcp://host:port` sub-rule target into `(host, port)`.
fn parse_tcp_target(target_url: &str) -> Option<(String, u16)> {
    let url = reqwest::Url::parse(target_url).ok()?;
    if url.scheme() != "tcp" {
        return None;
    }
    Some((url.host_str()?.to_string(), url.port()?))
}

/// Splits an HTTP target into the origin used for forwarding and an optional
/// entry `Location` (path, query and fragment). A target whose path is not the
/// root path (e.g. `http://127.0.0.1:9090/ui/metacubexd/`) is treated as an
/// entry address: root GET/HEAD requests redirect to its path/query/fragment
/// while every other request is forwarded to the origin with its original
/// path. Targets on the root path have no entry redirect.
pub(crate) fn split_http_target(target_url: &str) -> (String, Option<String>) {
    let Ok(url) = reqwest::Url::parse(target_url) else {
        return (target_url.to_string(), None);
    };
    if url.scheme() != "http" {
        return (target_url.to_string(), None);
    }
    let origin = url.origin().ascii_serialization();
    if url.path() == "/" {
        return (origin, None);
    }
    let query = url.query().map(|q| format!("?{q}")).unwrap_or_default();
    let fragment = url.fragment().map(|f| format!("#{f}")).unwrap_or_default();
    let entry = format!("{}{}{}", url.path(), query, fragment);
    (origin, Some(entry))
}

async fn proxy_to(
    mut req: Request,
    target_url: &str,
    tls: bool,
    peer: IpAddr,
    rewrite_host: bool,
) -> Response<Body> {
    let method = req.method().clone();
    let path = req.uri().path();
    let query = req.uri().query().unwrap_or("");

    let target_base = target_url.trim_end_matches('/');
    let uri = if query.is_empty() {
        format!("{}{}", target_base, path)
    } else {
        format!("{}{}?{}", target_base, path, query)
    };

    tracing::info!("{} {} -> {}", method, path, uri);

    // Take the client-side upgrade handle before the request is split so an
    // upgraded connection (e.g. WebSocket) can be tunneled after a 101 reply.
    let client_upgrade = hyper::upgrade::on(&mut req);
    let (parts, body) = req.into_parts();
    let target_host = target_url.split("://").nth(1).unwrap_or(target_url);
    let target_host = target_host.split('/').next().unwrap_or(target_host);

    let mut builder = hyper::Request::builder().method(method).uri(&uri);
    for (k, v) in &parts.headers {
        if k == "x-forwarded-proto" || k == "x-forwarded-for" {
            continue;
        }
        if k == "host" && rewrite_host {
            continue;
        }
        builder = builder.header(k, v);
    }
    if rewrite_host {
        builder = builder.header("Host", target_host);
    }
    // Tells the admin API whether the client connected to us over TLS.
    builder = builder.header("X-Forwarded-Proto", if tls { "https" } else { "http" });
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
        Ok(mut resp) => {
            if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                let backend_upgrade = hyper::upgrade::on(&mut resp);
                // The 101 response carries no body; the tunnel takes over the
                // raw connections once both upgrades have been handed over.
                let (parts, _) = resp.into_parts();
                tokio::spawn(async move {
                    match tokio::try_join!(client_upgrade, backend_upgrade) {
                        Ok((client, backend)) => {
                            let mut client = TokioIo::new(client);
                            let mut backend = TokioIo::new(backend);
                            if let Err(e) =
                                tokio::io::copy_bidirectional(&mut client, &mut backend).await
                            {
                                tracing::debug!("upgraded tunnel closed: {}", e);
                            }
                        }
                        Err(e) => tracing::debug!("upgrade failed: {}", e),
                    }
                });
                return Response::from_parts(parts, Body::empty());
            }
            resp.into_response()
        }
        Err(e) => {
            tracing::error!("Backend request failed: {}", e);
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

/// When IP whitelist is enabled on the rule, only source IPs present in the
/// permanent or temporary list are allowed; all other sources are rejected.
fn check_ip_whitelist(
    state: &AppState,
    rule: &ProxyRule,
    peer: IpAddr,
) -> Result<(), &'static str> {
    if !rule.whitelist {
        return Ok(());
    }
    if state.ip_whitelist.is_whitelisted(peer) {
        Ok(())
    } else {
        Err("ip_not_whitelisted")
    }
}

/// Returns true when connection logs for `peer` should be skipped: sub-rules
/// with mTLS or IP whitelist enabled stay silent for whitelisted source IPs.
fn suppress_rule_log(state: &AppState, rule: &ProxyRule, peer: IpAddr) -> bool {
    (rule.mtls || rule.whitelist) && state.ip_whitelist.is_whitelisted(peer)
}

fn default_response(group: &ProxyGroup, host: &str, port: u16) -> Response<Body> {
    match group.default_action.as_str() {
        "redirect" => {
            let target = group
                .default_target
                .replace("{host}", host)
                .replace("{port}", &port.to_string());
            match HeaderValue::from_str(&target) {
                Ok(location) => Response::builder()
                    .status(StatusCode::FOUND)
                    .header(header::LOCATION, location)
                    .body(Body::empty())
                    .unwrap_or_else(|_| StatusCode::BAD_REQUEST.into_response()),
                Err(_) => StatusCode::BAD_REQUEST.into_response(),
            }
        }
        // "close" (and legacy "404"): answer 404 and close the connection.
        _ => {
            let mut resp = StatusCode::NOT_FOUND.into_response();
            resp.headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            resp
        }
    }
}

/// Entry point for a web-service listener: matches the Host header among the
/// group's sub-rules, otherwise applies the group's default action. `CONNECT`
/// requests are routed by TLS SNI to `tcp://` sub-rules as raw TCP tunnels.
pub async fn handle_on_port(
    req: Request,
    state: AppState,
    port: u16,
    peer: IpAddr,
    sni: &str,
    client_cert: bool,
) -> Response<Body> {
    if req.method() == Method::CONNECT {
        return handle_connect(req, state, port, peer, sni, client_cert).await;
    }
    let req_host = host_header(&req);
    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();
    let groups = state.proxies.read().unwrap().clone();
    let Some(group) = groups.iter().find(|g| g.port == port).cloned() else {
        tracing::warn!(
            "no web service for port {}: {} {} (host: {})",
            port,
            method,
            raw_path,
            req_host
        );
        return StatusCode::NOT_FOUND.into_response();
    };

    let Some(rule) = find_rule_for_path(&group, &req_host, &raw_path).cloned() else {
        tracing::warn!(
            "no rule matched: {} {} (host: {}, port: {}, default: {})",
            method,
            raw_path,
            req_host,
            port,
            group.default_action
        );
        let started = std::time::Instant::now();
        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let response = default_response(&group, &req_host, port);
        state.logs.record(
            &group.name,
            DEFAULT_RULE_KEY,
            ConnectionLog {
                time: logs::format_time_local(logs::now_millis()),
                client_ip: peer.to_string(),
                method: method.to_string(),
                host: req_host,
                path: format!("{raw_path}{query}"),
                status: response.status().as_u16(),
                duration_ms: started.elapsed().as_millis() as u64,
                note: String::new(),
            },
        );
        return response;
    };

    // Defense in depth: the TLS layer already requires a client certificate
    // when the SNI matches an mTLS rule, but the request may arrive with a
    // different Host header, so enforce it for the matched rule here as well.
    if rule.mtls && !client_cert {
        tracing::warn!(
            "{} {} (host: {}) rejected: mTLS client certificate required",
            method,
            raw_path,
            req_host
        );
        let started = std::time::Instant::now();
        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let response = StatusCode::FORBIDDEN.into_response();
        if !suppress_rule_log(&state, &rule, peer) {
            state.logs.record(
                &group.name,
                &rule.name,
                ConnectionLog {
                    time: logs::format_time_local(logs::now_millis()),
                    client_ip: peer.to_string(),
                    method: method.to_string(),
                    host: req_host,
                    path: format!("{raw_path}{query}"),
                    status: response.status().as_u16(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    note: "mTLS client certificate required".to_string(),
                },
            );
        }
        return response;
    }

    if let Err(code) = check_ip_whitelist(&state, &rule, peer) {
        tracing::warn!(
            "{} {} (host: {}) rejected: IP whitelist error: {}",
            method,
            raw_path,
            req_host,
            code
        );
        let started = std::time::Instant::now();
        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let response = StatusCode::FORBIDDEN.into_response();
        state.logs.record(
            &group.name,
            &rule.name,
            ConnectionLog {
                time: logs::format_time_local(logs::now_millis()),
                client_ip: peer.to_string(),
                method: method.to_string(),
                host: req_host,
                path: format!("{raw_path}{query}"),
                status: response.status().as_u16(),
                duration_ms: started.elapsed().as_millis() as u64,
                note: format!("ip whitelist error: {code}"),
            },
        );
        return response;
    }

    // `tcp://` sub-rules are CONNECT-only tunnels; serving plain HTTP to them
    // would bypass their intended protocol.
    if parse_tcp_target(&rule.target_url).is_some() {
        tracing::warn!(
            "{} {} (host: {}) rejected: tcp rule requires CONNECT",
            method,
            raw_path,
            req_host
        );
        let started = std::time::Instant::now();
        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let response = StatusCode::METHOD_NOT_ALLOWED.into_response();
        if !suppress_rule_log(&state, &rule, peer) {
            state.logs.record(
                &group.name,
                &rule.name,
                ConnectionLog {
                    time: logs::format_time_local(logs::now_millis()),
                    client_ip: peer.to_string(),
                    method: method.to_string(),
                    host: req_host,
                    path: format!("{raw_path}{query}"),
                    status: response.status().as_u16(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    note: "tcp rule requires CONNECT".to_string(),
                },
            );
        }
        return response;
    }

    tracing::info!(
        "{} {} (host: {}) -> {}",
        method,
        raw_path,
        req_host,
        rule.target_url
    );
    let (target_base, entry_location) = split_http_target(&rule.target_url);
    if raw_path == "/" && (method == Method::GET || method == Method::HEAD) {
        if let Some(location) = entry_location.as_deref() {
            let response = match HeaderValue::from_str(location) {
                Ok(loc) => Response::builder()
                    .status(StatusCode::FOUND)
                    .header(header::LOCATION, loc)
                    .body(Body::empty())
                    .unwrap_or_else(|_| StatusCode::BAD_REQUEST.into_response()),
                Err(_) => StatusCode::BAD_REQUEST.into_response(),
            };
            if !suppress_rule_log(&state, &rule, peer) {
                state.logs.record(
                    &group.name,
                    &rule.name,
                    ConnectionLog {
                        time: logs::format_time_local(logs::now_millis()),
                        client_ip: peer.to_string(),
                        method: method.to_string(),
                        host: req_host,
                        path: raw_path,
                        status: response.status().as_u16(),
                        duration_ms: 0,
                        note: String::new(),
                    },
                );
            }
            return response;
        }
    }
    let started = std::time::Instant::now();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let response = proxy_to(req, &target_base, group.tls, peer, rule.rewrite_host).await;
    // Whitelist add-IP link hits are always logged (even from whitelisted IPs)
    // and carry the IP that was added to the whitelist.
    let is_addip = raw_path.starts_with("/api/addip/");
    if is_addip || !suppress_rule_log(&state, &rule, peer) {
        let note = if is_addip && response.status().is_success() {
            format!("whitelist added: {peer}")
        } else {
            String::new()
        };
        state.logs.record(
            &group.name,
            &rule.name,
            ConnectionLog {
                time: logs::format_time_local(logs::now_millis()),
                client_ip: peer.to_string(),
                method: method.to_string(),
                host: req_host,
                path: format!("{raw_path}{query}"),
                status: response.status().as_u16(),
                duration_ms: started.elapsed().as_millis() as u64,
                note,
            },
        );
    }
    response
}

fn record_connect_log(
    state: &AppState,
    group: &ProxyGroup,
    rule_key: &str,
    peer: IpAddr,
    sni: &str,
    authority: &str,
    status: u16,
    duration_ms: u64,
    note: String,
) {
    state.logs.record(
        &group.name,
        rule_key,
        ConnectionLog {
            time: logs::format_time_local(logs::now_millis()),
            client_ip: peer.to_string(),
            method: "CONNECT".to_string(),
            host: sni.to_string(),
            path: authority.to_string(),
            status,
            duration_ms,
            note,
        },
    );
}

/// Handles a `CONNECT` request: routes on TLS SNI to a `tcp://` sub-rule and
/// tunnels the connection to the configured target host:port. The CONNECT
/// request-target is ignored so this cannot be used as an open proxy.
async fn handle_connect(
    mut req: Request,
    state: AppState,
    port: u16,
    peer: IpAddr,
    sni: &str,
    client_cert: bool,
) -> Response<Body> {
    let authority = req.uri().to_string();
    let groups = state.proxies.read().unwrap().clone();
    let Some(group) = groups.iter().find(|g| g.port == port).cloned() else {
        tracing::warn!(
            "no web service for port {}: CONNECT {} (sni: {})",
            port,
            authority,
            sni
        );
        return StatusCode::NOT_FOUND.into_response();
    };

    let Some(rule) = find_rule(&group, sni).cloned() else {
        tracing::warn!(
            "no rule matched: CONNECT {} (sni: {}, port: {}, default: {})",
            authority,
            sni,
            port,
            group.default_action
        );
        let started = std::time::Instant::now();
        let response = default_response(&group, sni, port);
        record_connect_log(
            &state,
            &group,
            DEFAULT_RULE_KEY,
            peer,
            sni,
            &authority,
            response.status().as_u16(),
            started.elapsed().as_millis() as u64,
            String::new(),
        );
        return response;
    };

    let quiet = suppress_rule_log(&state, &rule, peer);

    if rule.mtls && !client_cert {
        tracing::warn!(
            "CONNECT {} (sni: {}) rejected: mTLS client certificate required",
            authority,
            sni
        );
        let response = StatusCode::FORBIDDEN.into_response();
        if !quiet {
            record_connect_log(
                &state,
                &group,
                &rule.name,
                peer,
                sni,
                &authority,
                response.status().as_u16(),
                0,
                "mTLS client certificate required".to_string(),
            );
        }
        return response;
    }

    if let Err(code) = check_ip_whitelist(&state, &rule, peer) {
        tracing::warn!(
            "CONNECT {} (sni: {}) rejected: IP whitelist error: {}",
            authority,
            sni,
            code
        );
        let response = StatusCode::FORBIDDEN.into_response();
        record_connect_log(
            &state,
            &group,
            &rule.name,
            peer,
            sni,
            &authority,
            response.status().as_u16(),
            0,
            format!("ip whitelist error: {code}"),
        );
        return response;
    }

    let Some((target_host, target_port)) = parse_tcp_target(&rule.target_url) else {
        tracing::warn!(
            "CONNECT rejected for HTTP rule {} (target: {}, sni: {})",
            rule.name,
            rule.target_url,
            sni
        );
        let response = StatusCode::METHOD_NOT_ALLOWED.into_response();
        if !quiet {
            record_connect_log(
                &state,
                &group,
                &rule.name,
                peer,
                sni,
                &authority,
                response.status().as_u16(),
                0,
                "CONNECT requires a tcp:// target".to_string(),
            );
        }
        return response;
    };

    // Defense in depth: the management port must never be tunneled.
    if target_port == LISTEN_PORT {
        tracing::warn!("CONNECT target port {} is reserved", target_port);
        let response = StatusCode::FORBIDDEN.into_response();
        if !quiet {
            record_connect_log(
                &state,
                &group,
                &rule.name,
                peer,
                sni,
                &authority,
                response.status().as_u16(),
                0,
                "reserved target port".to_string(),
            );
        }
        return response;
    }

    let started = std::time::Instant::now();
    let backend = match tokio::net::TcpStream::connect((target_host.as_str(), target_port)).await {
        Ok(stream) => stream,
        Err(e) => {
            tracing::error!(
                "CONNECT {} (sni: {}) to {}:{} failed: {}",
                authority,
                sni,
                target_host,
                target_port,
                e
            );
            let response = StatusCode::BAD_GATEWAY.into_response();
            if !quiet {
                record_connect_log(
                    &state,
                    &group,
                    &rule.name,
                    peer,
                    sni,
                    &authority,
                    response.status().as_u16(),
                    started.elapsed().as_millis() as u64,
                    format!("connect failed: {e}"),
                );
            }
            return response;
        }
    };
    tracing::info!(
        "CONNECT {} (sni: {}) -> {}:{}",
        authority,
        sni,
        target_host,
        target_port
    );
    let client_upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        match client_upgrade.await {
            Ok(upgraded) => {
                let mut client = TokioIo::new(upgraded);
                let mut backend = backend;
                if let Err(e) = tokio::io::copy_bidirectional(&mut client, &mut backend).await {
                    tracing::debug!("CONNECT tunnel closed: {}", e);
                }
            }
            Err(e) => tracing::debug!("CONNECT upgrade failed: {}", e),
        }
    });
    let response = Response::builder()
        .status(StatusCode::OK)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response());
    if !quiet {
        record_connect_log(
            &state,
            &group,
            &rule.name,
            peer,
            sni,
            &authority,
            response.status().as_u16(),
            started.elapsed().as_millis() as u64,
            String::new(),
        );
    }
    response
}

/// Records a listener-level connection event (no HTTP request was produced, or
/// TLS failed) on the service owning `port`, attributed to the matching rule
/// when `host` (SNI) matches one, otherwise to the service's default logs.
pub fn record_connection_event(
    state: &AppState,
    port: u16,
    peer: IpAddr,
    method: &str,
    host: &str,
    note: String,
    status: u16,
    duration_ms: u64,
) {
    let groups = state.proxies.read().unwrap().clone();
    let Some(group) = groups.iter().find(|g| g.port == port) else {
        return;
    };
    let matched_rule = if host.is_empty() {
        None
    } else {
        find_rule(group, host)
    };
    if let Some(rule) = matched_rule {
        if suppress_rule_log(state, rule, peer) {
            return;
        }
    }
    let key = matched_rule
        .map(|r| r.name.as_str())
        .unwrap_or(DEFAULT_RULE_KEY);
    state.logs.record(
        &group.name,
        key,
        ConnectionLog {
            time: logs::format_time_local(logs::now_millis()),
            client_ip: peer.to_string(),
            method: method.to_string(),
            host: host.to_string(),
            path: String::new(),
            status,
            duration_ms,
            note,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(suffix: &str, rules: Vec<ProxyRule>) -> ProxyGroup {
        ProxyGroup {
            name: "service".to_string(),
            port: 8080,
            tls: false,
            domain_suffix: suffix.to_string(),
            default_action: "close".to_string(),
            default_target: String::new(),
            rules,
        }
    }

    fn rule(name: &str, host: &str) -> ProxyRule {
        ProxyRule {
            name: name.to_string(),
            host: host.to_string(),
            path_prefix: String::new(),
            target_url: "http://127.0.0.1:3000".to_string(),
            rewrite_host: false,
            mtls: false,
            whitelist: false,
        }
    }

    #[test]
    fn parse_tcp_target_reads_host_and_port() {
        assert_eq!(
            parse_tcp_target("tcp://127.0.0.1:22"),
            Some(("127.0.0.1".to_string(), 22))
        );
        assert_eq!(parse_tcp_target("http://127.0.0.1:8080"), None);
        assert_eq!(parse_tcp_target("tcp://127.0.0.1"), None);
    }

    #[test]
    fn rule_domain_combines_host_and_suffix() {
        let g = group("example.com", Vec::new());
        assert_eq!(rule_domain(&g, &rule("api", "api")), "api.example.com");
        assert_eq!(rule_domain(&g, &rule("apex", "@")), "example.com");
        assert_eq!(rule_domain(&g, &rule("apex", "")), "example.com");
        assert_eq!(
            rule_domain(&g, &rule("full", "api.example.com")),
            "api.example.com"
        );
        assert_eq!(rule_domain(&g, &rule("base", "example.com")), "example.com");
    }

    #[test]
    fn rule_domain_normalizes_case_dots_and_empty_suffix() {
        let g = group(" .Example.COM. ", Vec::new());
        assert_eq!(rule_domain(&g, &rule("api", " API ")), "api.example.com");
        let bare = group("", Vec::new());
        assert_eq!(
            rule_domain(&bare, &rule("full", " API.Example.COM. ")),
            "api.example.com"
        );
        assert_eq!(rule_domain(&bare, &rule("empty", "")), "");
    }

    #[test]
    fn domain_matches_exact_and_wildcard() {
        assert!(domain_matches("example.com", "example.com"));
        assert!(domain_matches("Example.COM.", "example.com"));
        assert!(!domain_matches("example.com", "www.example.com"));

        assert!(domain_matches("*.example.com", "a.example.com"));
        assert!(domain_matches("*.Example.com", "A.example.com."));
        assert!(!domain_matches("*.example.com", "example.com"));
        assert!(!domain_matches("*.example.com", "a.b.example.com"));
        assert!(!domain_matches("*.example.com", "badexample.com"));
        assert!(!domain_matches("*.localhost", "a.localhost"));
        assert!(!domain_matches("*.example.com", ".example.com"));
    }

    #[test]
    fn find_rule_prefers_exact_domain_over_wildcard() {
        let g = group(
            "example.com",
            vec![rule("wildcard", "*"), rule("exact", "api")],
        );
        assert_eq!(
            find_rule(&g, "api.example.com").map(|r| r.name.as_str()),
            Some("exact")
        );
        assert_eq!(
            find_rule(&g, "www.example.com").map(|r| r.name.as_str()),
            Some("wildcard")
        );
        assert!(find_rule(&g, "example.com").is_none());
        assert!(find_rule(&g, "api.other.com").is_none());
    }

    #[test]
    fn find_rule_matches_full_host_without_suffix() {
        let g = group("", vec![rule("site", "site.example.com")]);
        assert!(find_rule(&g, "SITE.example.com").is_some());
        assert!(find_rule(&g, "other.example.com").is_none());
    }

    #[test]
    fn path_prefix_matches_on_segment_boundary() {
        assert!(path_matches("", "/anything"));
        assert!(path_matches("/ws/id", "/ws/id"));
        assert!(path_matches("/ws/id", "/ws/id/child"));
        assert!(!path_matches("/ws/id", "/ws/id2"));
        assert!(!path_matches("/ws/id", "/ws"));
    }

    #[test]
    fn split_http_target_extracts_entry_from_path_and_fragment() {
        assert_eq!(
            split_http_target("http://127.0.0.1:9090/ui/metacubexd/"),
            (
                "http://127.0.0.1:9090".to_string(),
                Some("/ui/metacubexd/".to_string())
            )
        );
        assert_eq!(
            split_http_target("http://127.0.0.1:9090/ui/metacubexd/#"),
            (
                "http://127.0.0.1:9090".to_string(),
                Some("/ui/metacubexd/#".to_string())
            )
        );
        assert_eq!(
            split_http_target("http://127.0.0.1:9090/ui/metacubexd/#/"),
            (
                "http://127.0.0.1:9090".to_string(),
                Some("/ui/metacubexd/#/".to_string())
            )
        );
        assert_eq!(
            split_http_target("http://127.0.0.1:9090/ui/panel?x=1#f"),
            (
                "http://127.0.0.1:9090".to_string(),
                Some("/ui/panel?x=1#f".to_string())
            )
        );
        assert_eq!(
            split_http_target("http://127.0.0.1:9090/#/"),
            ("http://127.0.0.1:9090".to_string(), None)
        );
        assert_eq!(
            split_http_target("http://127.0.0.1:9090"),
            ("http://127.0.0.1:9090".to_string(), None)
        );
        assert_eq!(
            split_http_target("http://127.0.0.1:9090/"),
            ("http://127.0.0.1:9090".to_string(), None)
        );
    }

    #[test]
    fn find_rule_for_path_picks_longest_prefix_and_catch_all() {
        let mut id = rule("id", "log");
        id.path_prefix = "/ws/id".to_string();
        let mut relay = rule("relay", "log");
        relay.path_prefix = "/ws/relay".to_string();
        let mut all = rule("all", "log");
        all.path_prefix = "/ws".to_string();
        let g = group("example.com", vec![all, id, relay]);
        assert_eq!(
            find_rule_for_path(&g, "log.example.com", "/ws/id/1").map(|r| r.name.as_str()),
            Some("id")
        );
        assert_eq!(
            find_rule_for_path(&g, "log.example.com", "/ws/relay").map(|r| r.name.as_str()),
            Some("relay")
        );
        assert_eq!(
            find_rule_for_path(&g, "log.example.com", "/ws/other").map(|r| r.name.as_str()),
            Some("all")
        );
        assert!(find_rule_for_path(&g, "log.example.com", "/other").is_none());
    }
}
