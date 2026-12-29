// STUN TCP NAT traversal (IPv4, full-cone NAT / NAT1).
//
// A rule listens on a local channel port and transfers every accepted TCP
// connection to the configured target.  To make the channel reachable from the
// Internet it:
//   1. opens a long-lived outbound TCP connection from the same local port to a
//      public keep-alive server, which creates a full-cone NAT mapping,
//   2. asks a TCP STUN server (RFC 5389 Binding request) from the same local
//      port for the mapped public address,
//   3. keeps sending small HTTP HEAD requests to refresh the mapping, and
//   4. re-checks the mapped address periodically.
// The listener and all outbound sockets share the local port via SO_REUSEPORT.

use crate::api::api_error;
use crate::logs::{log_entry, LogBuffer, LogEntry};
use crate::proxy::AppState;
use crate::status::LISTEN_PORT;
use crate::storage::write_atomic;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::{
    body::Body,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::JoinHandle;

const TUNNELS_FILE: &str = "tunnels.json";
const DEFAULT_KEEPALIVE_SERVER: &str = "www.baidu.com:80";
// Public TCP STUN servers (the same family Natter uses for TCP mode).
const DEFAULT_STUN_SERVERS: &[&str] = &[
    "turn.cloud-rtc.com:80",
    "stun.nextcloud.com:3478",
    "stun.freeswitch.org:3478",
    "turn.cloudflare.com:3478",
    "fwa.lifesizecloud.com:3478",
    "stun.voip.blackberry.com:3478",
    "stun.radiojar.com:3478",
    "stun.sonetel.com:3478",
    "stun.telnyx.com:3478",
];
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const RECHECK_INTERVAL: Duration = Duration::from_secs(300);
const RETRY_INTERVAL: Duration = Duration::from_secs(3);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const STUN_TIMEOUT: Duration = Duration::from_secs(4);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const WEBHOOK_RETRY_INTERVAL: Duration = Duration::from_secs(15);
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);

static WEBHOOK_HTTP: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    reqwest::Client::builder()
        .user_agent("mole-tls")
        .timeout(WEBHOOK_TIMEOUT)
        .build()
        .expect("failed to build webhook HTTP client")
});

#[derive(Clone, Serialize, Deserialize)]
pub struct StunTunnel {
    pub name: String,
    pub listen_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub stun_server: String,
    pub keepalive_server: String,
    /// When false the rule only maintains the STUN mapping and reports the
    /// public address; no local listener or forwarding is started.
    pub forward: bool,
    /// Webhook target URL. Empty disables the webhook; when the webhook is
    /// enabled, a non-empty http(s) URL is required. Requests are sent on
    /// first STUN success and whenever the public address changes.
    pub webhook_url: String,
    pub webhook_method: String,
    pub webhook_headers: String,
    pub webhook_body: String,
    pub webhook_success: String,
}

#[derive(Clone, Serialize)]
pub struct TunnelView {
    pub name: String,
    pub listen_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub stun_server: String,
    pub keepalive_server: String,
    pub forward: bool,
    pub webhook_url: String,
    pub webhook_method: String,
    pub webhook_headers: String,
    pub webhook_body: String,
    pub webhook_success: String,
    pub status: &'static str,
    pub public_addr: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Default)]
struct TunnelRuntime {
    public_addr: Option<String>,
    error: Option<String>,
}

#[derive(Clone)]
struct TunnelLog {
    logs: Arc<LogBuffer<String, LogEntry>>,
    name: String,
}

impl TunnelLog {
    fn record(&self, level: &str, message: String) {
        match level {
            "warn" => tracing::warn!("STUN tunnel {}: {}", self.name, message),
            "error" => tracing::error!("STUN tunnel {}: {}", self.name, message),
            _ => tracing::info!("STUN tunnel {}: {}", self.name, message),
        }
        self.logs.push(&self.name, log_entry(level, message));
    }

    fn info(&self, message: impl Into<String>) {
        self.record("info", message.into());
    }

    fn warn(&self, message: impl Into<String>) {
        self.record("warn", message.into());
    }

    fn error(&self, message: impl Into<String>) {
        self.record("error", message.into());
    }
}

struct RuleTasks {
    accept: Option<JoinHandle<()>>,
    supervisor: JoinHandle<()>,
}

pub struct StunState {
    tunnels: RwLock<Vec<StunTunnel>>,
    runtime: Arc<RwLock<HashMap<String, TunnelRuntime>>>,
    logs: Arc<LogBuffer<String, LogEntry>>,
    tasks: Mutex<HashMap<String, RuleTasks>>,
}

impl StunState {
    pub fn new() -> Self {
        let tunnels = load_tunnels();
        let mut runtime = HashMap::new();
        for tunnel in &tunnels {
            runtime.insert(tunnel.name.clone(), TunnelRuntime::default());
        }
        Self {
            tunnels: RwLock::new(tunnels),
            runtime: Arc::new(RwLock::new(runtime)),
            logs: Arc::new(LogBuffer::new()),
            tasks: Mutex::new(HashMap::new()),
        }
    }

    pub fn restore(&self, admin_bind: SocketAddr) {
        let tunnels = self.tunnels.read().unwrap().clone();
        let mut used_ports = HashSet::new();
        for tunnel in tunnels {
            let log = TunnelLog {
                logs: self.logs.clone(),
                name: tunnel.name.clone(),
            };
            if tunnel.listen_port == LISTEN_PORT {
                set_error(&self.runtime, &tunnel.name, "port_reserved".to_string());
                log.warn("not started: port 7999 is reserved for the admin UI");
                continue;
            }
            if targets_admin_port(&tunnel, admin_bind) {
                set_error(
                    &self.runtime,
                    &tunnel.name,
                    "tunnel_target_reserved".to_string(),
                );
                log.warn("not started: target points at the admin UI");
                continue;
            }
            if !used_ports.insert(tunnel.listen_port) {
                set_error(&self.runtime, &tunnel.name, "port_conflict".to_string());
                log.warn(format!(
                    "not started: listen port {} is already used by another tunnel",
                    tunnel.listen_port
                ));
                continue;
            }
            match start_rule(tunnel.clone(), self.runtime.clone(), self.logs.clone()) {
                Ok(tasks) => {
                    self.tasks
                        .lock()
                        .unwrap()
                        .insert(tunnel.name.clone(), tasks);
                    log.info("tunnel started");
                }
                Err(e) => {
                    log.error(format!("failed to start tunnel: {e}"));
                    set_error(&self.runtime, &tunnel.name, e);
                }
            }
        }
    }

    fn list_logs(&self, name: &str) -> Vec<LogEntry> {
        self.logs.list(&name.to_string())
    }

    fn clear_logs(&self, name: &str) {
        self.logs.clear(&name.to_string());
    }

    /// Stops all tunnel tasks and waits for them so active sessions can close
    /// their keepalive sockets with zero linger before the process exits.
    pub async fn shutdown(&self) {
        let tasks: Vec<RuleTasks> = {
            let mut tasks = self.tasks.lock().unwrap();
            tasks.drain().map(|(_, tasks)| tasks).collect()
        };
        let mut handles = Vec::new();
        for tasks in tasks {
            if let Some(accept) = tasks.accept {
                accept.abort();
                handles.push(accept);
            }
            tasks.supervisor.abort();
            handles.push(tasks.supervisor);
        }
        for handle in handles {
            let _ = handle.await;
        }
    }

    fn views(&self) -> Vec<TunnelView> {
        let tunnels = self.tunnels.read().unwrap().clone();
        let runtime = self.runtime.read().unwrap();
        tunnels
            .into_iter()
            .map(|tunnel| {
                let rt = runtime.get(&tunnel.name).cloned().unwrap_or_default();
                let status = if rt.error.is_some() {
                    "error"
                } else if rt.public_addr.is_some() {
                    "running"
                } else {
                    "starting"
                };
                TunnelView {
                    name: tunnel.name,
                    listen_port: tunnel.listen_port,
                    target_host: tunnel.target_host,
                    target_port: tunnel.target_port,
                    stun_server: tunnel.stun_server,
                    keepalive_server: tunnel.keepalive_server,
                    forward: tunnel.forward,
                    webhook_url: tunnel.webhook_url,
                    webhook_method: tunnel.webhook_method,
                    webhook_headers: tunnel.webhook_headers,
                    webhook_body: tunnel.webhook_body,
                    webhook_success: tunnel.webhook_success,
                    status,
                    public_addr: rt.public_addr,
                    error: rt.error,
                }
            })
            .collect()
    }

    fn add(
        &self,
        mut tunnel: StunTunnel,
        admin_bind: SocketAddr,
    ) -> Result<TunnelView, &'static str> {
        tunnel.name = tunnel.name.trim().to_string();
        tunnel.target_host = tunnel.target_host.trim().to_string();
        tunnel.stun_server = tunnel.stun_server.trim().to_string();
        tunnel.keepalive_server = tunnel.keepalive_server.trim().to_string();
        tunnel.webhook_url = tunnel.webhook_url.trim().to_string();
        tunnel.webhook_method = tunnel.webhook_method.trim().to_ascii_uppercase();
        tunnel.webhook_headers = tunnel.webhook_headers.trim().to_string();
        tunnel.webhook_body = tunnel.webhook_body.trim().to_string();
        tunnel.webhook_success = tunnel.webhook_success.trim().to_string();
        if tunnel.webhook_url.is_empty() {
            tunnel.webhook_method.clear();
            tunnel.webhook_headers.clear();
            tunnel.webhook_body.clear();
            tunnel.webhook_success.clear();
        } else if tunnel.webhook_method.is_empty() {
            tunnel.webhook_method = "POST".to_string();
        }
        if !tunnel.forward {
            tunnel.target_host.clear();
            tunnel.target_port = 0;
        }

        validate_tunnel(&tunnel, admin_bind)?;
        let log = TunnelLog {
            logs: self.logs.clone(),
            name: tunnel.name.clone(),
        };

        {
            let mut tunnels = self.tunnels.write().unwrap();
            if tunnels.iter().any(|t| t.name == tunnel.name) {
                return Err("tunnel_exists");
            }
            if tunnels.iter().any(|t| t.listen_port == tunnel.listen_port) {
                return Err("port_conflict");
            }
            let mut updated = tunnels.clone();
            updated.push(tunnel.clone());
            if let Err(e) = save_tunnels(&updated) {
                log.error(format!("failed to persist tunnels: {e}"));
                return Err("save_failed");
            }
            *tunnels = updated;
        }

        self.runtime
            .write()
            .unwrap()
            .insert(tunnel.name.clone(), TunnelRuntime::default());
        match start_rule(tunnel.clone(), self.runtime.clone(), self.logs.clone()) {
            Ok(tasks) => {
                self.tasks
                    .lock()
                    .unwrap()
                    .insert(tunnel.name.clone(), tasks);
                log.info("tunnel started");
                Ok(self
                    .views()
                    .into_iter()
                    .find(|v| v.name == tunnel.name)
                    .unwrap())
            }
            Err(e) => {
                log.error(format!("failed to start tunnel: {e}"));
                let mut tunnels = self.tunnels.write().unwrap();
                let mut updated = tunnels.clone();
                updated.retain(|t| t.name != tunnel.name);
                if let Err(se) = save_tunnels(&updated) {
                    tracing::error!("failed to persist tunnels after rollback: {}", se);
                }
                *tunnels = updated;
                drop(tunnels);
                self.runtime.write().unwrap().remove(&tunnel.name);
                Err("port_bind_failed")
            }
        }
    }

    fn delete(&self, name: &str) -> Result<(), &'static str> {
        let mut tunnels = self.tunnels.write().unwrap();
        let Some(pos) = tunnels.iter().position(|t| t.name == name) else {
            return Err("tunnel_not_found");
        };
        let mut updated = tunnels.clone();
        updated.remove(pos);
        if let Err(e) = save_tunnels(&updated) {
            tracing::error!("failed to persist tunnels: {}", e);
            return Err("save_failed");
        }
        *tunnels = updated;
        drop(tunnels);

        if let Some(tasks) = self.tasks.lock().unwrap().remove(name) {
            if let Some(accept) = tasks.accept {
                accept.abort();
            }
            tasks.supervisor.abort();
        }
        self.runtime.write().unwrap().remove(name);
        self.logs.clear(&name.to_string());
        Ok(())
    }
}

fn is_admin_host(host: &str, admin_bind: SocketAddr) -> bool {
    let host = host
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host == "localhost" {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback() || ip.is_unspecified() || ip == admin_bind.ip(),
        Err(_) => false,
    }
}

fn targets_admin_port(tunnel: &StunTunnel, admin_bind: SocketAddr) -> bool {
    tunnel.forward
        && tunnel.target_port == admin_bind.port()
        && is_admin_host(&tunnel.target_host, admin_bind)
}

fn validate_tunnel(tunnel: &StunTunnel, admin_bind: SocketAddr) -> Result<(), &'static str> {
    if tunnel.name.is_empty()
        || tunnel.name.len() > 64
        || !tunnel
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err("tunnel_name_invalid");
    }
    if tunnel.listen_port == 0 {
        return Err("invalid_port");
    }
    if tunnel.listen_port == LISTEN_PORT {
        return Err("port_reserved");
    }
    if tunnel.forward {
        if tunnel.target_port == 0 {
            return Err("invalid_port");
        }
        if tunnel.target_host.is_empty() {
            return Err("tunnel_invalid_target");
        }
        if targets_admin_port(tunnel, admin_bind) {
            return Err("tunnel_target_reserved");
        }
    }
    if !tunnel.stun_server.is_empty() {
        split_host_port(&tunnel.stun_server, 3478).map_err(|_| "tunnel_invalid_server")?;
    }
    if !tunnel.keepalive_server.is_empty() {
        split_host_port(&tunnel.keepalive_server, 80).map_err(|_| "tunnel_invalid_server")?;
    }
    if !tunnel.webhook_url.is_empty() {
        let method = if tunnel.webhook_method.is_empty() {
            "POST"
        } else {
            tunnel.webhook_method.as_str()
        };
        if !matches!(method, "GET" | "POST" | "PUT" | "PATCH") {
            return Err("tunnel_invalid_webhook");
        }
        let sample_url = expand_webhook_url(
            &tunnel.webhook_url,
            tunnel,
            SocketAddr::from(([0, 0, 0, 0], 0)),
        );
        let url = reqwest::Url::parse(&sample_url).map_err(|_| "tunnel_invalid_webhook")?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err("tunnel_invalid_webhook");
        }
        parse_webhook_headers(&tunnel.webhook_headers).map_err(|_| "tunnel_invalid_webhook")?;
    }
    Ok(())
}

fn load_tunnels() -> Vec<StunTunnel> {
    match fs::read_to_string(TUNNELS_FILE) {
        Ok(raw) => match serde_json::from_str::<Vec<StunTunnel>>(&raw) {
            Ok(tunnels) => tunnels,
            Err(e) => {
                tracing::error!("failed to parse {TUNNELS_FILE}: {e}; starting with no tunnels");
                Vec::new()
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            tracing::error!("failed to read {TUNNELS_FILE}: {e}; starting with no tunnels");
            Vec::new()
        }
    }
}

fn save_tunnels(tunnels: &[StunTunnel]) -> std::io::Result<()> {
    let data = serde_json::to_string_pretty(tunnels).unwrap();
    write_atomic(TUNNELS_FILE, data.as_bytes(), true)
}

pub async fn list_tunnels(State(state): State<AppState>) -> Json<Vec<TunnelView>> {
    Json(state.stun.views())
}

pub async fn add_tunnel(
    State(state): State<AppState>,
    Json(tunnel): Json<StunTunnel>,
) -> Response<Body> {
    match state.stun.add(tunnel, state.admin_bind) {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(code) => {
            let status = match code {
                "tunnel_exists" | "port_conflict" | "port_bind_failed" => StatusCode::CONFLICT,
                "save_failed" => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::BAD_REQUEST,
            };
            api_error(status, code)
        }
    }
}

pub async fn delete_tunnel(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response<Body> {
    match state.stun.delete(&name) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err("tunnel_not_found") => api_error(StatusCode::NOT_FOUND, "tunnel_not_found"),
        Err(code) => api_error(StatusCode::INTERNAL_SERVER_ERROR, code),
    }
}

fn tunnel_exists(state: &StunState, name: &str) -> bool {
    state.tunnels.read().unwrap().iter().any(|t| t.name == name)
}

pub async fn list_tunnel_logs(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response<Body> {
    if !tunnel_exists(&state.stun, &name) {
        return api_error(StatusCode::NOT_FOUND, "tunnel_not_found");
    }
    Json(state.stun.list_logs(&name)).into_response()
}

pub async fn clear_tunnel_logs(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response<Body> {
    if !tunnel_exists(&state.stun, &name) {
        return api_error(StatusCode::NOT_FOUND, "tunnel_not_found");
    }
    state.stun.clear_logs(&name);
    StatusCode::NO_CONTENT.into_response()
}

fn start_rule(
    tunnel: StunTunnel,
    runtime: Arc<RwLock<HashMap<String, TunnelRuntime>>>,
    logs: Arc<LogBuffer<String, LogEntry>>,
) -> Result<RuleTasks, String> {
    let tunnel = Arc::new(tunnel);
    let log = TunnelLog {
        logs,
        name: tunnel.name.clone(),
    };
    let accept = if tunnel.forward {
        let listener = bind_listener(tunnel.listen_port)?;
        let accept_tunnel = tunnel.clone();
        let accept_log = log.clone();
        Some(tokio::spawn(async move {
            accept_loop(listener, accept_tunnel, accept_log).await
        }))
    } else {
        None
    };
    let supervisor = tokio::spawn(supervisor_loop(tunnel, runtime, log));
    Ok(RuleTasks { accept, supervisor })
}

fn bind_listener(port: u16) -> Result<TcpListener, String> {
    let socket = TcpSocket::new_v4().map_err(|e| format!("socket failed: {e}"))?;
    socket
        .set_reuseaddr(true)
        .map_err(|e| format!("set_reuseaddr failed: {e}"))?;
    #[cfg(unix)]
    socket
        .set_reuseport(true)
        .map_err(|e| format!("set_reuseport failed: {e}"))?;
    socket
        .bind(SocketAddr::from(([0, 0, 0, 0], port)))
        .map_err(|e| format!("failed to bind port {port}: {e}"))?;
    socket
        .listen(1024)
        .map_err(|e| format!("failed to listen on port {port}: {e}"))
}

async fn accept_loop(listener: TcpListener, tunnel: Arc<StunTunnel>, log: TunnelLog) {
    loop {
        match listener.accept().await {
            Ok((mut inbound, peer)) => {
                log.info(format!("connection from {} accepted", peer));
                let tunnel = tunnel.clone();
                let conn_log = log.clone();
                tokio::spawn(async move {
                    let target = (tunnel.target_host.as_str(), tunnel.target_port);
                    match TcpStream::connect(target).await {
                        Ok(mut outbound) => {
                            let _ = inbound.set_nodelay(true);
                            let _ = outbound.set_nodelay(true);
                            if let Err(e) =
                                tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await
                            {
                                tracing::debug!(
                                    "STUN tunnel {} connection from {} ended: {}",
                                    tunnel.name,
                                    peer,
                                    e
                                );
                            }
                        }
                        Err(e) => {
                            conn_log.warn(format!(
                                "failed to reach {}:{} for {}: {}",
                                tunnel.target_host, tunnel.target_port, peer, e
                            ));
                        }
                    }
                });
            }
            Err(e) => {
                log.warn(format!("accept failed: {e}"));
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

struct Session {
    keepalive: AbortClose,
    keepalive_host: String,
    public_addr: SocketAddr,
}

/// TCP stream that sends RST instead of FIN when dropped, avoiding TIME_WAIT
/// on the shared channel port so reconnects do not fail with EADDRNOTAVAIL.
struct AbortClose(TcpStream);

impl std::ops::Deref for AbortClose {
    type Target = TcpStream;

    fn deref(&self) -> &TcpStream {
        &self.0
    }
}

impl std::ops::DerefMut for AbortClose {
    fn deref_mut(&mut self) -> &mut TcpStream {
        &mut self.0
    }
}

impl Drop for AbortClose {
    fn drop(&mut self) {
        let _ = self.0.set_zero_linger();
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn expand_webhook_url(template: &str, tunnel: &StunTunnel, addr: SocketAddr) -> String {
    template
        .replace("{public_addr}", &percent_encode(&format_addr(addr)))
        .replace("{public_ip}", &percent_encode(&addr.ip().to_string()))
        .replace("{public_port}", &addr.port().to_string())
        .replace("{name}", &percent_encode(&tunnel.name))
        .replace("{listen_port}", &tunnel.listen_port.to_string())
        .replace("{target_host}", &percent_encode(&tunnel.target_host))
        .replace("{target_port}", &tunnel.target_port.to_string())
}

fn expand_webhook_body(template: &str, tunnel: &StunTunnel, addr: SocketAddr) -> String {
    template
        .replace("{public_addr}", &format_addr(addr))
        .replace("{public_ip}", &addr.ip().to_string())
        .replace("{public_port}", &addr.port().to_string())
        .replace("{name}", &tunnel.name)
        .replace("{listen_port}", &tunnel.listen_port.to_string())
        .replace("{target_host}", &tunnel.target_host)
        .replace("{target_port}", &tunnel.target_port.to_string())
}

fn valid_header_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn parse_webhook_headers(raw: &str) -> Result<Vec<(String, String)>, ()> {
    let mut headers = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(())?;
        let name = name.trim();
        let value = value.trim();
        if name.is_empty()
            || !name.bytes().all(valid_header_name_byte)
            || !value
                .bytes()
                .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
        {
            return Err(());
        }
        headers.push((name.to_string(), value.to_string()));
    }
    Ok(headers)
}

#[derive(Serialize)]
struct WebhookPayload<'a> {
    event: &'static str,
    name: &'a str,
    listen_port: u16,
    target_host: &'a str,
    target_port: u16,
    forward: bool,
    public_ip: String,
    public_port: u16,
    public_addr: String,
}

async fn post_webhook(tunnel: &StunTunnel, addr: SocketAddr) -> Result<(), String> {
    let method_name = if tunnel.webhook_method.is_empty() {
        "POST"
    } else {
        tunnel.webhook_method.as_str()
    };
    let method = match method_name {
        "GET" => reqwest::Method::GET,
        "POST" => reqwest::Method::POST,
        "PUT" => reqwest::Method::PUT,
        "PATCH" => reqwest::Method::PATCH,
        other => return Err(format!("unsupported webhook method {other}")),
    };
    let url = expand_webhook_url(&tunnel.webhook_url, tunnel, addr);
    let headers = parse_webhook_headers(&tunnel.webhook_headers)
        .map_err(|_| "invalid webhook headers".to_string())?;
    let has_content_type = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));

    let body = if !tunnel.webhook_body.is_empty() {
        Some(expand_webhook_body(&tunnel.webhook_body, tunnel, addr).into_bytes())
    } else if method == reqwest::Method::GET {
        None
    } else {
        let payload = WebhookPayload {
            event: "stun_public_address",
            name: &tunnel.name,
            listen_port: tunnel.listen_port,
            target_host: &tunnel.target_host,
            target_port: tunnel.target_port,
            forward: tunnel.forward,
            public_ip: addr.ip().to_string(),
            public_port: addr.port(),
            public_addr: format_addr(addr),
        };
        Some(
            serde_json::to_vec(&payload)
                .map_err(|e| format!("failed to serialize webhook payload: {e}"))?,
        )
    };

    let mut builder = WEBHOOK_HTTP.request(method, &url);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    if let Some(body) = body {
        if !has_content_type {
            builder = builder.header(reqwest::header::CONTENT_TYPE, "application/json");
        }
        builder = builder.body(body);
    }
    let resp = builder
        .send()
        .await
        .map_err(|e| format!("webhook request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("webhook returned HTTP {status}"));
    }
    if !tunnel.webhook_success.is_empty() {
        let text = resp
            .text()
            .await
            .map_err(|e| format!("failed to read webhook response: {e}"))?;
        if !text.contains(&tunnel.webhook_success) {
            return Err(format!(
                "webhook response missing success string `{}`",
                tunnel.webhook_success
            ));
        }
    }
    Ok(())
}

async fn webhook_loop(tunnel: Arc<StunTunnel>, addr: SocketAddr, log: TunnelLog) {
    let url = expand_webhook_url(&tunnel.webhook_url, &tunnel, addr);
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match post_webhook(&tunnel, addr).await {
            Ok(()) => {
                log.info(format!(
                    "webhook delivered: {} -> {}",
                    format_addr(addr),
                    url
                ));
                return;
            }
            Err(e) => {
                log.warn(format!(
                    "webhook attempt {} failed ({}): {}",
                    attempt, url, e
                ));
                tokio::time::sleep(WEBHOOK_RETRY_INTERVAL).await;
            }
        }
    }
}

async fn supervisor_loop(
    tunnel: Arc<StunTunnel>,
    runtime: Arc<RwLock<HashMap<String, TunnelRuntime>>>,
    log: TunnelLog,
) {
    let name = tunnel.name.clone();
    let mut webhook_tasks = tokio::task::JoinSet::new();
    let mut webhook_abort: Option<tokio::task::AbortHandle> = None;
    let mut webhook_addr: Option<SocketAddr> = None;
    loop {
        while webhook_tasks.try_join_next().is_some() {}
        match establish_session(&tunnel).await {
            Ok(mut session) => {
                let public_addr = session.public_addr;
                set_running(&runtime, &name, public_addr);
                log.info(format!(
                    "active: public {} -> {}:{}",
                    format_addr(public_addr),
                    tunnel.target_host,
                    tunnel.target_port
                ));
                if !tunnel.webhook_url.is_empty() && webhook_addr != Some(public_addr) {
                    while webhook_tasks.try_join_next().is_some() {}
                    if let Some(handle) = webhook_abort.take() {
                        handle.abort();
                    }
                    webhook_abort = Some(webhook_tasks.spawn(webhook_loop(
                        tunnel.clone(),
                        public_addr,
                        log.clone(),
                    )));
                    webhook_addr = Some(public_addr);
                }
                let mut next_recheck = tokio::time::Instant::now() + RECHECK_INTERVAL;
                loop {
                    tokio::time::sleep(KEEPALIVE_INTERVAL).await;
                    if let Err(e) =
                        keepalive_tick(&mut session.keepalive, &session.keepalive_host).await
                    {
                        log.warn(format!("keepalive failed: {e}"));
                        set_error(&runtime, &name, e);
                        break;
                    }
                    if tokio::time::Instant::now() >= next_recheck {
                        match stun_query(&tunnel).await {
                            Ok(addr) if addr == public_addr => {
                                next_recheck = tokio::time::Instant::now() + RECHECK_INTERVAL;
                            }
                            Ok(addr) => {
                                log.warn(format!(
                                    "public address changed: {} -> {}",
                                    format_addr(public_addr),
                                    format_addr(addr)
                                ));
                                set_error(
                                    &runtime,
                                    &name,
                                    format!("public address changed to {}", format_addr(addr)),
                                );
                                break;
                            }
                            Err(e) => {
                                log.warn(format!("recheck failed: {e}"));
                                set_error(&runtime, &name, e);
                                break;
                            }
                        }
                    }
                }
            }
            Err(e) => {
                log.warn(format!("setup failed: {e}"));
                set_error(&runtime, &name, e);
            }
        }
        tokio::time::sleep(RETRY_INTERVAL).await;
    }
}

async fn establish_session(tunnel: &StunTunnel) -> Result<Session, String> {
    let keepalive_raw = if tunnel.keepalive_server.is_empty() {
        DEFAULT_KEEPALIVE_SERVER
    } else {
        tunnel.keepalive_server.as_str()
    };
    let (keepalive_host, keepalive_port) = split_host_port(keepalive_raw, 80)?;
    let keepalive_addr = resolve_ipv4(&keepalive_host, keepalive_port).await?;
    let mut keepalive = AbortClose(connect_bound(keepalive_addr, tunnel.listen_port).await?);
    // Establish the NAT mapping with the keep-alive connection first.
    keepalive_tick(&mut keepalive, &keepalive_host).await?;
    let public_addr = stun_query(tunnel).await?;
    Ok(Session {
        keepalive,
        keepalive_host,
        public_addr,
    })
}

async fn keepalive_tick(stream: &mut TcpStream, host: &str) -> Result<(), String> {
    let request = format!(
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: mole-tls\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
    );
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| "keepalive write timed out".to_string())?
        .map_err(|e| format!("keepalive write failed: {e}"))?;
    tokio::time::timeout(IO_TIMEOUT, async {
        let mut buf = Vec::with_capacity(256);
        let mut chunk = [0u8; 512];
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| format!("keepalive read failed: {e}"))?;
            if n == 0 {
                return Err("keepalive connection closed".to_string());
            }
            buf.extend_from_slice(&chunk[..n]);
            let header_end = buf
                .windows(4)
                .any(|w| w[0] == b'\r' && w[1] == b'\n' && w[2] == b'\r' && w[3] == b'\n');
            if header_end || buf.len() > 8192 {
                return Ok(());
            }
        }
    })
    .await
    .map_err(|_| "keepalive read timed out".to_string())?
}

async fn stun_query(tunnel: &StunTunnel) -> Result<SocketAddr, String> {
    let servers: Vec<String> = if tunnel.stun_server.is_empty() {
        DEFAULT_STUN_SERVERS.iter().map(|s| s.to_string()).collect()
    } else {
        vec![tunnel.stun_server.clone()]
    };
    let mut last_error = String::from("no STUN server configured");
    for server in servers {
        match stun_query_one(&server, tunnel.listen_port).await {
            Ok(addr) => return Ok(addr),
            Err(e) => {
                tracing::debug!("STUN server {} failed: {}", server, e);
                last_error = format!("{server}: {e}");
            }
        }
    }
    Err(last_error)
}

async fn stun_query_one(server: &str, local_port: u16) -> Result<SocketAddr, String> {
    let (host, port) = split_host_port(server, 3478)?;
    let addr = resolve_ipv4(&host, port).await?;
    let mut stream = AbortClose(connect_bound(addr, local_port).await?);

    let rng = SystemRandom::new();
    let mut transaction = [0u8; 12];
    rng.fill(&mut transaction)
        .map_err(|_| "failed to generate STUN transaction id".to_string())?;
    let mut request = Vec::with_capacity(20);
    request.extend_from_slice(&0x0001u16.to_be_bytes()); // Binding request
    request.extend_from_slice(&0x0000u16.to_be_bytes()); // no attributes
    request.extend_from_slice(&0x2112A442u32.to_be_bytes());
    request.extend_from_slice(&transaction);

    let result = tokio::time::timeout(STUN_TIMEOUT, async {
        stream
            .write_all(&request)
            .await
            .map_err(|e| format!("write failed: {e}"))?;
        let mut header = [0u8; 20];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|e| format!("read header failed: {e}"))?;
        let message_type = u16::from_be_bytes([header[0], header[1]]);
        let message_len = u16::from_be_bytes([header[2], header[3]]) as usize;
        let cookie = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        if cookie != 0x2112A442 || &header[8..20] != transaction.as_slice() {
            return Err("invalid STUN response header".to_string());
        }
        if message_type == 0x0111 {
            return Err("STUN error response".to_string());
        }
        if message_type != 0x0101 {
            return Err(format!("unexpected STUN message type {message_type:#06x}"));
        }
        if message_len > 4096 {
            return Err("STUN response too large".to_string());
        }
        let mut body = vec![0u8; message_len];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("read body failed: {e}"))?;
        parse_mapped_address(&body)
    })
    .await;
    result.map_err(|_| "STUN request timed out".to_string())?
}

fn parse_mapped_address(body: &[u8]) -> Result<SocketAddr, String> {
    let mut pos = 0;
    while pos + 4 <= body.len() {
        let attr_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let attr_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        let value_start = pos + 4;
        let value_end = value_start
            .checked_add(attr_len)
            .ok_or_else(|| "invalid STUN attribute length".to_string())?;
        if value_end > body.len() {
            return Err("truncated STUN attribute".to_string());
        }
        if attr_type == 0x0020 || attr_type == 0x0001 {
            let value = &body[value_start..value_end];
            if value.len() < 8 {
                return Err("invalid mapped address attribute".to_string());
            }
            if value[1] != 0x01 {
                return Err("STUN returned a non-IPv4 mapped address".to_string());
            }
            let mut port = u16::from_be_bytes([value[2], value[3]]);
            let mut ip = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
            if attr_type == 0x0020 {
                port ^= 0x2112;
                ip ^= 0x2112A442;
            }
            return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port));
        }
        pos = value_start + ((attr_len + 3) & !3);
    }
    Err("STUN response has no mapped address".to_string())
}

async fn connect_bound(addr: SocketAddr, local_port: u16) -> Result<TcpStream, String> {
    let socket = TcpSocket::new_v4().map_err(|e| format!("socket failed: {e}"))?;
    socket
        .set_reuseaddr(true)
        .map_err(|e| format!("set_reuseaddr failed: {e}"))?;
    #[cfg(unix)]
    socket
        .set_reuseport(true)
        .map_err(|e| format!("set_reuseport failed: {e}"))?;
    socket
        .bind(SocketAddr::from(([0, 0, 0, 0], local_port)))
        .map_err(|e| format!("failed to bind local port {local_port}: {e}"))?;
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(addr))
        .await
        .map_err(|_| format!("connect to {addr} timed out"))?
        .map_err(|e| format!("connect to {addr} failed: {e}"))?;
    stream
        .set_nodelay(true)
        .map_err(|e| format!("set_nodelay failed: {e}"))?;
    Ok(stream)
}

async fn resolve_ipv4(host: &str, port: u16) -> Result<SocketAddr, String> {
    let mut addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("resolve {host}: {e}"))?;
    addrs
        .find(|addr| addr.is_ipv4())
        .ok_or_else(|| format!("no IPv4 address for {host}"))
}

/// Parses `host` or `host:port`; scheme/path and IPv6 literals are rejected.
fn split_host_port(input: &str, default_port: u16) -> Result<(String, u16), String> {
    let input = input.trim();
    if input.is_empty() || input.contains('/') || input.contains("://") {
        return Err("invalid server address".to_string());
    }
    match input.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                return Err("missing host".to_string());
            }
            let port: u16 = port.parse().map_err(|_| "invalid port".to_string())?;
            if port == 0 {
                return Err("invalid port".to_string());
            }
            Ok((host.to_string(), port))
        }
        None => Ok((input.to_string(), default_port)),
    }
}

fn format_addr(addr: SocketAddr) -> String {
    format!("{}:{}", addr.ip(), addr.port())
}

fn set_running(
    runtime: &Arc<RwLock<HashMap<String, TunnelRuntime>>>,
    name: &str,
    addr: SocketAddr,
) {
    let mut map = runtime.write().unwrap();
    let entry = map.entry(name.to_string()).or_default();
    entry.public_addr = Some(format_addr(addr));
    entry.error = None;
}

fn set_error(runtime: &Arc<RwLock<HashMap<String, TunnelRuntime>>>, name: &str, error: String) {
    let mut map = runtime.write().unwrap();
    let entry = map.entry(name.to_string()).or_default();
    entry.public_addr = None;
    entry.error = Some(error);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tunnel() -> StunTunnel {
        StunTunnel {
            name: "home tunnel".to_string(),
            listen_port: 8448,
            target_host: "127.0.0.1".to_string(),
            target_port: 9000,
            stun_server: "stun.example.com:3478".to_string(),
            keepalive_server: "keepalive.example.com:80".to_string(),
            forward: true,
            webhook_url: String::new(),
            webhook_method: String::new(),
            webhook_headers: String::new(),
            webhook_body: String::new(),
            webhook_success: String::new(),
        }
    }

    fn xor_mapped_attr(port: u16, ip: [u8; 4]) -> Vec<u8> {
        let port = port ^ 0x2112;
        let raw_ip = u32::from_be_bytes(ip) ^ 0x2112_A442;
        let mut attr = vec![0x00, 0x20, 0x00, 0x08, 0x00, 0x01];
        attr.extend_from_slice(&port.to_be_bytes());
        attr.extend_from_slice(&raw_ip.to_be_bytes());
        attr
    }

    #[test]
    fn parse_mapped_address_decodes_xor_and_plain_attributes() {
        let xor = xor_mapped_attr(32853, [192, 0, 2, 1]);
        assert_eq!(
            parse_mapped_address(&xor),
            Ok("192.0.2.1:32853".parse::<SocketAddr>().unwrap())
        );

        let plain = [0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x1f, 0x90, 10, 0, 0, 1];
        assert_eq!(
            parse_mapped_address(&plain),
            Ok(SocketAddr::from(([10, 0, 0, 1], 8080)))
        );
    }

    #[test]
    fn parse_mapped_address_skips_padded_attributes() {
        let mut body = vec![0x00, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5, 0, 0, 0];
        body.extend_from_slice(&xor_mapped_attr(32853, [192, 0, 2, 1]));
        assert_eq!(
            parse_mapped_address(&body),
            Ok(SocketAddr::from(([192, 0, 2, 1], 32853)))
        );
    }

    #[test]
    fn parse_mapped_address_reports_errors() {
        assert_eq!(
            parse_mapped_address(&[]),
            Err("STUN response has no mapped address".to_string())
        );
        assert_eq!(
            parse_mapped_address(&[0x00, 0x03, 0x00, 0x00]),
            Err("STUN response has no mapped address".to_string())
        );
        assert_eq!(
            parse_mapped_address(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00]),
            Err("truncated STUN attribute".to_string())
        );
        assert_eq!(
            parse_mapped_address(&[0x00, 0x20, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00]),
            Err("invalid mapped address attribute".to_string())
        );
        let mut ipv6 = vec![0x00, 0x20, 0x00, 0x14, 0x00, 0x02];
        ipv6.extend_from_slice(&[0u8; 18]);
        assert_eq!(
            parse_mapped_address(&ipv6),
            Err("STUN returned a non-IPv4 mapped address".to_string())
        );
    }

    #[test]
    fn expand_webhook_url_encodes_placeholders() {
        let t = tunnel();
        let addr = SocketAddr::from(([192, 0, 2, 1], 32853));
        let template = "https://example.com/hook?name={name}&addr={public_addr}&ip={public_ip}&port={public_port}&listen={listen_port}&target={target_host}&target_port={target_port}";
        assert_eq!(
            expand_webhook_url(template, &t, addr),
            "https://example.com/hook?name=home%20tunnel&addr=192.0.2.1%3A32853&ip=192.0.2.1&port=32853&listen=8448&target=127.0.0.1&target_port=9000"
        );
    }

    #[test]
    fn expand_webhook_body_substitutes_raw_values() {
        let t = tunnel();
        let addr = SocketAddr::from(([192, 0, 2, 1], 32853));
        let template = "{name}|{public_addr}|{public_ip}|{public_port}|{listen_port}|{target_host}|{target_port}";
        assert_eq!(
            expand_webhook_body(template, &t, addr),
            "home tunnel|192.0.2.1:32853|192.0.2.1|32853|8448|127.0.0.1|9000"
        );
    }

    #[test]
    fn parse_webhook_headers_reads_lines() {
        assert_eq!(parse_webhook_headers(""), Ok(Vec::new()));
        assert_eq!(parse_webhook_headers("  \n\n"), Ok(Vec::new()));
        let raw = "Authorization: Bearer abc\n\nX-Custom: a:b\n  X_Trim:   value  ";
        assert_eq!(
            parse_webhook_headers(raw),
            Ok(vec![
                ("Authorization".to_string(), "Bearer abc".to_string()),
                ("X-Custom".to_string(), "a:b".to_string()),
                ("X_Trim".to_string(), "value".to_string()),
            ])
        );
    }

    #[test]
    fn parse_webhook_headers_rejects_malformed_lines() {
        assert!(parse_webhook_headers("NoColon").is_err());
        assert!(parse_webhook_headers(": value").is_err());
        assert!(parse_webhook_headers("Bad Name: value").is_err());
        assert!(parse_webhook_headers("Bad@Name: value").is_err());
        assert!(parse_webhook_headers("X-Test: bad\u{e9}").is_err());
        assert!(parse_webhook_headers("X-Test: a\nX-Bad: b\u{0}").is_err());
    }

    #[test]
    fn split_host_port_parses_hosts_and_ports() {
        assert_eq!(
            split_host_port("example.com", 3478),
            Ok(("example.com".to_string(), 3478))
        );
        assert_eq!(
            split_host_port(" example.com:8080 ", 3478),
            Ok(("example.com".to_string(), 8080))
        );
        assert_eq!(
            split_host_port("example.com:65535", 3478),
            Ok(("example.com".to_string(), 65535))
        );
    }

    #[test]
    fn split_host_port_rejects_invalid_inputs() {
        assert!(split_host_port("", 80).is_err());
        assert!(split_host_port("example.com/path", 80).is_err());
        assert!(split_host_port("http://example.com", 80).is_err());
        assert_eq!(split_host_port(":80", 80), Err("missing host".to_string()));
        assert!(split_host_port("example.com:", 80).is_err());
        assert!(split_host_port("example.com:0", 80).is_err());
        assert!(split_host_port("example.com:abc", 80).is_err());
        assert!(split_host_port("example.com:65536", 80).is_err());
    }
}
