// Admin account storage, session handling and auth for the admin API (/api/*).

use crate::proxy::AppState;
use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Json, Response},
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Account file (relative to the working directory), holding the bcrypt hash.
const ACCOUNT_FILE: &str = "account.json";
const DEFAULT_USER: &str = "admin";
const DEFAULT_PASS: &str = "admin";
// bcrypt cost: 10 keeps the per-request check fast enough while remaining strong.
const BCRYPT_COST: u32 = 10;
const MIN_PASSWORD_LEN: usize = 8;
// Login session cookie settings.
const SESSION_COOKIE: &str = "mole_tls_session";
const SESSION_TTL_SECS: u64 = 12 * 60 * 60;
// Consecutive failed credential attempts allowed per client IP in a 15-minute window.
const MAX_FAILURES: u32 = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
// Upper bound on tracked client IPs so many spoofed sources cannot grow memory.
const MAX_TRACKED_FAILURES: usize = 4096;

#[derive(Clone, Serialize, Deserialize)]
pub struct Account {
    pub username: String,
    pub password_hash: String,
    pub must_change_password: bool,
}

#[derive(Serialize)]
pub struct SessionResponse {
    pub authenticated: bool,
    pub must_change_password: bool,
    pub username: String,
}

#[derive(Serialize)]
pub struct AccountInfo {
    pub username: String,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct UpdateAccountRequest {
    pub current_password: String,
    pub username: String,
    pub new_password: Option<String>,
}

/// In-memory admin sessions (keyed by SHA-256 of the cookie token) and a
/// per-client-IP failed-attempt limiter shared by login and Basic auth.
pub struct AuthState {
    sessions: Mutex<HashMap<String, u64>>,
    failures: Mutex<HashMap<IpAddr, FailureWindow>>,
}

struct FailureWindow {
    count: u32,
    start: Instant,
}

impl AuthState {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            failures: Mutex::new(HashMap::new()),
        }
    }

    /// Creates a new session and returns its raw token (only the hash is kept).
    fn issue(&self) -> Option<String> {
        let mut bytes = [0u8; 32];
        SystemRandom::new().fill(&mut bytes).ok()?;
        let token = URL_SAFE_NO_PAD.encode(bytes);
        let expires_at = now_secs() + SESSION_TTL_SECS;
        self.sessions
            .lock()
            .unwrap()
            .insert(hash_token(&token), expires_at);
        Some(token)
    }

    fn is_valid(&self, token: &str) -> bool {
        let key = hash_token(token);
        let mut sessions = self.sessions.lock().unwrap();
        match sessions.get(&key) {
            Some(&expires_at) if expires_at > now_secs() => true,
            Some(_) => {
                sessions.remove(&key);
                false
            }
            None => false,
        }
    }

    fn revoke(&self, token: &str) {
        self.sessions.lock().unwrap().remove(&hash_token(token));
    }

    fn revoke_all(&self) {
        self.sessions.lock().unwrap().clear();
    }

    fn rate_limited(&self, ip: IpAddr) -> bool {
        let failures = self.failures.lock().unwrap();
        failures
            .get(&ip)
            .map(|window| window.count >= MAX_FAILURES && window.start.elapsed() < FAILURE_WINDOW)
            .unwrap_or(false)
    }

    fn record_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let mut failures = self.failures.lock().unwrap();
        if failures.len() >= MAX_TRACKED_FAILURES {
            failures.retain(|_, window| now.duration_since(window.start) < FAILURE_WINDOW);
            // Still full after dropping expired entries: keep the table bounded.
            if failures.len() >= MAX_TRACKED_FAILURES && !failures.contains_key(&ip) {
                tracing::warn!("failure table full; not tracking failed attempt from {}", ip);
                return;
            }
        }
        let window = failures.entry(ip).or_insert(FailureWindow {
            count: 0,
            start: now,
        });
        if window.start.elapsed() >= FAILURE_WINDOW {
            window.count = 0;
            window.start = now;
        }
        window.count = window.count.saturating_add(1);
    }

    fn reset_failures(&self, ip: IpAddr) {
        self.failures.lock().unwrap().remove(&ip);
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hash_token(token: &str) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, token.as_bytes());
    URL_SAFE_NO_PAD.encode(digest.as_ref())
}

fn session_cookie(token: &str, secure: bool) -> String {
    let mut cookie = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SECS}"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn clear_cookie(secure: bool) -> String {
    let mut cookie = format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn is_https(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

/// Maps IPv4-mapped IPv6 addresses (dual-stack sockets) to their IPv4 form.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Resolves the client IP used for rate limiting. Forwarded headers are only
/// trusted from a loopback peer (the bundled reverse-proxy listener, which
/// overwrites X-Forwarded-For with its socket peer); direct and LAN clients
/// are keyed by their socket address so they cannot spoof their identity.
fn client_ip(headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    let peer_ip = canonical_ip(peer.ip());
    if !peer_ip.is_loopback() {
        return peer_ip;
    }
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|value| {
            value
                .rsplit(',')
                .find_map(|part| part.trim().parse::<IpAddr>().ok())
        })
        .map(canonical_ip)
        .unwrap_or(peer_ip)
}

fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if s[0] == 0
                && s[1] == 0
                && s[2] == 0
                && s[3] == 0
                && s[4] == 0
                && s[5] == 0xffff
            {
                let v4 = Ipv4Addr::new(
                    (s[6] >> 8) as u8,
                    s[6] as u8,
                    (s[7] >> 8) as u8,
                    s[7] as u8,
                );
                return is_local_or_private_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Requests during the initial/default-password phase are only allowed from a
/// direct local/LAN connection: proxied requests (which carry X-Forwarded-Proto)
/// and public peers are rejected.
fn is_initial_setup_direct(headers: &HeaderMap, peer: SocketAddr) -> bool {
    !headers.contains_key("x-forwarded-proto") && is_local_or_private_ip(peer.ip())
}

fn add_cookie(resp: &mut Response<Body>, cookie: &str) {
    match HeaderValue::from_str(cookie) {
        Ok(value) => {
            resp.headers_mut().insert(header::SET_COOKIE, value);
        }
        Err(e) => tracing::error!("invalid Set-Cookie header: {e}"),
    }
}

fn session_token(headers: &HeaderMap) -> Option<String> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookies.split(';') {
        if let Some((name, value)) = part.trim().split_once('=') {
            let value = value.trim();
            if name.trim() == SESSION_COOKIE && !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn api_error(status: StatusCode, code: &'static str) -> Response<Body> {
    (status, Json(serde_json::json!({ "error": code }))).into_response()
}

impl Account {
    /// Loads the persisted account, creating the default admin/admin account on first run.
    pub fn load_or_init() -> Result<Self, String> {
        match fs::read_to_string(ACCOUNT_FILE) {
            Ok(raw) => match serde_json::from_str::<Account>(&raw) {
                Ok(mut account) => {
                    // Legacy accounts created with the default password must be forced to change it.
                    if bcrypt::verify(DEFAULT_PASS, &account.password_hash).unwrap_or(false) {
                        account.must_change_password = true;
                    }
                    Ok(account)
                }
                Err(e) => Err(format!("failed to parse {ACCOUNT_FILE}: {e}")),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let account = default_account();
                if let Err(e) = account.save() {
                    tracing::error!("failed to write {ACCOUNT_FILE}: {e}");
                }
                Ok(account)
            }
            Err(e) => Err(format!("failed to read {ACCOUNT_FILE}: {e}")),
        }
    }

    /// Persists the account atomically, readable by the owner only on Unix.
    pub fn save(&self) -> std::io::Result<()> {
        let tmp = format!("{ACCOUNT_FILE}.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(self).unwrap())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp, ACCOUNT_FILE)
    }
}

fn default_account() -> Account {
    Account {
        username: DEFAULT_USER.to_string(),
        password_hash: bcrypt::hash(DEFAULT_PASS, BCRYPT_COST).expect("hash default password"),
        must_change_password: true,
    }
}

/// Extracts `(username, password)` from an `Authorization: Basic ...` header value.
fn parse_basic(header_value: &str) -> Option<(String, String)> {
    let encoded = header_value.strip_prefix("Basic ")?;
    let decoded = STANDARD.decode(encoded).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

// bcrypt is CPU-bound; run it off the async worker threads.
async fn verify_password(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || bcrypt::verify(password, &hash).unwrap_or(false))
        .await
        .unwrap_or(false)
}

async fn hash_password(password: String) -> Option<String> {
    tokio::task::spawn_blocking(move || bcrypt::hash(password, BCRYPT_COST).ok())
        .await
        .ok()
        .flatten()
}

/// Verifies credentials and creates a session cookie, without requiring auth.
pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Response<Body> {
    if state.account.read().unwrap().must_change_password
        && !is_initial_setup_direct(&headers, peer)
    {
        tracing::warn!("rejected default-password login from non-local request");
        return api_error(StatusCode::FORBIDDEN, "local_setup_required");
    }
    let client = client_ip(&headers, peer);
    if state.auth.rate_limited(client) {
        tracing::warn!("login rate limited for {}", client);
        return api_error(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts");
    }
    let account = state.account.read().unwrap().clone();
    // Always run bcrypt so a wrong username is not revealed by response timing.
    let pass_ok = verify_password(req.password, account.password_hash.clone()).await;
    if req.username != account.username || !pass_ok {
        state.auth.record_failure(client);
        tracing::warn!("failed login attempt for user {} from {}", req.username, client);
        return api_error(StatusCode::UNAUTHORIZED, "invalid_credentials");
    }
    state.auth.reset_failures(client);
    let Some(token) = state.auth.issue() else {
        tracing::error!("failed to generate session token");
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    };
    let cookie = session_cookie(&token, is_https(&headers));
    tracing::info!("admin logged in: {}", account.username);
    let mut resp = (
        StatusCode::OK,
        Json(serde_json::json!({
            "username": account.username,
            "must_change_password": account.must_change_password
        })),
    )
        .into_response();
    add_cookie(&mut resp, &cookie);
    resp
}

/// Revokes the current session (if any) and clears the session cookie.
pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response<Body> {
    if let Some(token) = session_token(&headers) {
        state.auth.revoke(&token);
    }
    let cookie = clear_cookie(is_https(&headers));
    let mut resp = StatusCode::NO_CONTENT.into_response();
    add_cookie(&mut resp, &cookie);
    resp
}

/// Reports whether the request carries a valid session cookie without
/// triggering an auth-failure warning (used by the UI on startup).
pub async fn session(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Json<SessionResponse> {
    let authenticated = session_token(&headers)
        .map(|token| state.auth.is_valid(&token))
        .unwrap_or(false);
    if !authenticated {
        return Json(SessionResponse {
            authenticated: false,
            must_change_password: false,
            username: String::new(),
        });
    }
    let account = state.account.read().unwrap();
    if account.must_change_password && !is_initial_setup_direct(&headers, peer) {
        return Json(SessionResponse {
            authenticated: false,
            must_change_password: false,
            username: String::new(),
        });
    }
    Json(SessionResponse {
        authenticated: true,
        must_change_password: account.must_change_password,
        username: account.username.clone(),
    })
}

/// Routes reachable while the default password still has to be changed.
fn allowed_during_password_change(req: &Request) -> bool {
    req.uri().path() == "/api/account"
}

fn password_change_required(state: &AppState) -> bool {
    state.account.read().unwrap().must_change_password
}

/// Rejects admin API requests without a valid session cookie or Basic credentials.
/// Mounted by main.rs via `middleware::from_fn_with_state(state, require_auth)`.
pub async fn require_auth(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response<Body> {
    if password_change_required(&state) && !is_initial_setup_direct(req.headers(), peer) {
        tracing::warn!("rejected admin request during initial password setup from non-local source");
        return api_error(StatusCode::FORBIDDEN, "local_setup_required");
    }
    if let Some(token) = session_token(req.headers()) {
        if state.auth.is_valid(&token) {
            if password_change_required(&state) && !allowed_during_password_change(&req) {
                return api_error(StatusCode::FORBIDDEN, "password_change_required");
            }
            return next.run(req).await;
        }
    }

    if let Some((user, pass)) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_basic)
    {
        let client = client_ip(req.headers(), peer);
        if state.auth.rate_limited(client) {
            tracing::warn!("authentication rate limited for {}", client);
            return api_error(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts");
        }
        let account = state.account.read().unwrap().clone();
        // Always run bcrypt so a wrong username is not revealed by response timing.
        let pass_ok = verify_password(pass, account.password_hash.clone()).await;
        if user == account.username && pass_ok {
            state.auth.reset_failures(client);
            if account.must_change_password && !allowed_during_password_change(&req) {
                return api_error(StatusCode::FORBIDDEN, "password_change_required");
            }
            return next.run(req).await;
        }
        state.auth.record_failure(client);
    }

    tracing::warn!("unauthorized: {} {}", req.method(), req.uri());
    api_error(StatusCode::UNAUTHORIZED, "unauthorized")
}

fn bad_request(code: &'static str) -> Response<Body> {
    api_error(StatusCode::BAD_REQUEST, code)
}

pub async fn get_account(State(state): State<AppState>) -> Json<AccountInfo> {
    let account = state.account.read().unwrap();
    Json(AccountInfo {
        username: account.username.clone(),
    })
}

/// Updates the admin username and/or password (empty `new_password` keeps the old one).
pub async fn update_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateAccountRequest>,
) -> Response<Body> {
    let username = req.username.trim().to_string();
    if username.is_empty() {
        return bad_request("username_required");
    }
    // HTTP Basic cannot carry ':' inside the username.
    if username.contains(':') {
        return bad_request("invalid_username");
    }

    let new_password = req.new_password.unwrap_or_default();
    if !new_password.is_empty() && new_password.chars().count() < MIN_PASSWORD_LEN {
        return bad_request("password_too_short");
    }

    let current = state.account.read().unwrap().clone();
    // The forced first-login password change already authenticated with the
    // current credentials, so it does not need to verify them again.
    if !current.must_change_password
        && !verify_password(req.current_password, current.password_hash.clone()).await
    {
        return bad_request("wrong_password");
    }
    if current.must_change_password && new_password.is_empty() {
        return bad_request("new_password_required");
    }

    let password_changed = !new_password.is_empty();
    let password_hash = if !password_changed {
        current.password_hash
    } else {
        match hash_password(new_password).await {
            Some(hash) => hash,
            None => {
                tracing::error!("failed to hash new password");
                return bad_request("invalid_password");
            }
        }
    };

    let updated = Account {
        username,
        password_hash,
        must_change_password: if password_changed {
            false
        } else {
            current.must_change_password
        },
    };
    if let Err(e) = updated.save() {
        tracing::error!("failed to persist {ACCOUNT_FILE}: {e}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "save_failed" })),
        )
            .into_response();
    }

    let info = AccountInfo {
        username: updated.username.clone(),
    };
    *state.account.write().unwrap() = updated;
    // Credential changes invalidate every old session; issue a fresh one for
    // the browser making this request so it stays signed in.
    state.auth.revoke_all();
    let mut resp = (StatusCode::OK, Json(info)).into_response();
    match state.auth.issue() {
        Some(token) => add_cookie(&mut resp, &session_cookie(&token, is_https(&headers))),
        None => tracing::error!("failed to generate session token after account update"),
    }
    tracing::info!("account updated");
    resp
}
