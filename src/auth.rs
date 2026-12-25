// Admin account storage and Basic-auth protection for the admin API (/api/*).

use crate::proxy::AppState;
use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Json, Response},
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::fs;

// Account file (relative to the working directory), holding the bcrypt hash.
const ACCOUNT_FILE: &str = "account.json";
const DEFAULT_USER: &str = "admin";
const DEFAULT_PASS: &str = "admin";
// bcrypt cost: 10 keeps the per-request check fast enough while remaining strong.
const BCRYPT_COST: u32 = 10;
const MIN_PASSWORD_LEN: usize = 4;

#[derive(Clone, Serialize, Deserialize)]
pub struct Account {
    pub username: String,
    pub password_hash: String,
}

#[derive(Serialize)]
pub struct AccountInfo {
    pub username: String,
}

#[derive(Deserialize)]
pub struct UpdateAccountRequest {
    pub current_password: String,
    pub username: String,
    pub new_password: Option<String>,
}

impl Account {
    /// Loads the persisted account, creating the default admin/admin account on first run.
    pub fn load_or_init() -> Self {
        match fs::read_to_string(ACCOUNT_FILE) {
            Ok(raw) => match serde_json::from_str::<Account>(&raw) {
                Ok(account) => account,
                Err(e) => {
                    tracing::error!("failed to parse {ACCOUNT_FILE}: {e}; using default account in memory");
                    default_account()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let account = default_account();
                if let Err(e) = account.save() {
                    tracing::error!("failed to write {ACCOUNT_FILE}: {e}");
                }
                account
            }
            Err(e) => {
                tracing::error!("failed to read {ACCOUNT_FILE}: {e}; using default account in memory");
                default_account()
            }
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

/// Rejects admin API requests that don't carry valid Basic credentials.
/// Mounted by main.rs via `middleware::from_fn_with_state(state, require_auth)`.
pub async fn require_auth(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response<Body> {
    if let Some((user, pass)) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_basic)
    {
        let account = state.account.read().unwrap().clone();
        // Always run bcrypt so a wrong username is not revealed by response timing.
        let pass_ok = verify_password(pass, account.password_hash.clone()).await;
        if user == account.username && pass_ok {
            return next.run(req).await;
        }
    }

    tracing::warn!("unauthorized: {} {}", req.method(), req.uri());
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": "unauthorized" })),
    )
        .into_response()
}

fn bad_request(code: &'static str) -> Response<Body> {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": code })),
    )
        .into_response()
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
    if !verify_password(req.current_password, current.password_hash.clone()).await {
        return bad_request("wrong_password");
    }

    let password_hash = if new_password.is_empty() {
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
    tracing::info!("account updated: {}", info.username);
    (StatusCode::OK, Json(info)).into_response()
}
