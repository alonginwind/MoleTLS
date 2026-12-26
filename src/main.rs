mod acme;
mod assets;
mod auth;
mod dns;
mod listeners;
mod proxy;
mod services;
mod status;
mod stun;
mod tls;

use axum::{
    body::Body,
    extract::Request,
    http::{header, HeaderValue, Response, StatusCode},
    middleware::{from_fn, from_fn_with_state, Next},
    response::IntoResponse,
    routing::{delete, get, post},
    Router,
};
use proxy::AppState;
use status::LISTEN_PORT;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let state = AppState::new();
    state.listeners.restore(&state).await;
    state.stun.restore();

    let renewal_state = state.clone();
    tokio::spawn(async move { acme::renewal_loop(renewal_state).await });

    let public_routes = Router::new()
        .route("/api/login", post(auth::login))
        .route("/api/logout", post(auth::logout))
        .route("/api/session", get(auth::session));

    let api_routes = Router::new()
        .route("/api/status", get(status::status))
        .route("/api/services", get(services::list_services).post(services::add_service))
        .route("/api/services/:name", delete(services::delete_service))
        .route("/api/tunnels", get(stun::list_tunnels).post(stun::add_tunnel))
        .route("/api/tunnels/:name", delete(stun::delete_tunnel))
        .route("/api/account", get(auth::get_account).post(auth::update_account))
        .route("/api/certs", get(acme::get_certs))
        .route("/api/certs/settings", post(acme::update_settings))
        .route("/api/certs/domains", post(acme::add_domain))
        .route("/api/certs/domains/:domain", delete(acme::delete_domain))
        .route("/api/certs/domains/:domain/issue", post(acme::issue_cert))
        .layer(from_fn_with_state(state.clone(), auth::require_auth));

    let app = Router::new()
        .merge(public_routes)
        .merge(api_routes)
        .fallback(serve_ui)
        .layer(from_fn(security_headers))
        .with_state(state);

    // Admin UI/API is plaintext HTTP: listen on loopback only and access it
    // through the TLS reverse proxy (or localhost).
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", LISTEN_PORT))
        .await
        .unwrap();
    tracing::info!("Listening on {}", listener.local_addr().unwrap());
    tracing::info!("Open http://localhost:{LISTEN_PORT}/");
    axum::serve(listener, app).await.unwrap();
}

const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/// Adds security response headers to every admin-port response (including
/// proxied ones when the request came through a TLS listener).
async fn security_headers(req: Request, next: Next) -> Response<Body> {
    let is_https = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false);
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if is_https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    resp
}

/// Fallback dispatcher for the admin port: embedded frontend for localhost, 404
/// for everything else. Reverse proxy traffic is served by per-port listeners.
async fn serve_ui(req: Request) -> Response<Body> {
    let req_host = proxy::host_header(&req);

    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();
    let path = raw_path.trim_start_matches('/');

    // Serve frontend assets only for localhost/127.0.0.1
    if req_host == "localhost" || req_host == "127.0.0.1" {
        // Chrome DevTools probes this path on every page load; answer silently.
        if path == ".well-known/appspecific/com.chrome.devtools.json" {
            return StatusCode::NO_CONTENT.into_response();
        }
        if !path.is_empty() && assets::asset_exists(path) {
            return assets::serve_asset(path);
        }
        if path.is_empty() && assets::asset_exists("index.html") {
            return assets::serve_asset("index.html");
        }
    }

    tracing::warn!("no route matched: {} {} (host: {})", method, raw_path, req_host);
    StatusCode::NOT_FOUND.into_response()
}
