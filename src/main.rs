mod acme;
mod assets;
mod auth;
mod dns;
mod proxy;
mod services;
mod status;

use axum::{
    body::Body,
    extract::{Request, State},
    http::{Response, StatusCode},
    middleware::from_fn_with_state,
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

    let api_routes = Router::new()
        .route("/api/status", get(status::status))
        .route("/api/services", get(services::list_services).post(services::add_service))
        .route("/api/services/:name", delete(services::delete_service))
        .route("/api/account", get(auth::get_account).post(auth::update_account))
        .route("/api/certs", get(acme::get_certs))
        .route("/api/certs/settings", post(acme::update_settings))
        .route("/api/certs/domains", post(acme::add_domain))
        .route("/api/certs/domains/:domain", delete(acme::delete_domain))
        .route("/api/certs/domains/:domain/issue", post(acme::issue_cert))
        .layer(from_fn_with_state(state.clone(), auth::require_auth));

    let app = Router::new()
        .merge(api_routes)
        .fallback(serve_or_proxy)
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", LISTEN_PORT))
        .await
        .unwrap();
    tracing::info!("Listening on {}", listener.local_addr().unwrap());
    tracing::info!("Open http://localhost:{LISTEN_PORT}/");
    axum::serve(listener, app).await.unwrap();
}

/// Fallback dispatcher: embedded frontend for localhost, domain-matched
/// reverse proxy for everything else.
async fn serve_or_proxy(State(state): State<AppState>, req: Request) -> Response<Body> {
    let req_host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();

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

    // Match proxy by domain
    if let Some(resp) = proxy::forward(req, &state, &req_host).await {
        return resp;
    }

    tracing::warn!("no proxy matched: {} {} (host: {})", method, raw_path, req_host);
    StatusCode::NOT_FOUND.into_response()
}
