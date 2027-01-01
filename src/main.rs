mod acme;
mod api;
mod assets;
mod auth;
mod ddns;
mod dns;
mod listeners;
mod logs;
mod mtls;
mod pkcs12;
mod proxy;
mod services;
mod status;
mod storage;
mod stun;
mod tls;
mod update;
mod whitelist;

use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Request, State},
    http::{header, HeaderValue, Response, StatusCode},
    middleware::{from_fn, from_fn_with_state, Next},
    response::IntoResponse,
    routing::{delete, get, post},
    Router,
};
use proxy::AppState;
use status::LISTEN_PORT;

fn main() {
    logs::init_timezone();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build Tokio runtime")
        .block_on(run());
}

async fn run() {
    tracing_subscriber::fmt::init();
    // reqwest is built without a bundled rustls provider, so install the
    // process-wide aws-lc-rs provider before any TLS client or server starts.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let state = match AppState::new() {
        Ok(state) => state,
        Err(e) => {
            eprintln!("failed to initialize application state: {e}; refusing to start");
            std::process::exit(1);
        }
    };
    state.listeners.restore(&state).await;
    state.stun.restore(state.admin_bind);

    let renewal_state = state.clone();
    tokio::spawn(async move { acme::renewal_loop(renewal_state).await });

    let ddns_state = state.clone();
    tokio::spawn(async move { ddns::run_loop(ddns_state).await });

    let public_routes = Router::new()
        .route("/api/login", post(auth::login))
        .route("/api/logout", post(auth::logout))
        .route("/api/session", get(auth::session));

    let api_routes = Router::new()
        .route("/api/status", get(status::status))
        .route("/api/version", get(update::version))
        .route(
            "/api/update",
            post(update::upload_update).layer(DefaultBodyLimit::max(update::MAX_UPDATE_SIZE)),
        )
        .route("/api/restart", post(update::restart))
        .route(
            "/api/services",
            get(services::list_services).post(services::add_service),
        )
        .route("/api/services/:name", delete(services::delete_service))
        .route(
            "/api/services/:name/logs",
            get(services::list_default_logs).delete(services::clear_default_logs),
        )
        .route(
            "/api/services/:name/settings",
            post(services::update_service),
        )
        .route("/api/services/:name/rules", post(services::add_rule))
        .route(
            "/api/services/:name/rules/:rule_name",
            delete(services::delete_rule).put(services::update_rule),
        )
        .route(
            "/api/services/:name/rules/:rule_name/move",
            post(services::move_rule),
        )
        .route(
            "/api/services/:name/rules/:rule_name/logs",
            get(services::list_rule_logs).delete(services::clear_rule_logs),
        )
        .route(
            "/api/tunnels",
            get(stun::list_tunnels).post(stun::add_tunnel),
        )
        .route("/api/tunnels/:name", delete(stun::delete_tunnel))
        .route(
            "/api/tunnels/:name/logs",
            get(stun::list_tunnel_logs).delete(stun::clear_tunnel_logs),
        )
        .route("/api/ddns", get(ddns::list_records))
        .route(
            "/api/ddns/probes",
            get(ddns::get_probes).post(ddns::update_probes),
        )
        .route("/api/ddns/records", post(ddns::add_record))
        .route(
            "/api/ddns/records/:domain",
            post(ddns::update_record).delete(ddns::delete_record),
        )
        .route("/api/ddns/records/:domain/check", post(ddns::check_record))
        .route(
            "/api/ddns/records/:domain/logs",
            get(ddns::list_record_logs).delete(ddns::clear_record_logs),
        )
        .route("/api/dns", get(dns::settings::list_entries))
        .route("/api/dns/entries", post(dns::settings::add_entry))
        .route(
            "/api/dns/entries/:domain",
            post(dns::settings::update_entry).delete(dns::settings::delete_entry),
        )
        .route(
            "/api/account",
            get(auth::get_account).post(auth::update_account),
        )
        .route("/api/certs", get(acme::get_certs))
        .route("/api/certs/settings", post(acme::update_settings))
        .route("/api/certs/domains", post(acme::add_domain))
        .route("/api/certs/domains/:domain", delete(acme::delete_domain))
        .route("/api/certs/domains/:domain/issue", post(acme::issue_cert))
        .route(
            "/api/certs/domains/:domain/logs",
            get(acme::list_domain_logs).delete(acme::clear_domain_logs),
        )
        .route("/api/mtls", get(mtls::get_overview))
        .route("/api/mtls/ca", get(mtls::download_ca))
        .route("/api/mtls/clients", post(mtls::issue_client))
        .route(
            "/api/mtls/clients/:serial/revoke",
            post(mtls::revoke_client),
        )
        .route(
            "/api/mtls/clients/:serial/cert",
            get(mtls::download_client_cert),
        )
        .route(
            "/api/mtls/clients/:serial/key",
            get(mtls::download_client_key),
        )
        .route(
            "/api/mtls/clients/:serial/p12",
            get(mtls::download_client_p12).post(mtls::download_client_p12_post),
        )
        .route("/api/ip-whitelist", get(whitelist::get_overview))
        .route(
            "/api/ip-whitelist/permanent/entries",
            post(whitelist::add_permanent_entry),
        )
        .route(
            "/api/ip-whitelist/permanent/entries/:ip",
            delete(whitelist::delete_permanent_entry),
        )
        .route(
            "/api/ip-whitelist/temporary",
            post(whitelist::update_temporary),
        )
        .route(
            "/api/ip-whitelist/temporary/entries",
            post(whitelist::add_temporary_entry),
        )
        .route(
            "/api/ip-whitelist/temporary/entries/:ip",
            delete(whitelist::delete_temporary_entry),
        )
        .route("/api/ip-whitelist/token", post(whitelist::update_token))
        .route("/api/addip/:token", get(whitelist::addip_by_token))
        .layer(from_fn_with_state(state.clone(), auth::require_auth));

    let app = Router::new()
        .merge(public_routes)
        .merge(api_routes)
        .fallback(serve_ui)
        .layer(from_fn(security_headers))
        .with_state(state.clone());

    // Admin UI/API is plaintext HTTP: defaults to loopback and can be exposed
    // on another address for initial setup via --admin-bind / MOLETLS_ADMIN_BIND.
    let listener = tokio::net::TcpListener::bind(state.admin_bind)
        .await
        .unwrap_or_else(|e| panic!("failed to bind admin UI on {}: {e}", state.admin_bind));
    tracing::info!("Listening on {}", listener.local_addr().unwrap());
    if state.admin_bind.ip().is_loopback() {
        tracing::info!("Open http://localhost:{LISTEN_PORT}/");
    } else {
        tracing::warn!(
            "Admin UI/API is exposed over plaintext HTTP on {}; restrict access and change the default password",
            state.admin_bind
        );
        tracing::info!(
            "Open http://{}:{}/",
            state.admin_bind.ip(),
            state.admin_bind.port()
        );
    }
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(state.restart.clone()))
    .await
    .unwrap();
    state.stun.shutdown().await;
    if state.restart.is_requested() {
        tracing::info!("Restarting with updated binary");
        if let Some(exe) = state.restart.executable() {
            update::exec_self(&exe);
        }
        tracing::error!("updated executable path is unknown; exiting");
        std::process::exit(1);
    }
    tracing::info!("MoleTLS stopped");
}

async fn shutdown_signal(restart: std::sync::Arc<update::RestartState>) {
    let ctrl_c = async {
        match tokio::signal::ctrl_c().await {
            Ok(()) => tracing::info!("Ctrl+C received, shutting down"),
            Err(e) => {
                tracing::error!("failed to listen for Ctrl+C: {e}");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = restart.wait() => {}
    }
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
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if is_https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    resp
}

/// Fallback dispatcher for the admin port: embedded frontend for localhost, or
/// for any host when the admin listener is bound to a non-loopback address,
/// 404 for everything else. Reverse proxy traffic is served by per-port listeners.
async fn serve_ui(State(state): State<AppState>, req: Request) -> Response<Body> {
    let req_host = proxy::host_header(&req);

    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();
    let path = raw_path.trim_start_matches('/');

    // Serve frontend assets for localhost, or any host when the admin listener
    // is intentionally exposed on a non-loopback address (e.g. router setup).
    let allow_ui =
        !state.admin_bind.ip().is_loopback() || req_host == "localhost" || req_host == "127.0.0.1";
    if allow_ui {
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

    tracing::warn!(
        "no route matched: {} {} (host: {})",
        method,
        raw_path,
        req_host
    );
    StatusCode::NOT_FOUND.into_response()
}
