// Admin API handlers for managing reverse proxy entries (/api/services).

use crate::proxy::{save_proxies, AppState, ProxyConfig};
use crate::status::LISTEN_PORT;
use axum::{
    body::Body,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};

fn api_error(status: StatusCode, code: &'static str) -> Response<Body> {
    (status, Json(serde_json::json!({ "error": code }))).into_response()
}

fn same_entry(a: &ProxyConfig, b: &ProxyConfig) -> bool {
    a.name == b.name
        && a.domain == b.domain
        && a.target_url == b.target_url
        && a.port == b.port
        && a.tls == b.tls
}

pub async fn list_services(State(state): State<AppState>) -> Json<Vec<ProxyConfig>> {
    Json(state.proxies.read().unwrap().clone())
}

pub async fn add_service(
    State(state): State<AppState>,
    Json(config): Json<ProxyConfig>,
) -> Response<Body> {
    if config.port == 0 {
        return api_error(StatusCode::BAD_REQUEST, "invalid_port");
    }
    if config.port == LISTEN_PORT {
        return api_error(StatusCode::BAD_REQUEST, "port_reserved");
    }
    {
        let mut proxies = state.proxies.write().unwrap();
        if proxies
            .iter()
            .any(|p| p.port == config.port && p.tls != config.tls)
        {
            return api_error(StatusCode::CONFLICT, "port_protocol_conflict");
        }
        let mut updated = proxies.clone();
        updated.push(config.clone());
        if let Err(e) = save_proxies(&updated) {
            tracing::error!("failed to persist proxies: {}", e);
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
        }
        *proxies = updated;
    }
    if let Err(e) = state.listeners.ensure(&state, config.port, config.tls).await {
        let mut proxies = state.proxies.write().unwrap();
        if let Some(pos) = proxies.iter().position(|p| same_entry(p, &config)) {
            let mut updated = proxies.clone();
            updated.remove(pos);
            if let Err(e) = save_proxies(&updated) {
                tracing::error!("failed to persist proxies after rollback: {}", e);
            }
            *proxies = updated;
        }
        tracing::error!("failed to listen on port {}: {}", config.port, e);
        return api_error(StatusCode::CONFLICT, "port_bind_failed");
    }
    tracing::info!(
        "proxy added: {} ({}:{}), tls={} -> {}",
        config.name,
        config.domain,
        config.port,
        config.tls,
        config.target_url
    );
    (StatusCode::OK, Json(config)).into_response()
}

pub async fn delete_service(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response<Body> {
    let removed_port = {
        let mut services = state.proxies.write().unwrap();
        match services.iter().position(|s| s.name == name) {
            Some(pos) => {
                let mut updated = services.clone();
                let removed = updated.remove(pos);
                if let Err(e) = save_proxies(&updated) {
                    tracing::error!("failed to persist proxies: {}", e);
                    return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
                }
                *services = updated;
                Some(removed.port)
            }
            None => None,
        }
    };
    let Some(port) = removed_port else {
        return api_error(StatusCode::NOT_FOUND, "service_not_found");
    };
    state.listeners.release(&state, port).await;
    (StatusCode::NO_CONTENT).into_response()
}
