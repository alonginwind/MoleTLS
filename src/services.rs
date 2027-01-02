// Admin API handlers for managing grouped web services (/api/services).

use crate::api::api_error;
use crate::logs::DEFAULT_RULE_KEY;
use crate::proxy::{rule_domain, save_proxies, AppState, ProxyGroup, ProxyRule};
use crate::status::LISTEN_PORT;
use axum::{
    body::Body,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Clone, Deserialize)]
pub struct ServiceSettings {
    pub port: u16,
    pub tls: bool,
    pub domain_suffix: String,
    pub default_action: String,
    pub default_target: String,
}

#[derive(Clone, Deserialize)]
pub struct RuleMoveRequest {
    pub direction: String,
}

fn validation_error(code: &'static str) -> Response<Body> {
    let status = match code {
        "service_exists" | "port_conflict" | "domain_exists" | "rule_exists" => {
            StatusCode::CONFLICT
        }
        "service_not_found" | "rule_not_found" => StatusCode::NOT_FOUND,
        _ => StatusCode::BAD_REQUEST,
    };
    api_error(status, code)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Validates a hostname, allowing a single leading `*.` wildcard label.
fn valid_domain(domain: &str) -> bool {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    let start = if labels[0] == "*" { 1 } else { 0 };
    if start == 1 && labels.len() < 3 {
        return false;
    }
    labels[start..].iter().all(|label| valid_label(label))
}

fn normalize_suffix(raw: &str) -> Result<String, &'static str> {
    let suffix = raw
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if suffix.is_empty() {
        return Ok(suffix);
    }
    if suffix.starts_with("*.") || !valid_domain(&suffix) {
        return Err("invalid_domain_suffix");
    }
    Ok(suffix)
}

fn valid_target_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    match url.scheme() {
        "http" => url.host_str().is_some(),
        // CONNECT tunnel target: explicit port, no path/query/userinfo, and
        // never the reserved admin port.
        "tcp" => {
            url.host_str().is_some()
                && url
                    .port()
                    .map(|p| p != 0 && p != LISTEN_PORT)
                    .unwrap_or(false)
                && url.username().is_empty()
                && url.password().is_none()
                && matches!(url.path(), "" | "/")
                && url.query().is_none()
                && url.fragment().is_none()
        }
        _ => false,
    }
}

fn normalize_settings(mut settings: ServiceSettings) -> Result<ServiceSettings, &'static str> {
    settings.domain_suffix = normalize_suffix(&settings.domain_suffix)?;
    settings.default_action = settings.default_action.trim().to_ascii_lowercase();
    if settings.default_action.is_empty() || settings.default_action == "404" {
        settings.default_action = "close".to_string();
    }
    let target = settings.default_target.trim().to_string();
    match settings.default_action.as_str() {
        "close" => {
            settings.default_target = String::new();
        }
        "redirect" => {
            let valid = !target.is_empty()
                && (target.starts_with("http://")
                    || target.starts_with("https://")
                    || target.starts_with('/'))
                && target.bytes().all(|b| (0x21..=0x7e).contains(&b));
            if !valid {
                return Err("invalid_default_action");
            }
            settings.default_target = target;
        }
        _ => return Err("invalid_default_action"),
    }
    Ok(settings)
}

fn normalize_path_prefix(raw: &str) -> Result<String, &'static str> {
    let mut path = raw.trim().to_string();
    if path.is_empty() || path == "/" {
        return Ok(String::new());
    }
    if !path.starts_with('/')
        || path.len() > 512
        || path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '?' || c == '#')
    {
        return Err("path_invalid");
    }
    while path.len() > 1 && path.ends_with('/') {
        path.pop();
    }
    Ok(path)
}

fn normalize_rule(mut rule: ProxyRule) -> Result<ProxyRule, &'static str> {
    rule.name = rule.name.trim().to_string();
    if !valid_name(&rule.name) {
        return Err("rule_name_invalid");
    }
    // The domain field may carry the path prefix directly (e.g. `log/ws/id`
    // or `log.example.com/ws/id`); split it into host + path_prefix.
    let raw_host = rule.host.trim().to_string();
    let (host, host_path) = match raw_host.split_once('/') {
        Some((h, p)) => (
            h.trim().trim_end_matches('.').to_ascii_lowercase(),
            Some(p.to_string()),
        ),
        None => (raw_host.trim_end_matches('.').to_ascii_lowercase(), None),
    };
    rule.host = host;
    rule.path_prefix = match host_path {
        Some(p) => normalize_path_prefix(&format!("/{p}"))?,
        None => normalize_path_prefix(&rule.path_prefix)?,
    };
    rule.target_url = rule.target_url.trim().to_string();
    if !valid_target_url(&rule.target_url) {
        return Err("invalid_target_url");
    }
    if rule.mtls && rule.whitelist {
        return Err("whitelist_mtls_conflict");
    }
    Ok(rule)
}

fn validate_rule_domain(group: &ProxyGroup, rule: &ProxyRule) -> Result<(), &'static str> {
    if rule.host.contains("://")
        || rule.host.contains('/')
        || rule.host.contains(':')
        || rule.host.contains(' ')
    {
        return Err("domain_invalid");
    }
    if !valid_domain(&rule_domain(group, rule)) {
        return Err("domain_invalid");
    }
    Ok(())
}

fn normalize_group(mut group: ProxyGroup) -> Result<ProxyGroup, &'static str> {
    group.name = group.name.trim().to_string();
    if !valid_name(&group.name) {
        return Err("service_name_invalid");
    }
    if group.port == 0 {
        return Err("invalid_port");
    }
    if group.port == LISTEN_PORT {
        return Err("port_reserved");
    }
    let settings = normalize_settings(ServiceSettings {
        port: group.port,
        tls: group.tls,
        domain_suffix: group.domain_suffix,
        default_action: group.default_action,
        default_target: group.default_target,
    })?;
    group.port = settings.port;
    group.tls = settings.tls;
    group.domain_suffix = settings.domain_suffix;
    group.default_action = settings.default_action;
    group.default_target = settings.default_target;

    let input_rules = std::mem::take(&mut group.rules);
    let mut rules = Vec::with_capacity(input_rules.len());
    let mut seen_names = HashSet::new();
    let mut seen_routes = HashSet::new();
    for raw in input_rules {
        let rule = normalize_rule(raw)?;
        validate_rule_domain(&group, &rule)?;
        if rule.mtls && !group.tls {
            return Err("mtls_requires_tls");
        }
        if !seen_names.insert(rule.name.clone()) {
            return Err("rule_exists");
        }
        if !seen_routes.insert((rule_domain(&group, &rule), rule.path_prefix.clone())) {
            return Err("domain_exists");
        }
        rules.push(rule);
    }
    group.rules = rules;
    Ok(group)
}

pub async fn list_services(State(state): State<AppState>) -> Json<Vec<ProxyGroup>> {
    Json(state.proxies.read().unwrap().clone())
}

pub async fn add_service(
    State(state): State<AppState>,
    Json(config): Json<ProxyGroup>,
) -> Response<Body> {
    let config = match normalize_group(config) {
        Ok(config) => config,
        Err(code) => return validation_error(code),
    };
    {
        let mut proxies = state.proxies.write().unwrap();
        if proxies.iter().any(|g| g.name == config.name) {
            return api_error(StatusCode::CONFLICT, "service_exists");
        }
        if proxies.iter().any(|g| g.port == config.port) {
            return api_error(StatusCode::CONFLICT, "port_conflict");
        }
        let mut updated = proxies.clone();
        updated.push(config.clone());
        if let Err(e) = save_proxies(&updated) {
            tracing::error!("failed to persist proxies: {}", e);
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
        }
        *proxies = updated;
    }
    if let Err(e) = state
        .listeners
        .ensure(&state, config.port, config.tls)
        .await
    {
        let mut proxies = state.proxies.write().unwrap();
        let mut updated = proxies.clone();
        updated.retain(|g| g.name != config.name);
        if let Err(se) = save_proxies(&updated) {
            tracing::error!("failed to persist proxies after rollback: {}", se);
        }
        *proxies = updated;
        tracing::error!("failed to listen on port {}: {}", config.port, e);
        return api_error(StatusCode::CONFLICT, "port_bind_failed");
    }
    tracing::info!(
        "web service added: {} (port {}, tls={}, suffix `{}`, default={})",
        config.name,
        config.port,
        config.tls,
        config.domain_suffix,
        config.default_action
    );
    (StatusCode::OK, Json(config)).into_response()
}

pub async fn update_service(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(settings): Json<ServiceSettings>,
) -> Response<Body> {
    let old = {
        state
            .proxies
            .read()
            .unwrap()
            .iter()
            .find(|g| g.name == name)
            .cloned()
    };
    let Some(old) = old else {
        return api_error(StatusCode::NOT_FOUND, "service_not_found");
    };
    let settings = match normalize_settings(settings) {
        Ok(settings) => settings,
        Err(code) => return validation_error(code),
    };
    let mut candidate = old.clone();
    candidate.port = settings.port;
    candidate.tls = settings.tls;
    candidate.domain_suffix = settings.domain_suffix;
    candidate.default_action = settings.default_action;
    candidate.default_target = settings.default_target;
    let updated = match normalize_group(candidate) {
        Ok(updated) => updated,
        Err(code) => return validation_error(code),
    };
    {
        let mut proxies = state.proxies.write().unwrap();
        let Some(pos) = proxies.iter().position(|g| g.name == name) else {
            return api_error(StatusCode::NOT_FOUND, "service_not_found");
        };
        if proxies
            .iter()
            .enumerate()
            .any(|(i, g)| i != pos && g.port == updated.port)
        {
            return api_error(StatusCode::CONFLICT, "port_conflict");
        }
        let mut next = proxies.clone();
        next[pos] = updated.clone();
        if let Err(e) = save_proxies(&next) {
            tracing::error!("failed to persist proxies: {}", e);
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
        }
        *proxies = next;
    }
    if old.port != updated.port || old.tls != updated.tls {
        state.listeners.stop(old.port).await;
        if let Err(e) = state
            .listeners
            .ensure(&state, updated.port, updated.tls)
            .await
        {
            tracing::error!(
                "failed to listen on port {} after updating {}: {}",
                updated.port,
                updated.name,
                e
            );
            {
                let mut proxies = state.proxies.write().unwrap();
                if let Some(pos) = proxies.iter().position(|g| g.name == name) {
                    let mut restored = proxies.clone();
                    restored[pos] = old.clone();
                    if let Err(se) = save_proxies(&restored) {
                        tracing::error!("failed to persist proxies after rollback: {}", se);
                    }
                    *proxies = restored;
                }
            }
            if let Err(re) = state.listeners.ensure(&state, old.port, old.tls).await {
                tracing::error!("failed to restore listener on port {}: {}", old.port, re);
            }
            return api_error(StatusCode::CONFLICT, "port_bind_failed");
        }
    }
    tracing::info!(
        "web service updated: {} (port {}, tls={}, suffix `{}`, default={})",
        updated.name,
        updated.port,
        updated.tls,
        updated.domain_suffix,
        updated.default_action
    );
    (StatusCode::OK, Json(updated)).into_response()
}

pub async fn delete_service(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response<Body> {
    let removed_port = {
        let mut services = state.proxies.write().unwrap();
        match services.iter().position(|g| g.name == name) {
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
    state.logs.remove_service(&name);
    tracing::info!("web service removed: {}", name);
    (StatusCode::NO_CONTENT).into_response()
}

pub async fn add_rule(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(rule): Json<ProxyRule>,
) -> Response<Body> {
    let rule = match normalize_rule(rule) {
        Ok(rule) => rule,
        Err(code) => return validation_error(code),
    };
    let mut proxies = state.proxies.write().unwrap();
    let Some(pos) = proxies.iter().position(|g| g.name == name) else {
        return api_error(StatusCode::NOT_FOUND, "service_not_found");
    };
    let mut updated = proxies.clone();
    let pos_group = &updated[pos];
    if let Err(code) = validate_rule_domain(pos_group, &rule) {
        return validation_error(code);
    }
    if rule.mtls && !pos_group.tls {
        return validation_error("mtls_requires_tls");
    }
    if pos_group.rules.iter().any(|r| r.name == rule.name) {
        return api_error(StatusCode::CONFLICT, "rule_exists");
    }
    let domain = rule_domain(pos_group, &rule);
    if pos_group
        .rules
        .iter()
        .any(|r| rule_domain(pos_group, r) == domain && r.path_prefix == rule.path_prefix)
    {
        return api_error(StatusCode::CONFLICT, "domain_exists");
    }
    updated[pos].rules.push(rule.clone());
    if let Err(e) = save_proxies(&updated) {
        tracing::error!("failed to persist proxies: {}", e);
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
    }
    let result = updated[pos].clone();
    *proxies = updated;
    tracing::info!(
        "rule added: {} / {} ({} -> {})",
        name,
        rule.name,
        domain,
        rule.target_url
    );
    (StatusCode::OK, Json(result)).into_response()
}

pub async fn update_rule(
    State(state): State<AppState>,
    Path((name, rule_name)): Path<(String, String)>,
    Json(rule): Json<ProxyRule>,
) -> Response<Body> {
    let rule = match normalize_rule(rule) {
        Ok(rule) => rule,
        Err(code) => return validation_error(code),
    };
    let mut proxies = state.proxies.write().unwrap();
    let Some(pos) = proxies.iter().position(|g| g.name == name) else {
        return api_error(StatusCode::NOT_FOUND, "service_not_found");
    };
    let mut updated = proxies.clone();
    let pos_group = &updated[pos];
    let Some(rule_pos) = pos_group.rules.iter().position(|r| r.name == rule_name) else {
        return api_error(StatusCode::NOT_FOUND, "rule_not_found");
    };
    if let Err(code) = validate_rule_domain(pos_group, &rule) {
        return validation_error(code);
    }
    if rule.mtls && !pos_group.tls {
        return validation_error("mtls_requires_tls");
    }
    if pos_group
        .rules
        .iter()
        .enumerate()
        .any(|(i, r)| i != rule_pos && r.name == rule.name)
    {
        return api_error(StatusCode::CONFLICT, "rule_exists");
    }
    let domain = rule_domain(pos_group, &rule);
    if pos_group.rules.iter().enumerate().any(|(i, r)| {
        i != rule_pos && rule_domain(pos_group, r) == domain && r.path_prefix == rule.path_prefix
    }) {
        return api_error(StatusCode::CONFLICT, "domain_exists");
    }
    updated[pos].rules[rule_pos] = rule.clone();
    if let Err(e) = save_proxies(&updated) {
        tracing::error!("failed to persist proxies: {}", e);
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
    }
    let result = updated[pos].clone();
    *proxies = updated;
    if rule_name != rule.name {
        state.logs.clear(&name, &rule_name);
    }
    tracing::info!(
        "rule updated: {} / {} -> {} ({} -> {})",
        name,
        rule_name,
        rule.name,
        domain,
        rule.target_url
    );
    (StatusCode::OK, Json(result)).into_response()
}

pub async fn move_rule(
    State(state): State<AppState>,
    Path((name, rule_name)): Path<(String, String)>,
    Json(req): Json<RuleMoveRequest>,
) -> Response<Body> {
    let direction = req.direction.trim().to_ascii_lowercase();
    if direction != "up" && direction != "down" {
        return validation_error("invalid_direction");
    }
    let mut proxies = state.proxies.write().unwrap();
    let Some(pos) = proxies.iter().position(|g| g.name == name) else {
        return api_error(StatusCode::NOT_FOUND, "service_not_found");
    };
    let mut updated = proxies.clone();
    let Some(rule_pos) = updated[pos].rules.iter().position(|r| r.name == rule_name) else {
        return api_error(StatusCode::NOT_FOUND, "rule_not_found");
    };
    let target = if direction == "up" {
        rule_pos.checked_sub(1)
    } else if rule_pos + 1 < updated[pos].rules.len() {
        Some(rule_pos + 1)
    } else {
        None
    };
    let Some(target) = target else {
        return (StatusCode::OK, Json(updated[pos].clone())).into_response();
    };
    updated[pos].rules.swap(rule_pos, target);
    if let Err(e) = save_proxies(&updated) {
        tracing::error!("failed to persist proxies: {}", e);
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
    }
    let result = updated[pos].clone();
    *proxies = updated;
    tracing::info!("rule moved: {} / {} ({})", name, rule_name, direction);
    (StatusCode::OK, Json(result)).into_response()
}

pub async fn delete_rule(
    State(state): State<AppState>,
    Path((name, rule_name)): Path<(String, String)>,
) -> Response<Body> {
    let mut proxies = state.proxies.write().unwrap();
    let Some(pos) = proxies.iter().position(|g| g.name == name) else {
        return api_error(StatusCode::NOT_FOUND, "service_not_found");
    };
    let mut updated = proxies.clone();
    let Some(rule_pos) = updated[pos].rules.iter().position(|r| r.name == rule_name) else {
        return api_error(StatusCode::NOT_FOUND, "rule_not_found");
    };
    updated[pos].rules.remove(rule_pos);
    if let Err(e) = save_proxies(&updated) {
        tracing::error!("failed to persist proxies: {}", e);
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
    }
    let result = updated[pos].clone();
    *proxies = updated;
    state.logs.clear(&name, &rule_name);
    tracing::info!("rule removed: {} / {}", name, rule_name);
    (StatusCode::OK, Json(result)).into_response()
}

fn check_rule_exists(state: &AppState, name: &str, rule_name: &str) -> Result<(), &'static str> {
    let proxies = state.proxies.read().unwrap();
    let Some(group) = proxies.iter().find(|g| g.name == name) else {
        return Err("service_not_found");
    };
    if !group.rules.iter().any(|r| r.name == rule_name) {
        return Err("rule_not_found");
    }
    Ok(())
}

pub async fn list_rule_logs(
    State(state): State<AppState>,
    Path((name, rule_name)): Path<(String, String)>,
) -> Response<Body> {
    if let Err(code) = check_rule_exists(&state, &name, &rule_name) {
        return api_error(StatusCode::NOT_FOUND, code);
    }
    Json(state.logs.list(&name, &rule_name)).into_response()
}

pub async fn clear_rule_logs(
    State(state): State<AppState>,
    Path((name, rule_name)): Path<(String, String)>,
) -> Response<Body> {
    if let Err(code) = check_rule_exists(&state, &name, &rule_name) {
        return api_error(StatusCode::NOT_FOUND, code);
    }
    state.logs.clear(&name, &rule_name);
    StatusCode::NO_CONTENT.into_response()
}

fn service_exists(state: &AppState, name: &str) -> bool {
    state.proxies.read().unwrap().iter().any(|g| g.name == name)
}

pub async fn list_default_logs(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response<Body> {
    if !service_exists(&state, &name) {
        return api_error(StatusCode::NOT_FOUND, "service_not_found");
    }
    Json(state.logs.list(&name, DEFAULT_RULE_KEY)).into_response()
}

pub async fn clear_default_logs(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response<Body> {
    if !service_exists(&state, &name) {
        return api_error(StatusCode::NOT_FOUND, "service_not_found");
    }
    state.logs.clear(&name, DEFAULT_RULE_KEY);
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_domain_accepts_regular_and_wildcard_names() {
        assert!(valid_domain("example.com"));
        assert!(valid_domain("Sub.Example.COM."));
        assert!(valid_domain("*.example.com"));
        assert!(valid_domain("a-b.example.com"));
    }

    #[test]
    fn valid_domain_rejects_invalid_names() {
        assert!(!valid_domain(""));
        assert!(!valid_domain("localhost"));
        assert!(!valid_domain("*.com"));
        assert!(!valid_domain("*.*.com"));
        assert!(!valid_domain("a.*.example.com"));
        assert!(!valid_domain("a..example.com"));
        assert!(!valid_domain("-bad.example.com"));
        assert!(!valid_domain("bad-.example.com"));
        assert!(!valid_domain("foo_bar.example.com"));
        let too_long = format!("{}.com", "a".repeat(64));
        assert!(!valid_domain(&too_long));
    }

    #[test]
    fn normalize_suffix_trims_dots_and_lowercases() {
        assert_eq!(
            normalize_suffix("  .Example.COM. "),
            Ok("example.com".to_string())
        );
        assert_eq!(normalize_suffix(""), Ok(String::new()));
        assert_eq!(normalize_suffix("..."), Ok(String::new()));
        assert_eq!(
            normalize_suffix("*.Example.com"),
            Err("invalid_domain_suffix")
        );
        assert_eq!(normalize_suffix("localhost"), Err("invalid_domain_suffix"));
    }

    #[test]
    fn valid_target_url_accepts_http_and_tcp_targets() {
        assert!(valid_target_url("http://127.0.0.1:8080"));
        assert!(valid_target_url("http://example.com/path?q=1"));
        assert!(valid_target_url("tcp://127.0.0.1:22"));
        assert!(valid_target_url("tcp://ssh.internal:2222"));
        assert!(!valid_target_url(""));
        assert!(!valid_target_url("https://example.com"));
        assert!(!valid_target_url("ftp://example.com"));
        assert!(!valid_target_url("http://"));
        assert!(!valid_target_url("not a url"));
        assert!(!valid_target_url("tcp://127.0.0.1"));
        assert!(!valid_target_url("tcp://127.0.0.1:0"));
        assert!(!valid_target_url("tcp://127.0.0.1:7999"));
        assert!(!valid_target_url("tcp://127.0.0.1:22/path"));
        assert!(!valid_target_url("tcp://127.0.0.1:22?x=1"));
    }
}
