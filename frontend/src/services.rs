use crate::confirm::ConfirmDeleteDialog;
use crate::i18n::I18n;
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Serialize, Deserialize)]
struct ProxyRule {
    name: String,
    host: String,
    target_url: String,
    rewrite_host: bool,
    mtls: bool,
    whitelist: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct ProxyGroup {
    name: String,
    port: u16,
    tls: bool,
    domain_suffix: String,
    default_action: String,
    default_target: String,
    rules: Vec<ProxyRule>,
}

#[derive(Serialize)]
struct ServiceSettings {
    port: u16,
    tls: bool,
    domain_suffix: String,
    default_action: String,
    default_target: String,
}

#[derive(Serialize)]
struct MoveRule {
    direction: &'static str,
}

#[derive(Clone, Deserialize)]
struct ConnectionLog {
    time: String,
    client_ip: String,
    method: String,
    host: String,
    path: String,
    status: u16,
    duration_ms: u64,
    note: String,
}

#[derive(Deserialize)]
struct ApiError {
    error: String,
}

/// Maps a backend error code to a translation key.
fn error_key(code: &str) -> &'static str {
    match code {
        "invalid_port" => "invalid_port",
        "port_reserved" => "port_reserved",
        "service_name_invalid" => "service_name_invalid",
        "rule_name_invalid" => "rule_name_invalid",
        "service_exists" => "service_exists",
        "port_conflict" => "service_port_conflict",
        "domain_exists" => "rule_domain_exists",
        "rule_exists" => "rule_exists",
        "rule_not_found" => "rule_not_found",
        "domain_invalid" => "domain_invalid",
        "invalid_domain_suffix" => "invalid_domain_suffix",
        "invalid_target_url" => "invalid_target_url",
        "invalid_default_action" => "invalid_default_action",
        "mtls_requires_tls" => "mtls_requires_tls",
        "whitelist_mtls_conflict" => "whitelist_mtls_conflict",
        "port_bind_failed" => "port_bind_failed",
        "save_failed" => "save_failed",
        "service_not_found" => "service_not_found",
        _ => "service_request_failed",
    }
}

/// Mirrors the backend's effective-domain logic for rule previews.
fn rule_domain(suffix: &str, host: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let suffix = suffix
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

fn default_action_key(action: &str) -> &'static str {
    match action {
        "redirect" => "default_action_redirect",
        _ => "default_action_close",
    }
}

fn reload(services: RwSignal<Vec<ProxyGroup>>) {
    spawn_local(async move {
        if let Ok(resp) = Request::get("/api/services").send().await {
            if let Ok(list) = resp.json::<Vec<ProxyGroup>>().await {
                services.set(list);
            }
        }
    });
}

#[component]
pub fn ServicesPage() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");
    let services = RwSignal::new(Vec::<ProxyGroup>::new());

    // Add-service form.
    let name = RwSignal::new(String::new());
    let port = RwSignal::new(String::new());
    let tls = RwSignal::new(false);
    let suffix = RwSignal::new(String::new());
    let default_action = RwSignal::new("close".to_string());
    let default_target = RwSignal::new(String::new());
    let form_error = RwSignal::new(None::<&'static str>);

    // Inline edit-service form.
    let editing = RwSignal::new(None::<String>);
    let edit_port = RwSignal::new(String::new());
    let edit_tls = RwSignal::new(false);
    let edit_suffix = RwSignal::new(String::new());
    let edit_action = RwSignal::new("close".to_string());
    let edit_target = RwSignal::new(String::new());
    let edit_error = RwSignal::new(None::<&'static str>);

    // Add-rule form for one service at a time.
    let rule_service = RwSignal::new(None::<String>);
    let rule_name = RwSignal::new(String::new());
    let rule_host = RwSignal::new(String::new());
    let rule_target = RwSignal::new(String::new());
    let rule_rewrite_host = RwSignal::new(false);
    let rule_mtls = RwSignal::new(false);
    let rule_whitelist = RwSignal::new(false);
    let rule_error = RwSignal::new(None::<&'static str>);

    // Inline edit-rule form for one rule at a time: (service name, original rule name).
    let rule_editing = RwSignal::new(None::<(String, String)>);
    let rule_edit_name = RwSignal::new(String::new());
    let rule_edit_host = RwSignal::new(String::new());
    let rule_edit_target = RwSignal::new(String::new());
    let rule_edit_rewrite_host = RwSignal::new(false);
    let rule_edit_mtls = RwSignal::new(false);
    let rule_edit_whitelist = RwSignal::new(false);
    let rule_edit_error = RwSignal::new(None::<&'static str>);
    let rule_move_error = RwSignal::new(None::<(String, &'static str)>);
    let confirm_delete_service = RwSignal::new(None::<String>);
    let confirm_delete_rule = RwSignal::new(None::<(String, String)>);

    // Per-rule connection logs (hover preview + modal).
    let log_open = RwSignal::new(None::<(String, String)>);
    let log_preview = RwSignal::new(None::<(String, String)>);
    let log_entries = RwSignal::new(Vec::<ConnectionLog>::new());
    let log_error = RwSignal::new(None::<&'static str>);

    Effect::new(move |_| reload(services));

    let add_service = move |_| {
        form_error.set(None);
        let parsed_port = match port.get().trim().parse::<u16>() {
            Ok(p) if p > 0 => p,
            _ => {
                form_error.set(Some("invalid_port"));
                return;
            }
        };
        let action = default_action.get();
        let group = ProxyGroup {
            name: name.get().trim().to_string(),
            port: parsed_port,
            tls: tls.get(),
            domain_suffix: suffix.get().trim().to_string(),
            default_action: action.clone(),
            default_target: if action == "redirect" {
                default_target.get().trim().to_string()
            } else {
                String::new()
            },
            rules: Vec::new(),
        };
        if group.name.is_empty() {
            form_error.set(Some("service_name_invalid"));
            return;
        }
        spawn_local(async move {
            let req = match Request::post("/api/services").json(&group) {
                Ok(req) => req,
                Err(_) => {
                    form_error.set(Some("service_request_failed"));
                    return;
                }
            };
            match req.send().await {
                Ok(resp) if resp.ok() => {
                    reload(services);
                    name.set(String::new());
                    port.set(String::new());
                    tls.set(false);
                    suffix.set(String::new());
                    default_action.set("close".to_string());
                    default_target.set(String::new());
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => error_key(&err.error),
                        Err(_) => "service_request_failed",
                    };
                    form_error.set(Some(key));
                }
                Err(_) => form_error.set(Some("service_request_failed")),
            }
        });
    };

    let delete_service = move |service_name: String| {
        spawn_local(async move {
            if let Ok(resp) = Request::delete(&format!("/api/services/{}", service_name))
                .send()
                .await
            {
                if resp.ok() {
                    if editing.get().as_deref() == Some(service_name.as_str()) {
                        editing.set(None);
                    }
                    if rule_service.get().as_deref() == Some(service_name.as_str()) {
                        rule_service.set(None);
                    }
                    if rule_editing.get().as_ref().map(|(s, _)| s.as_str())
                        == Some(service_name.as_str())
                    {
                        rule_editing.set(None);
                    }
                    if log_open.get().as_ref().map(|(s, _)| s.as_str())
                        == Some(service_name.as_str())
                    {
                        log_open.set(None);
                        log_entries.set(Vec::new());
                        log_error.set(None);
                    }
                    reload(services);
                }
            }
        });
    };

    let start_edit = move |group: ProxyGroup| {
        editing.set(Some(group.name));
        edit_port.set(group.port.to_string());
        edit_tls.set(group.tls);
        edit_suffix.set(group.domain_suffix);
        edit_action.set(group.default_action);
        edit_target.set(group.default_target);
        edit_error.set(None);
    };

    let save_edit = move |_| {
        edit_error.set(None);
        let Some(service_name) = editing.get() else {
            return;
        };
        let parsed_port = match edit_port.get().trim().parse::<u16>() {
            Ok(p) if p > 0 => p,
            _ => {
                edit_error.set(Some("invalid_port"));
                return;
            }
        };
        let action = edit_action.get();
        let payload = ServiceSettings {
            port: parsed_port,
            tls: edit_tls.get(),
            domain_suffix: edit_suffix.get().trim().to_string(),
            default_action: action.clone(),
            default_target: if action == "redirect" {
                edit_target.get().trim().to_string()
            } else {
                String::new()
            },
        };
        spawn_local(async move {
            let req = match Request::post(&format!("/api/services/{}/settings", service_name))
                .json(&payload)
            {
                Ok(req) => req,
                Err(_) => {
                    edit_error.set(Some("service_request_failed"));
                    return;
                }
            };
            match req.send().await {
                Ok(resp) if resp.ok() => {
                    editing.set(None);
                    reload(services);
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => error_key(&err.error),
                        Err(_) => "service_request_failed",
                    };
                    edit_error.set(Some(key));
                }
                Err(_) => edit_error.set(Some("service_request_failed")),
            }
        });
    };

    let start_add_rule = move |service_name: String| {
        rule_service.set(Some(service_name));
        rule_name.set(String::new());
        rule_host.set(String::new());
        rule_target.set(String::new());
        rule_rewrite_host.set(false);
        rule_mtls.set(false);
        rule_whitelist.set(false);
        rule_error.set(None);
    };

    let add_rule = move |_| {
        rule_error.set(None);
        let Some(service_name) = rule_service.get() else {
            return;
        };
        let rule = ProxyRule {
            name: rule_name.get().trim().to_string(),
            host: rule_host.get().trim().to_string(),
            target_url: rule_target.get().trim().to_string(),
            rewrite_host: rule_rewrite_host.get(),
            mtls: rule_mtls.get(),
            whitelist: rule_whitelist.get(),
        };
        if rule.name.is_empty() {
            rule_error.set(Some("rule_name_invalid"));
            return;
        }
        spawn_local(async move {
            let req =
                match Request::post(&format!("/api/services/{}/rules", service_name)).json(&rule) {
                    Ok(req) => req,
                    Err(_) => {
                        rule_error.set(Some("service_request_failed"));
                        return;
                    }
                };
            match req.send().await {
                Ok(resp) if resp.ok() => {
                    rule_service.set(None);
                    rule_name.set(String::new());
                    rule_host.set(String::new());
                    rule_target.set(String::new());
                    rule_rewrite_host.set(false);
                    rule_mtls.set(false);
                    rule_whitelist.set(false);
                    reload(services);
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => error_key(&err.error),
                        Err(_) => "service_request_failed",
                    };
                    rule_error.set(Some(key));
                }
                Err(_) => rule_error.set(Some("service_request_failed")),
            }
        });
    };

    let start_edit_rule = move |service_name: String, rule: ProxyRule| {
        rule_editing.set(Some((service_name, rule.name.clone())));
        rule_edit_name.set(rule.name);
        rule_edit_host.set(rule.host);
        rule_edit_target.set(rule.target_url);
        rule_edit_rewrite_host.set(rule.rewrite_host);
        rule_edit_mtls.set(rule.mtls);
        rule_edit_whitelist.set(rule.whitelist);
        rule_edit_error.set(None);
    };

    let save_edit_rule = move |_| {
        rule_edit_error.set(None);
        let Some((service_name, original_name)) = rule_editing.get() else {
            return;
        };
        let rule = ProxyRule {
            name: rule_edit_name.get().trim().to_string(),
            host: rule_edit_host.get().trim().to_string(),
            target_url: rule_edit_target.get().trim().to_string(),
            rewrite_host: rule_edit_rewrite_host.get(),
            mtls: rule_edit_mtls.get(),
            whitelist: rule_edit_whitelist.get(),
        };
        if rule.name.is_empty() {
            rule_edit_error.set(Some("rule_name_invalid"));
            return;
        }
        spawn_local(async move {
            let req = match Request::put(&format!(
                "/api/services/{}/rules/{}",
                service_name, original_name
            ))
            .json(&rule)
            {
                Ok(req) => req,
                Err(_) => {
                    rule_edit_error.set(Some("service_request_failed"));
                    return;
                }
            };
            match req.send().await {
                Ok(resp) if resp.ok() => {
                    rule_editing.set(None);
                    reload(services);
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => error_key(&err.error),
                        Err(_) => "service_request_failed",
                    };
                    rule_edit_error.set(Some(key));
                }
                Err(_) => rule_edit_error.set(Some("service_request_failed")),
            }
        });
    };

    let move_rule = move |service_name: String, rule_name: String, direction: &'static str| {
        rule_move_error.set(None);
        spawn_local(async move {
            let body = MoveRule { direction };
            let req = match Request::post(&format!(
                "/api/services/{}/rules/{}/move",
                service_name, rule_name
            ))
            .json(&body)
            {
                Ok(req) => req,
                Err(_) => {
                    rule_move_error.set(Some((service_name, "service_request_failed")));
                    return;
                }
            };
            match req.send().await {
                Ok(resp) if resp.ok() => {
                    reload(services);
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => error_key(&err.error),
                        Err(_) => "service_request_failed",
                    };
                    rule_move_error.set(Some((service_name, key)));
                }
                Err(_) => rule_move_error.set(Some((service_name, "service_request_failed"))),
            }
        });
    };

    let delete_rule = move |service_name: String, rule_name_value: String| {
        spawn_local(async move {
            if let Ok(resp) = Request::delete(&format!(
                "/api/services/{}/rules/{}",
                service_name, rule_name_value
            ))
            .send()
            .await
            {
                if resp.ok() {
                    if rule_editing.get().as_ref()
                        == Some(&(service_name.clone(), rule_name_value.clone()))
                    {
                        rule_editing.set(None);
                    }
                    if log_open.get().as_ref()
                        == Some(&(service_name.clone(), rule_name_value.clone()))
                    {
                        log_open.set(None);
                        log_entries.set(Vec::new());
                        log_error.set(None);
                    }
                    reload(services);
                }
            }
        });
    };

    let load_logs = move |service_name: String, rule_name: String| {
        log_entries.set(Vec::new());
        log_error.set(None);
        let target = (service_name.clone(), rule_name.clone());
        spawn_local(async move {
            let url = if rule_name.is_empty() {
                format!("/api/services/{}/logs", service_name)
            } else {
                format!("/api/services/{}/rules/{}/logs", service_name, rule_name)
            };
            let is_current = || {
                log_open.get().as_ref() == Some(&target)
                    || log_preview.get().as_ref() == Some(&target)
            };
            match Request::get(&url).send().await {
                Ok(resp) if resp.ok() => match resp.json::<Vec<ConnectionLog>>().await {
                    Ok(list) => {
                        if is_current() {
                            log_entries.set(list);
                        }
                    }
                    Err(_) => {
                        if is_current() {
                            log_error.set(Some("logs_load_failed"));
                        }
                    }
                },
                Ok(resp) => {
                    if is_current() {
                        let key = match resp.json::<ApiError>().await {
                            Ok(err) => error_key(&err.error),
                            Err(_) => "logs_load_failed",
                        };
                        log_error.set(Some(key));
                    }
                }
                Err(_) => {
                    if is_current() {
                        log_error.set(Some("logs_load_failed"));
                    }
                }
            }
        });
    };

    let toggle_logs = move |service_name: String, rule_name: String| {
        log_preview.set(None);
        log_open.set(Some((service_name.clone(), rule_name.clone())));
        load_logs(service_name, rule_name);
    };

    let close_logs = move |_| {
        log_open.set(None);
        log_entries.set(Vec::new());
        log_error.set(None);
    };

    let show_log_preview = move |service_name: String, rule_name: String| {
        if log_open.get().is_some() {
            return;
        }
        log_preview.set(Some((service_name.clone(), rule_name.clone())));
        load_logs(service_name, rule_name);
    };

    let hide_log_preview = move |service_name: String, rule_name: String| {
        if log_preview.get().as_ref() == Some(&(service_name, rule_name)) {
            log_preview.set(None);
        }
    };

    let clear_logs = move |service_name: String, rule_name: String| {
        spawn_local(async move {
            let url = if rule_name.is_empty() {
                format!("/api/services/{}/logs", service_name)
            } else {
                format!("/api/services/{}/rules/{}/logs", service_name, rule_name)
            };
            if let Ok(resp) = Request::delete(&url).send().await {
                if resp.ok() {
                    log_entries.set(Vec::new());
                    log_error.set(None);
                }
            }
        });
    };

    view! {
        <div>
            <div class="card">
                <h2 class="card-title">{move || i18n.t("add_service")}</h2>
                <div class="proxy-form">
                    <div class="form-group name">
                        <label class="form-label">{move || i18n.t("name_label")}</label>
                        <input
                            class="form-input"
                            placeholder=move || i18n.t("name_placeholder")
                            prop:value=move || name.get()
                            on:input=move |ev| {
                                name.set(event_target_value(&ev));
                                form_error.set(None);
                            }
                        />
                    </div>
                    <div class="form-group port">
                        <label class="form-label">{move || i18n.t("port_label")}</label>
                        <input
                            type="number"
                            min="1"
                            max="65535"
                            class="form-input"
                            placeholder=move || i18n.t("port_placeholder")
                            prop:value=move || port.get()
                            on:input=move |ev| {
                                port.set(event_target_value(&ev));
                                form_error.set(None);
                            }
                        />
                    </div>
                    <div class="form-group tls">
                        <label class="form-checkbox">
                            <input
                                type="checkbox"
                                prop:checked=move || tls.get()
                                on:change=move |ev| tls.set(event_target_checked(&ev))
                            />
                            <span>{move || i18n.t("tls_label")}</span>
                        </label>
                    </div>
                    <div class="form-group suffix">
                        <label class="form-label">{move || i18n.t("domain_suffix_label")}</label>
                        <input
                            class="form-input"
                            placeholder=move || i18n.t("domain_suffix_placeholder")
                            prop:value=move || suffix.get()
                            on:input=move |ev| {
                                suffix.set(event_target_value(&ev));
                                form_error.set(None);
                            }
                        />
                    </div>
                    <div class="form-group action">
                        <label class="form-label">{move || i18n.t("default_action_label")}</label>
                        <select
                            class="form-input"
                            prop:value=move || default_action.get()
                            on:change=move |ev| {
                                default_action.set(event_target_value(&ev));
                                form_error.set(None);
                            }
                        >
                            <option value="close">{move || i18n.t("default_action_close")}</option>
                            <option value="redirect">{move || i18n.t("default_action_redirect")}</option>
                        </select>
                    </div>
                    {move || if default_action.get() == "redirect" {
                        view! {
                            <div class="form-group url">
                                <label class="form-label">{move || i18n.t("default_target_label")}</label>
                                <input
                                    class="form-input"
                                    placeholder=move || i18n.t("default_target_placeholder")
                                    prop:value=move || default_target.get()
                                    on:input=move |ev| {
                                        default_target.set(event_target_value(&ev));
                                        form_error.set(None);
                                    }
                                />
                            </div>
                        }.into_any()
                    } else {
                        view! {}.into_any()
                    }}
                    <button class="btn-primary" on:click=add_service>
                        {move || i18n.t("add_btn")}
                    </button>
                </div>
                <div class="cert-hint">{move || i18n.t("tls_cert_hint")}</div>
                {move || match form_error.get() {
                    Some(key) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                    None => view! {}.into_any(),
                }}
            </div>

            <div class="card" style="margin-top: 20px;">
                <h2 class="card-title">{move || i18n.t("services")}</h2>
                {move || {
                    let list = services.get();
                    if list.is_empty() {
                        view! { <div class="empty-state">{move || i18n.t("no_services")}</div> }.into_any()
                    } else {
                        view! {
                            <div class="proxy-list">
                                {list.into_iter().map(|p| {
                                    let edit_group = p.clone();
                                    let edit_handler = move |_| start_edit(edit_group.clone());
                                    let add_rule_name = p.name.clone();
                                    let add_rule_handler = move |_| start_add_rule(add_rule_name.clone());
                                    let del_group_name = p.name.clone();
                                    let delete_group_handler = move |_| confirm_delete_service.set(Some(del_group_name.clone()));
                                    let default_log_name = p.name.clone();
                                    let toggle_default_logs_handler = move |_| toggle_logs(default_log_name.clone(), String::new());
                                    let default_preview_enter_service = p.name.clone();
                                    let default_preview_enter = move |_| show_log_preview(default_preview_enter_service.clone(), String::new());
                                    let default_preview_leave_service = p.name.clone();
                                    let default_preview_leave = move |_| hide_log_preview(default_preview_leave_service.clone(), String::new());
                                    let default_preview_check_service = p.name.clone();
                                    let default_preview_check = move || {
                                        log_preview.get().as_ref()
                                            == Some(&(default_preview_check_service.clone(), String::new()))
                                    };
                                    let is_editing = editing.get().as_deref() == Some(p.name.as_str());
                                    let rule_open = rule_service.get().as_deref() == Some(p.name.as_str());
                                    let badge_class = if p.tls { "proxy-badge tls" } else { "proxy-badge" };
                                    let scheme = if p.tls { "HTTPS" } else { "HTTP" };
                                    let suffix_text = if p.domain_suffix.is_empty() {
                                        String::new()
                                    } else {
                                        format!("*.{}", p.domain_suffix)
                                    };
                                    let default_text = if p.default_action == "redirect" {
                                        format!("{} → {}", i18n.t(default_action_key(&p.default_action)), p.default_target)
                                    } else {
                                        i18n.t(default_action_key(&p.default_action)).to_string()
                                    };
                                    let group_name = p.name.clone();
                                    let group_suffix = p.domain_suffix.clone();
                                    let rules = p.rules.clone();
                                    let rule_count = p.rules.len();
                                    let move_err_service = p.name.clone();
                                    view! {
                                        <div class="service-group">
                                            <div class="service-group-header">
                                                <span class="service-group-name">{group_name.clone()}</span>
                                                <span class="service-group-meta">{format!(":{}", p.port)}</span>
                                                <span class=badge_class>{scheme}</span>
                                                {if suffix_text.is_empty() {
                                                    view! {}.into_any()
                                                } else {
                                                    view! { <span class="service-group-meta">{suffix_text}</span> }.into_any()
                                                }}
                                                <span class="service-group-meta">{format!("{}: {}", i18n.t("default_action_label"), default_text)}</span>
                                                <div class="service-header-actions">
                                                    <div class="log-btn-wrap" on:mouseenter=default_preview_enter on:mouseleave=default_preview_leave>
                                                        <button class="btn-secondary" on:click=toggle_default_logs_handler>
                                                            {move || i18n.t("default_logs_btn")}
                                                        </button>
                                                        {move || if default_preview_check() {
                                                            view! {
                                                                <div class="log-preview">
                                                                    <div class="log-preview-title">{move || i18n.t("logs_title")}</div>
                                                                    {move || match log_error.get() {
                                                                        Some(key) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                                                                        None => view! {}.into_any(),
                                                                    }}
                                                                    {move || {
                                                                        let entries = log_entries.get();
                                                                        if entries.is_empty() {
                                                                            view! { <div class="rule-empty">{move || i18n.t("no_logs")}</div> }.into_any()
                                                                        } else {
                                                                            view! {
                                                                                <div class="log-list log-preview-list">
                                                                                    {entries.into_iter().take(5).map(|l| {
                                                                                        let path_text = if l.note.is_empty() {
                                                                                            format!("{} {}", l.host, l.path)
                                                                                        } else if l.host.is_empty() {
                                                                                            l.note.clone()
                                                                                        } else {
                                                                                            format!("{} {}", l.host, l.note)
                                                                                        };
                                                                                        let status_text = if l.status == 0 {
                                                                                            "-".to_string()
                                                                                        } else {
                                                                                            l.status.to_string()
                                                                                        };
                                                                                        view! {
                                                                                            <div class="log-row">
                                                                                                <span class="log-time">{l.time}</span>
                                                                                                <span class="log-ip">{l.client_ip}</span>
                                                                                                <span class="log-method">{l.method}</span>
                                                                                                <span class="log-path">{path_text}</span>
                                                                                                <span class="log-status">{status_text}</span>
                                                                                            </div>
                                                                                        }
                                                                                    }).collect::<Vec<_>>()}
                                                                                </div>
                                                                            }.into_any()
                                                                        }
                                                                    }}
                                                                    <div class="log-preview-hint">{move || i18n.t("logs_preview_hint")}</div>
                                                                </div>
                                                            }.into_any()
                                                        } else {
                                                            view! {}.into_any()
                                                        }}
                                                    </div>
                                                    <button class="btn-secondary" on:click=edit_handler>
                                                        {move || i18n.t("edit_btn")}
                                                    </button>
                                                    <button class="btn-secondary" on:click=add_rule_handler>
                                                        {move || i18n.t("add_rule")}
                                                    </button>
                                                    <button class="btn-delete" on:click=delete_group_handler>"✕"</button>
                                                </div>
                                            </div>
                                            {if is_editing {
                                                view! {
                                                    <div class="service-edit-form">
                                                        <div class="form-group port">
                                                            <label class="form-label">{move || i18n.t("port_label")}</label>
                                                            <input
                                                                type="number"
                                                                min="1"
                                                                max="65535"
                                                                class="form-input"
                                                                prop:value=move || edit_port.get()
                                                                on:input=move |ev| {
                                                                    edit_port.set(event_target_value(&ev));
                                                                    edit_error.set(None);
                                                                }
                                                            />
                                                        </div>
                                                        <div class="form-group tls">
                                                            <label class="form-checkbox">
                                                                <input
                                                                    type="checkbox"
                                                                    prop:checked=move || edit_tls.get()
                                                                    on:change=move |ev| edit_tls.set(event_target_checked(&ev))
                                                                />
                                                                <span>{move || i18n.t("tls_label")}</span>
                                                            </label>
                                                        </div>
                                                        <div class="form-group suffix">
                                                            <label class="form-label">{move || i18n.t("domain_suffix_label")}</label>
                                                            <input
                                                                class="form-input"
                                                                placeholder=move || i18n.t("domain_suffix_placeholder")
                                                                prop:value=move || edit_suffix.get()
                                                                on:input=move |ev| {
                                                                    edit_suffix.set(event_target_value(&ev));
                                                                    edit_error.set(None);
                                                                }
                                                            />
                                                        </div>
                                                        <div class="form-group action">
                                                            <label class="form-label">{move || i18n.t("default_action_label")}</label>
                                                            <select
                                                                class="form-input"
                                                                prop:value=move || edit_action.get()
                                                                on:change=move |ev| {
                                                                    edit_action.set(event_target_value(&ev));
                                                                    edit_error.set(None);
                                                                }
                                                            >
                                                                <option value="close">{move || i18n.t("default_action_close")}</option>
                                                                <option value="redirect">{move || i18n.t("default_action_redirect")}</option>
                                                            </select>
                                                        </div>
                                                        {move || if edit_action.get() == "redirect" {
                                                            view! {
                                                                <div class="form-group url">
                                                                    <label class="form-label">{move || i18n.t("default_target_label")}</label>
                                                                    <input
                                                                        class="form-input"
                                                                        placeholder=move || i18n.t("default_target_placeholder")
                                                                        prop:value=move || edit_target.get()
                                                                        on:input=move |ev| {
                                                                            edit_target.set(event_target_value(&ev));
                                                                            edit_error.set(None);
                                                                        }
                                                                    />
                                                                </div>
                                                            }.into_any()
                                                        } else {
                                                            view! {}.into_any()
                                                        }}
                                                        <button class="btn-primary" on:click=save_edit>
                                                            {move || i18n.t("save_btn")}
                                                        </button>
                                                        <button class="btn-secondary" on:click=move |_| editing.set(None)>
                                                            {move || i18n.t("cancel_btn")}
                                                        </button>
                                                        {move || match edit_error.get() {
                                                            Some(key) => view! { <div class="form-error service-edit-error">{i18n.t(key)}</div> }.into_any(),
                                                            None => view! {}.into_any(),
                                                        }}
                                                    </div>
                                                }.into_any()
                                            } else {
                                                view! {}.into_any()
                                            }}
                                            <div class="service-group-body">
                                                {move || match rule_move_error.get() {
                                                    Some((s, key)) if s == move_err_service => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                                                    _ => view! {}.into_any(),
                                                }}
                                                {if rules.is_empty() {
                                                    view! { <div class="rule-empty">{move || i18n.t("no_rules")}</div> }.into_any()
                                                } else {
                                                    view! {
                                                        <div class="rule-list">
                                                            {rules.into_iter().enumerate().map(|(idx, r)| {
                                                                let service_name = group_name.clone();
                                                                let del_rule_name = r.name.clone();
                                                                let delete_rule_handler = move |_| confirm_delete_rule.set(Some((service_name.clone(), del_rule_name.clone())));
                                                                let move_up_service = group_name.clone();
                                                                let move_up_rule = r.name.clone();
                                                                let move_down_service = group_name.clone();
                                                                let move_down_rule = r.name.clone();
                                                                let move_up_disabled = idx == 0;
                                                                let move_down_disabled = idx + 1 >= rule_count;
                                                                let log_service = group_name.clone();
                                                                let log_rule = r.name.clone();
                                                                let toggle_log_handler = move |_| toggle_logs(log_service.clone(), log_rule.clone());
                                                                let preview_enter_service = group_name.clone();
                                                                let preview_enter_rule = r.name.clone();
                                                                let preview_enter_handler = move |_| show_log_preview(preview_enter_service.clone(), preview_enter_rule.clone());
                                                                let preview_leave_service = group_name.clone();
                                                                let preview_leave_rule = r.name.clone();
                                                                let preview_leave_handler = move |_| hide_log_preview(preview_leave_service.clone(), preview_leave_rule.clone());
                                                                let preview_check_service = group_name.clone();
                                                                let preview_check_rule = r.name.clone();
                                                                let log_preview_check = move || {
                                                                    log_preview.get().as_ref()
                                                                        == Some(&(preview_check_service.clone(), preview_check_rule.clone()))
                                                                };
                                                                let edit_rule_service = group_name.clone();
                                                                let edit_rule_value = r.clone();
                                                                let edit_rule_handler = move |_| start_edit_rule(edit_rule_service.clone(), edit_rule_value.clone());
                                                                let edit_form_service = group_name.clone();
                                                                let edit_form_rule = r.name.clone();
                                                                let is_editing_rule = move || {
                                                                    rule_editing.get().as_ref()
                                                                        == Some(&(edit_form_service.clone(), edit_form_rule.clone()))
                                                                };
                                                                let domain = rule_domain(&group_suffix, &r.host);
                                                                view! {
                                                                    <div class="rule-entry">
                                                                        <div class="rule-item">
                                                                            <span class="rule-name">{r.name.clone()}</span>
                                                                            <span class="proxy-route">{domain}</span>
                                                                            <span class="proxy-target">"→ "{r.target_url.clone()}</span>
                                                                            {if r.rewrite_host {
                                                                                view! { <span class="proxy-badge">{move || i18n.t("rewrite_host_badge")}</span> }.into_any()
                                                                            } else {
                                                                                view! {}.into_any()
                                                                            }}
                                                                            {if r.mtls {
                                                                                view! { <span class="proxy-badge mtls">{move || i18n.t("mtls_badge")}</span> }.into_any()
                                                                            } else {
                                                                                view! {}.into_any()
                                                                            }}
                                                                            {if r.whitelist {
                                                                                view! { <span class="proxy-badge whitelist">{move || i18n.t("whitelist_badge")}</span> }.into_any()
                                                                            } else {
                                                                                view! {}.into_any()
                                                                            }}
                                                                            <div class="log-btn-wrap" on:mouseenter=preview_enter_handler on:mouseleave=preview_leave_handler>
                                                                                <button class="btn-secondary" on:click=toggle_log_handler>
                                                                                    {move || i18n.t("logs_btn")}
                                                                                </button>
                                                                                {move || if log_preview_check() {
                                                                                    view! {
                                                                                        <div class="log-preview">
                                                                                            <div class="log-preview-title">{move || i18n.t("logs_title")}</div>
                                                                                            {move || match log_error.get() {
                                                                                                Some(key) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                                                                                                None => view! {}.into_any(),
                                                                                            }}
                                                                                            {move || {
                                                                                                let entries = log_entries.get();
                                                                                                if entries.is_empty() {
                                                                                                    view! { <div class="rule-empty">{move || i18n.t("no_logs")}</div> }.into_any()
                                                                                                } else {
                                                                                                    view! {
                                                                                                        <div class="log-list log-preview-list">
                                                                                                            {entries.into_iter().take(5).map(|l| {
                                                                                                                let path_text = if l.note.is_empty() {
                                                                                                                    format!("{} {}", l.host, l.path)
                                                                                                                } else if l.host.is_empty() {
                                                                                                                    l.note.clone()
                                                                                                                } else {
                                                                                                                    format!("{} {}", l.host, l.note)
                                                                                                                };
                                                                                                                let status_text = if l.status == 0 {
                                                                                                                    "-".to_string()
                                                                                                                } else {
                                                                                                                    l.status.to_string()
                                                                                                                };
                                                                                                                view! {
                                                                                                                    <div class="log-row">
                                                                                                                        <span class="log-time">{l.time}</span>
                                                                                                                        <span class="log-ip">{l.client_ip}</span>
                                                                                                                        <span class="log-method">{l.method}</span>
                                                                                                                        <span class="log-path">{path_text}</span>
                                                                                                                        <span class="log-status">{status_text}</span>
                                                                                                                    </div>
                                                                                                                }
                                                                                                            }).collect::<Vec<_>>()}
                                                                                                        </div>
                                                                                                    }.into_any()
                                                                                                }
                                                                                            }}
                                                                                            <div class="log-preview-hint">{move || i18n.t("logs_preview_hint")}</div>
                                                                                        </div>
                                                                                    }.into_any()
                                                                                } else {
                                                                                    view! {}.into_any()
                                                                                }}
                                                                            </div>
                                                                            <button class="btn-secondary" on:click=edit_rule_handler>
                                                                                {move || i18n.t("edit_btn")}
                                                                            </button>
                                                                            <button
                                                                                class="btn-secondary rule-move-btn"
                                                                                prop:disabled=move_up_disabled
                                                                                title=move || i18n.t("move_up")
                                                                                on:click=move |_| move_rule(move_up_service.clone(), move_up_rule.clone(), "up")
                                                                            >"↑"</button>
                                                                            <button
                                                                                class="btn-secondary rule-move-btn"
                                                                                prop:disabled=move_down_disabled
                                                                                title=move || i18n.t("move_down")
                                                                                on:click=move |_| move_rule(move_down_service.clone(), move_down_rule.clone(), "down")
                                                                            >"↓"</button>
                                                                            <button class="btn-delete" on:click=delete_rule_handler>"✕"</button>
                                                                        </div>
                                                                        {move || if is_editing_rule() {
                                                                            view! {
                                                                                <div class="rule-form">
                                                                                    <div class="form-group name">
                                                                                        <label class="form-label">{move || i18n.t("rule_name_label")}</label>
                                                                                        <input
                                                                                            class="form-input"
                                                                                            placeholder=move || i18n.t("rule_name_placeholder")
                                                                                            prop:value=move || rule_edit_name.get()
                                                                                            on:input=move |ev| {
                                                                                                rule_edit_name.set(event_target_value(&ev));
                                                                                                rule_edit_error.set(None);
                                                                                            }
                                                                                        />
                                                                                    </div>
                                                                                    <div class="form-group path">
                                                                                        <label class="form-label">{move || i18n.t("rule_host_label")}</label>
                                                                                        <input
                                                                                            class="form-input"
                                                                                            placeholder=move || i18n.t("rule_host_placeholder")
                                                                                            prop:value=move || rule_edit_host.get()
                                                                                            on:input=move |ev| {
                                                                                                rule_edit_host.set(event_target_value(&ev));
                                                                                                rule_edit_error.set(None);
                                                                                            }
                                                                                        />
                                                                                    </div>
                                                                                    <div class="form-group url">
                                                                                        <label class="form-label">{move || i18n.t("target_url_label")}</label>
                                                                                        <input
                                                                                            class="form-input"
                                                                                            placeholder=move || i18n.t("target_placeholder")
                                                                                            prop:value=move || rule_edit_target.get()
                                                                                            on:input=move |ev| {
                                                                                                rule_edit_target.set(event_target_value(&ev));
                                                                                                rule_edit_error.set(None);
                                                                                            }
                                                                                        />
                                                                                    </div>
                                                                                    <div class="form-group rewrite-host">
                                                                                        <label class="form-checkbox">
                                                                                            <input
                                                                                                type="checkbox"
                                                                                                prop:checked=move || rule_edit_rewrite_host.get()
                                                                                                on:change=move |ev| rule_edit_rewrite_host.set(event_target_checked(&ev))
                                                                                            />
                                                                                            <span>{move || i18n.t("rewrite_host_label")}</span>
                                                                                        </label>
                                                                                    </div>
                                                                                    <div class="form-group rewrite-host">
                                                                                        <label class="form-checkbox">
                                                                                            <input
                                                                                                type="checkbox"
                                                                                                prop:checked=move || rule_edit_mtls.get()
                                                                                                on:change=move |ev| {
                                                                                                    let checked = event_target_checked(&ev);
                                                                                                    rule_edit_mtls.set(checked);
                                                                                                    if checked {
                                                                                                        rule_edit_whitelist.set(false);
                                                                                                    }
                                                                                                }
                                                                                            />
                                                                                            <span>{move || i18n.t("mtls_rule_label")}</span>
                                                                                        </label>
                                                                                    </div>
                                                                                    <div class="form-group whitelist">
                                                                                        <label class="form-checkbox">
                                                                                            <input
                                                                                                type="checkbox"
                                                                                                prop:checked=move || rule_edit_whitelist.get()
                                                                                                on:change=move |ev| {
                                                                                                    let checked = event_target_checked(&ev);
                                                                                                    rule_edit_whitelist.set(checked);
                                                                                                    if checked {
                                                                                                        rule_edit_mtls.set(false);
                                                                                                    }
                                                                                                }
                                                                                            />
                                                                                            <span>{move || i18n.t("whitelist_rule_label")}</span>
                                                                                        </label>
                                                                                    </div>
                                                                                    <button class="btn-primary" on:click=save_edit_rule>
                                                                                        {move || i18n.t("save_btn")}
                                                                                    </button>
                                                                                    <button class="btn-secondary" on:click=move |_| rule_editing.set(None)>
                                                                                        {move || i18n.t("cancel_btn")}
                                                                                    </button>
                                                                                    {move || match rule_edit_error.get() {
                                                                                        Some(key) => view! { <div class="form-error full-row">{i18n.t(key)}</div> }.into_any(),
                                                                                        None => view! {}.into_any(),
                                                                                    }}
                                                                                </div>
                                                                            }.into_any()
                                                                        } else {
                                                                            view! {}.into_any()
                                                                        }}
                                                                    </div>
                                                                }
                                                            }).collect::<Vec<_>>()}
                                                        </div>
                                                    }.into_any()
                                                }}
                                                {if rule_open {
                                                    view! {
                                                        <div class="rule-form">
                                                            <div class="form-group name">
                                                                <label class="form-label">{move || i18n.t("rule_name_label")}</label>
                                                                <input
                                                                    class="form-input"
                                                                    placeholder=move || i18n.t("rule_name_placeholder")
                                                                    prop:value=move || rule_name.get()
                                                                    on:input=move |ev| {
                                                                        rule_name.set(event_target_value(&ev));
                                                                        rule_error.set(None);
                                                                    }
                                                                />
                                                            </div>
                                                            <div class="form-group path">
                                                                <label class="form-label">{move || i18n.t("rule_host_label")}</label>
                                                                <input
                                                                    class="form-input"
                                                                    placeholder=move || i18n.t("rule_host_placeholder")
                                                                    prop:value=move || rule_host.get()
                                                                    on:input=move |ev| {
                                                                        rule_host.set(event_target_value(&ev));
                                                                        rule_error.set(None);
                                                                    }
                                                                />
                                                            </div>
                                                            <div class="form-group url">
                                                                <label class="form-label">{move || i18n.t("target_url_label")}</label>
                                                                <input
                                                                    class="form-input"
                                                                    placeholder=move || i18n.t("target_placeholder")
                                                                    prop:value=move || rule_target.get()
                                                                    on:input=move |ev| {
                                                                        rule_target.set(event_target_value(&ev));
                                                                        rule_error.set(None);
                                                                    }
                                                                />
                                                            </div>
                                                            <div class="form-group rewrite-host">
                                                                <label class="form-checkbox">
                                                                    <input
                                                                        type="checkbox"
                                                                        prop:checked=move || rule_rewrite_host.get()
                                                                        on:change=move |ev| rule_rewrite_host.set(event_target_checked(&ev))
                                                                    />
                                                                    <span>{move || i18n.t("rewrite_host_label")}</span>
                                                                </label>
                                                            </div>
                                                            <div class="form-group rewrite-host">
                                                                <label class="form-checkbox">
                                                                    <input
                                                                        type="checkbox"
                                                                        prop:checked=move || rule_mtls.get()
                                                                        on:change=move |ev| {
                                                                            let checked = event_target_checked(&ev);
                                                                            rule_mtls.set(checked);
                                                                            if checked {
                                                                                rule_whitelist.set(false);
                                                                            }
                                                                        }
                                                                    />
                                                                    <span>{move || i18n.t("mtls_rule_label")}</span>
                                                                </label>
                                                            </div>
                                                            <div class="form-group whitelist">
                                                                <label class="form-checkbox">
                                                                    <input
                                                                        type="checkbox"
                                                                        prop:checked=move || rule_whitelist.get()
                                                                        on:change=move |ev| {
                                                                            let checked = event_target_checked(&ev);
                                                                            rule_whitelist.set(checked);
                                                                            if checked {
                                                                                rule_mtls.set(false);
                                                                            }
                                                                        }
                                                                    />
                                                                    <span>{move || i18n.t("whitelist_rule_label")}</span>
                                                                </label>
                                                            </div>
                                                            <button class="btn-primary" on:click=add_rule>
                                                                {move || i18n.t("add_btn")}
                                                            </button>
                                                            <button class="btn-secondary" on:click=move |_| rule_service.set(None)>
                                                                {move || i18n.t("cancel_btn")}
                                                            </button>
                                                            {move || match rule_error.get() {
                                                                Some(key) => view! { <div class="form-error full-row">{i18n.t(key)}</div> }.into_any(),
                                                                None => view! {}.into_any(),
                                                            }}
                                                        </div>
                                                    }.into_any()
                                                } else {
                                                    view! {}.into_any()
                                                }}
                                            </div>
                                        </div>
                                    }
                                }).collect::<Vec<_>>()}
                            </div>
                        }.into_any()
                    }
                }}
            </div>

            {move || {
                let Some((service_name, rule_name)) = log_open.get() else {
                    return view! {}.into_any();
                };
                let target_label = if rule_name.is_empty() {
                    format!("{} · {}", service_name, i18n.t("default_logs_btn"))
                } else {
                    format!("{} · {}", service_name, rule_name)
                };
                let refresh_service = service_name.clone();
                let refresh_rule = rule_name.clone();
                let refresh_handler = move |_| load_logs(refresh_service.clone(), refresh_rule.clone());
                let clear_service = service_name.clone();
                let clear_rule = rule_name.clone();
                let clear_handler = move |_| clear_logs(clear_service.clone(), clear_rule.clone());
                view! {
                    <div class="log-modal-overlay" on:click=close_logs.clone()>
                        <div class="log-modal" on:click=|ev| ev.stop_propagation()>
                            <div class="log-modal-header">
                                <div class="log-modal-title">
                                    <span>{move || i18n.t("logs_title")}</span>
                                    <span class="log-modal-target">{target_label}</span>
                                </div>
                                <div class="rule-logs-actions">
                                    <button class="btn-secondary" on:click=refresh_handler>
                                        {move || i18n.t("refresh_btn")}
                                    </button>
                                    <button class="btn-secondary" on:click=clear_handler>
                                        {move || i18n.t("clear_btn")}
                                    </button>
                                    <button class="btn-secondary" on:click=close_logs>
                                        {move || i18n.t("close_btn")}
                                    </button>
                                </div>
                            </div>
                            {move || match log_error.get() {
                                Some(key) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                                None => view! {}.into_any(),
                            }}
                            {move || {
                                let entries = log_entries.get();
                                if entries.is_empty() {
                                    view! { <div class="rule-empty">{move || i18n.t("no_logs")}</div> }.into_any()
                                } else {
                                    view! {
                                        <div class="log-list log-modal-list">
                                            {entries.into_iter().map(|l| {
                                                let path_text = if l.note.is_empty() {
                                                    format!("{} {}", l.host, l.path)
                                                } else if l.host.is_empty() {
                                                    l.note.clone()
                                                } else {
                                                    format!("{} {}", l.host, l.note)
                                                };
                                                let status_text = if l.status == 0 {
                                                    "-".to_string()
                                                } else {
                                                    l.status.to_string()
                                                };
                                                view! {
                                                    <div class="log-row">
                                                        <span class="log-time">{l.time}</span>
                                                        <span class="log-ip">{l.client_ip}</span>
                                                        <span class="log-method">{l.method}</span>
                                                        <span class="log-path">{path_text}</span>
                                                        <span class="log-status">{status_text}</span>
                                                        <span class="log-duration">{format!("{}ms", l.duration_ms)}</span>
                                                    </div>
                                                }
                                            }).collect::<Vec<_>>()}
                                        </div>
                                    }.into_any()
                                }
                            }}
                        </div>
                    </div>
                }.into_any()
            }}

            <ConfirmDeleteDialog
                target=Arc::new(move || confirm_delete_service.get())
                on_confirm=Arc::new(move || {
                    if let Some(name) = confirm_delete_service.get_untracked() {
                        confirm_delete_service.set(None);
                        delete_service(name);
                    }
                })
                on_cancel=Arc::new(move || confirm_delete_service.set(None))
            />

            <ConfirmDeleteDialog
                target=Arc::new(move || {
                    confirm_delete_rule
                        .get()
                        .map(|(service, rule)| format!("{} · {}", service, rule))
                })
                on_confirm=Arc::new(move || {
                    if let Some((service, rule)) = confirm_delete_rule.get_untracked() {
                        confirm_delete_rule.set(None);
                        delete_rule(service, rule);
                    }
                })
                on_cancel=Arc::new(move || confirm_delete_rule.set(None))
            />
        </div>
    }
}
