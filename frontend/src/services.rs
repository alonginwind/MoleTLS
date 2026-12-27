use crate::i18n::I18n;
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
struct ProxyRule {
    name: String,
    host: String,
    target_url: String,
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
    let rule_error = RwSignal::new(None::<&'static str>);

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
        };
        if rule.name.is_empty() {
            rule_error.set(Some("rule_name_invalid"));
            return;
        }
        spawn_local(async move {
            let req = match Request::post(&format!("/api/services/{}/rules", service_name))
                .json(&rule)
            {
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
                    reload(services);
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
                                    let delete_group_handler = move |_| delete_service(del_group_name.clone());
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
                                                {if rules.is_empty() {
                                                    view! { <div class="rule-empty">{move || i18n.t("no_rules")}</div> }.into_any()
                                                } else {
                                                    view! {
                                                        <div class="rule-list">
                                                            {rules.into_iter().map(|r| {
                                                                let service_name = group_name.clone();
                                                                let del_rule_name = r.name.clone();
                                                                let delete_rule_handler = move |_| delete_rule(service_name.clone(), del_rule_name.clone());
                                                                let domain = rule_domain(&group_suffix, &r.host);
                                                                view! {
                                                                    <div class="rule-item">
                                                                        <span class="rule-name">{r.name.clone()}</span>
                                                                        <span class="proxy-route">{domain}</span>
                                                                        <span class="proxy-target">"→ "{r.target_url.clone()}</span>
                                                                        <button class="btn-delete" on:click=delete_rule_handler>"✕"</button>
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
        </div>
    }
}
