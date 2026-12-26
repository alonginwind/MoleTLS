use crate::auth::Auth;
use crate::i18n::I18n;
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
struct Proxy {
    name: String,
    domain: String,
    target_url: String,
    port: u16,
    tls: bool,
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
        "port_protocol_conflict" => "port_protocol_conflict",
        "port_bind_failed" => "port_bind_failed",
        "save_failed" => "save_failed",
        "service_not_found" => "service_not_found",
        _ => "service_request_failed",
    }
}

#[component]
pub fn ServicesPage() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");
    let auth = use_context::<Auth>().expect("auth context");
    let services = RwSignal::new(Vec::<Proxy>::new());
    let name = RwSignal::new(String::new());
    let domain = RwSignal::new(String::new());
    let target_url = RwSignal::new(String::new());
    let port = RwSignal::new(String::new());
    let tls = RwSignal::new(false);
    let form_error = RwSignal::new(None::<&'static str>);

    // Fetch services on mount
    Effect::new(move |_| {
        spawn_local(async move {
            if let Ok(resp) = auth.sign(Request::get("/api/services")).send().await {
                if let Ok(list) = resp.json::<Vec<Proxy>>().await {
                    services.set(list);
                }
            }
        });
    });

    let add_service = {
        let services = services;
        let name = name;
        let domain = domain;
        let target_url = target_url;
        let port = port;
        let tls = tls;
        let form_error = form_error;
        let auth = auth;
        move |_| {
            form_error.set(None);
            let parsed_port = match port.get().trim().parse::<u16>() {
                Ok(p) if p > 0 => p,
                _ => {
                    form_error.set(Some("invalid_port"));
                    return;
                }
            };
            let proxy = Proxy {
                name: name.get(),
                domain: domain.get(),
                target_url: target_url.get(),
                port: parsed_port,
                tls: tls.get(),
            };
            if proxy.name.is_empty() || proxy.domain.is_empty() || proxy.target_url.is_empty() {
                return;
            }
            spawn_local(async move {
                let req = match auth.sign(Request::post("/api/services")).json(&proxy) {
                    Ok(req) => req,
                    Err(_) => {
                        form_error.set(Some("service_request_failed"));
                        return;
                    }
                };
                match req.send().await {
                    Ok(resp) if resp.ok() => {
                        if let Ok(new_proxy) = resp.json::<Proxy>().await {
                            let mut list = services.get();
                            list.push(new_proxy);
                            services.set(list);
                        }
                        name.set(String::new());
                        domain.set(String::new());
                        target_url.set(String::new());
                        port.set(String::new());
                        tls.set(false);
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
        }
    };

    let delete_service = move |proxy_name: String| {
        let services = services;
        let name = proxy_name.clone();
        spawn_local(async move {
            if let Ok(resp) = auth
                .sign(Request::delete(&format!("/api/services/{}", name)))
                .send()
                .await
            {
                if resp.ok() {
                    let mut list = services.get();
                    list.retain(|p| p.name != name);
                    services.set(list);
                }
            }
        });
    };

    view! {
        <div>
            <div class="card">
                <h2 class="card-title">{move || i18n.t("add_proxy")}</h2>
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
                    <div class="form-group path">
                        <label class="form-label">{move || i18n.t("domain_label")}</label>
                        <input
                            class="form-input"
                            placeholder=move || i18n.t("domain_placeholder")
                            prop:value=move || domain.get()
                            on:input=move |ev| {
                                domain.set(event_target_value(&ev));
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
                    <div class="form-group url">
                        <label class="form-label">{move || i18n.t("target_url_label")}</label>
                        <input
                            class="form-input"
                            placeholder=move || i18n.t("target_placeholder")
                            prop:value=move || target_url.get()
                            on:input=move |ev| {
                                target_url.set(event_target_value(&ev));
                                form_error.set(None);
                            }
                        />
                    </div>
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
                                    let del_name = p.name.clone();
                                    let delete_handler = {
                                        let delete_service = delete_service;
                                        move |_| delete_service(del_name.clone())
                                    };
                                    let badge_class = if p.tls { "proxy-badge tls" } else { "proxy-badge" };
                                    let scheme = if p.tls { "HTTPS" } else { "HTTP" };
                                    let route = format!("{}:{}", p.domain, p.port);
                                    view! {
                                        <div class="proxy-item">
                                            <span class="proxy-name">{p.name.clone()}</span>
                                            <span class="proxy-route">{route}</span>
                                            <span class=badge_class>{scheme}</span>
                                            <span class="proxy-target">"→ "{p.target_url.clone()}</span>
                                            <button class="btn-delete" on:click=delete_handler>"✕"</button>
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
