use crate::i18n::I18n;
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};
use std::time::Duration;

fn default_true() -> bool {
    true
}

#[derive(Clone, Deserialize)]
struct Tunnel {
    name: String,
    listen_port: u16,
    target_host: String,
    target_port: u16,
    #[serde(default = "default_true")]
    forward: bool,
    status: String,
    public_addr: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
struct AddTunnel {
    name: String,
    listen_port: u16,
    target_host: String,
    target_port: u16,
    stun_server: String,
    keepalive_server: String,
    forward: bool,
    webhook_url: String,
    webhook_method: String,
    webhook_headers: String,
    webhook_body: String,
    webhook_success: String,
}

#[derive(Deserialize)]
struct ApiError {
    error: String,
}

fn error_key(code: &str) -> &'static str {
    match code {
        "invalid_port" => "invalid_port",
        "port_reserved" => "port_reserved",
        "tunnel_exists" => "tunnel_exists",
        "port_conflict" => "tunnel_port_conflict",
        "tunnel_name_invalid" => "tunnel_name_invalid",
        "tunnel_invalid_target" => "tunnel_invalid_target",
        "tunnel_target_reserved" => "tunnel_target_reserved",
        "tunnel_invalid_server" => "tunnel_invalid_server",
        "tunnel_invalid_webhook" => "tunnel_invalid_webhook",
        "port_bind_failed" => "port_bind_failed",
        "save_failed" => "save_failed",
        "tunnel_not_found" => "tunnel_not_found",
        _ => "tunnel_request_failed",
    }
}

fn status_key(status: &str) -> &'static str {
    match status {
        "running" => "tunnel_status_running",
        "error" => "tunnel_status_error",
        _ => "tunnel_status_starting",
    }
}

fn status_class(status: &str) -> &'static str {
    match status {
        "running" => "proxy-badge running",
        "error" => "proxy-badge error",
        _ => "proxy-badge",
    }
}

fn reload(tunnels: RwSignal<Vec<Tunnel>>) {
    spawn_local(async move {
        if let Ok(resp) = Request::get("/api/tunnels").send().await {
            if let Ok(list) = resp.json::<Vec<Tunnel>>().await {
                tunnels.set(list);
            }
        }
    });
}

#[component]
pub fn TunnelsPage() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");
    let tunnels = RwSignal::new(Vec::<Tunnel>::new());
    let name = RwSignal::new(String::new());
    let listen_port = RwSignal::new(String::new());
    let target_host = RwSignal::new("127.0.0.1".to_string());
    let target_port = RwSignal::new(String::new());
    let stun_server = RwSignal::new(String::new());
    let keepalive_server = RwSignal::new(String::new());
    let webhook_enabled = RwSignal::new(false);
    let webhook_url = RwSignal::new(String::new());
    let webhook_method = RwSignal::new("POST".to_string());
    let webhook_headers = RwSignal::new(String::new());
    let webhook_body = RwSignal::new(String::new());
    let webhook_success = RwSignal::new(String::new());
    let forward = RwSignal::new(true);
    let form_error = RwSignal::new(None::<&'static str>);

    Effect::new(move |_| reload(tunnels));
    if let Ok(interval) = set_interval_with_handle(
        move || reload(tunnels),
        Duration::from_secs(3),
    ) {
        on_cleanup(move || interval.clear());
    }

    let add_tunnel = move |_| {
        form_error.set(None);
        let tunnel_name = name.get().trim().to_string();
        let host = target_host.get().trim().to_string();
        let is_forward = forward.get();
        let parsed_port = match listen_port.get().trim().parse::<u16>() {
            Ok(port) if port > 0 => port,
            _ => {
                form_error.set(Some("invalid_port"));
                return;
            }
        };
        let parsed_target_port = if is_forward {
            match target_port.get().trim().parse::<u16>() {
                Ok(port) if port > 0 => port,
                _ => {
                    form_error.set(Some("invalid_port"));
                    return;
                }
            }
        } else {
            0
        };
        if tunnel_name.is_empty() {
            form_error.set(Some("tunnel_name_invalid"));
            return;
        }
        if is_forward && host.is_empty() {
            form_error.set(Some("tunnel_invalid_target"));
            return;
        }
        let webhook_on = webhook_enabled.get();
        if webhook_on && webhook_url.get().trim().is_empty() {
            form_error.set(Some("tunnel_webhook_required"));
            return;
        }
        let payload = AddTunnel {
            name: tunnel_name,
            listen_port: parsed_port,
            target_host: if is_forward { host } else { String::new() },
            target_port: parsed_target_port,
            stun_server: stun_server.get().trim().to_string(),
            keepalive_server: keepalive_server.get().trim().to_string(),
            forward: is_forward,
            webhook_url: if webhook_on {
                webhook_url.get().trim().to_string()
            } else {
                String::new()
            },
            webhook_method: if webhook_on {
                webhook_method.get()
            } else {
                String::new()
            },
            webhook_headers: if webhook_on {
                webhook_headers.get().trim().to_string()
            } else {
                String::new()
            },
            webhook_body: if webhook_on {
                webhook_body.get().trim().to_string()
            } else {
                String::new()
            },
            webhook_success: if webhook_on {
                webhook_success.get().trim().to_string()
            } else {
                String::new()
            },
        };
        spawn_local(async move {
            let req = match Request::post("/api/tunnels").json(&payload) {
                Ok(req) => req,
                Err(_) => {
                    form_error.set(Some("tunnel_request_failed"));
                    return;
                }
            };
            match req.send().await {
                Ok(resp) if resp.ok() => {
                    reload(tunnels);
                    name.set(String::new());
                    listen_port.set(String::new());
                    target_port.set(String::new());
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => error_key(&err.error),
                        Err(_) => "tunnel_request_failed",
                    };
                    form_error.set(Some(key));
                }
                Err(_) => form_error.set(Some("tunnel_request_failed")),
            }
        });
    };

    let delete_tunnel = move |tunnel_name: String| {
        spawn_local(async move {
            if let Ok(resp) = Request::delete(&format!("/api/tunnels/{}", tunnel_name))
                .send()
                .await
            {
                if resp.ok() {
                    reload(tunnels);
                }
            }
        });
    };

    view! {
        <div>
            <div class="card">
                <h2 class="card-title">{move || i18n.t("add_tunnel")}</h2>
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
                        <label class="form-label">{move || i18n.t("tunnel_channel_port")}</label>
                        <input
                            type="number"
                            min="1"
                            max="65535"
                            class="form-input"
                            placeholder=move || i18n.t("tunnel_channel_port_placeholder")
                            prop:value=move || listen_port.get()
                            on:input=move |ev| {
                                listen_port.set(event_target_value(&ev));
                                form_error.set(None);
                            }
                        />
                    </div>
                    <div class="form-group">
                        <label class="form-checkbox">
                            <input
                                type="checkbox"
                                prop:checked=move || forward.get()
                                on:change=move |ev| forward.set(event_target_checked(&ev))
                            />
                            <span>{move || i18n.t("tunnel_forward")}</span>
                        </label>
                    </div>
                    <div class="form-group url">
                        <label class="form-label">{move || i18n.t("tunnel_target_host")}</label>
                        <input
                            class="form-input"
                            placeholder=move || i18n.t("tunnel_target_host_placeholder")
                            prop:value=move || target_host.get()
                            prop:disabled=move || !forward.get()
                            on:input=move |ev| {
                                target_host.set(event_target_value(&ev));
                                form_error.set(None);
                            }
                        />
                    </div>
                    <div class="form-group port">
                        <label class="form-label">{move || i18n.t("tunnel_target_port")}</label>
                        <input
                            type="number"
                            min="1"
                            max="65535"
                            class="form-input"
                            placeholder=move || i18n.t("tunnel_target_port_placeholder")
                            prop:value=move || target_port.get()
                            prop:disabled=move || !forward.get()
                            on:input=move |ev| {
                                target_port.set(event_target_value(&ev));
                                form_error.set(None);
                            }
                        />
                    </div>
                    <div class="form-group path">
                        <label class="form-label">{move || i18n.t("tunnel_stun_server")}</label>
                        <input
                            class="form-input"
                            placeholder=move || i18n.t("tunnel_stun_server_placeholder")
                            prop:value=move || stun_server.get()
                            on:input=move |ev| stun_server.set(event_target_value(&ev))
                        />
                    </div>
                    <div class="form-group path">
                        <label class="form-label">{move || i18n.t("tunnel_keepalive_server")}</label>
                        <input
                            class="form-input"
                            placeholder=move || i18n.t("tunnel_keepalive_placeholder")
                            prop:value=move || keepalive_server.get()
                            on:input=move |ev| keepalive_server.set(event_target_value(&ev))
                        />
                    </div>
                    <div class="form-row">
                        <div class="form-group">
                            <label class="form-checkbox">
                                <input
                                    type="checkbox"
                                    prop:checked=move || webhook_enabled.get()
                                    on:change=move |ev| webhook_enabled.set(event_target_checked(&ev))
                                />
                                <span>{move || i18n.t("tunnel_webhook_enable")}</span>
                            </label>
                        </div>
                        {move || {
                            if webhook_enabled.get() {
                                view! {
                                    <div class="webhook-fields">
                                        <div class="form-group path webhook-url">
                                            <label class="form-label">{move || i18n.t("tunnel_webhook")}</label>
                                            <input
                                                class="form-input"
                                                placeholder=move || i18n.t("tunnel_webhook_placeholder")
                                                prop:value=move || webhook_url.get()
                                                on:input=move |ev| {
                                                    webhook_url.set(event_target_value(&ev));
                                                    form_error.set(None);
                                                }
                                            />
                                        </div>
                                        <div class="form-group port">
                                            <label class="form-label">{move || i18n.t("tunnel_webhook_method")}</label>
                                            <select
                                                class="form-input"
                                                prop:value=move || webhook_method.get()
                                                on:change=move |ev| webhook_method.set(event_target_value(&ev))
                                            >
                                                <option value="POST">"POST"</option>
                                                <option value="PUT">"PUT"</option>
                                                <option value="PATCH">"PATCH"</option>
                                                <option value="GET">"GET"</option>
                                            </select>
                                        </div>
                                        <div class="form-group path webhook-headers">
                                            <label class="form-label">{move || i18n.t("tunnel_webhook_headers")}</label>
                                            <textarea
                                                class="form-input"
                                                rows="2"
                                                placeholder=move || i18n.t("tunnel_webhook_headers_placeholder")
                                                prop:value=move || webhook_headers.get()
                                                on:input=move |ev| webhook_headers.set(event_target_value(&ev))
                                            />
                                        </div>
                                        <div class="form-group path full">
                                            <label class="form-label">{move || i18n.t("tunnel_webhook_body")}</label>
                                            <textarea
                                                class="form-input"
                                                rows="3"
                                                placeholder=move || i18n.t("tunnel_webhook_body_placeholder")
                                                prop:value=move || webhook_body.get()
                                                on:input=move |ev| webhook_body.set(event_target_value(&ev))
                                            />
                                        </div>
                                        <div class="form-group path full">
                                            <label class="form-label">{move || i18n.t("tunnel_webhook_success")}</label>
                                            <input
                                                class="form-input"
                                                placeholder=move || i18n.t("tunnel_webhook_success_placeholder")
                                                prop:value=move || webhook_success.get()
                                                on:input=move |ev| webhook_success.set(event_target_value(&ev))
                                            />
                                        </div>
                                    </div>
                                }.into_any()
                            } else {
                                view! {}.into_any()
                            }
                        }}
                    </div>
                    <button class="btn-primary" on:click=add_tunnel>
                        {move || i18n.t("add_btn")}
                    </button>
                </div>
                <div class="cert-hint">{move || i18n.t("tunnel_hint")}</div>
                {move || match form_error.get() {
                    Some(key) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                    None => view! {}.into_any(),
                }}
            </div>

            <div class="card" style="margin-top: 20px;">
                <h2 class="card-title">{move || i18n.t("tunnels")}</h2>
                {move || {
                    let list = tunnels.get();
                    if list.is_empty() {
                        view! { <div class="empty-state">{move || i18n.t("no_tunnels")}</div> }.into_any()
                    } else {
                        view! {
                            <div class="proxy-list">
                                {list.into_iter().map(|tunnel| {
                                    let name = tunnel.name.clone();
                                    let route = if tunnel.forward {
                                        format!(
                                            "{} → {}:{}",
                                            tunnel.listen_port, tunnel.target_host, tunnel.target_port
                                        )
                                    } else {
                                        format!(
                                            "{} ({})",
                                            tunnel.listen_port,
                                            i18n.t("tunnel_forward_off_short")
                                        )
                                    };
                                    let status = status_key(&tunnel.status);
                                    let badge_class = status_class(&tunnel.status);
                                    let public_addr = tunnel
                                        .public_addr
                                        .clone()
                                        .unwrap_or_else(|| "-".to_string());
                                    let error = tunnel.error.clone().unwrap_or_default();
                                    let error_view = if error.is_empty() {
                                        view! {}.into_any()
                                    } else {
                                        view! { <span class="tunnel-error">{error}</span> }.into_any()
                                    };
                                    let del_name = name.clone();
                                    view! {
                                        <div class="proxy-item">
                                            <span class="proxy-name">{name}</span>
                                            <span class="proxy-route">{route}</span>
                                            <span class=badge_class>{move || i18n.t(status)}</span>
                                            <span class="proxy-target">{public_addr}</span>
                                            {error_view}
                                            <button
                                                class="btn-delete"
                                                on:click=move |_| delete_tunnel(del_name.clone())
                                            >
                                                "✕"
                                            </button>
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
