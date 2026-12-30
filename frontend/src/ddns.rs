use crate::confirm::ConfirmDeleteDialog;
use crate::i18n::I18n;
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Serialize, Deserialize)]
struct DdnsView {
    domain: String,
    proxied: bool,
    enabled: bool,
    status: String,
    public_ip: Option<String>,
    record_ip: Option<String>,
    last_synced: Option<String>,
    error: Option<String>,
}

#[derive(Clone, Deserialize)]
struct DdnsLog {
    time: String,
    level: String,
    message: String,
}

#[derive(Deserialize)]
struct ApiError {
    error: String,
}

#[derive(Serialize)]
struct AddRecord {
    domain: String,
    proxied: bool,
}

#[derive(Serialize)]
struct UpdateRecord {
    enabled: Option<bool>,
}

#[derive(Serialize)]
struct UpdateProbes {
    probes: Vec<String>,
}

/// Maps a backend error code to a translation key.
fn error_key(code: &str) -> &'static str {
    match code {
        "domain_invalid" => "domain_invalid",
        "record_exists" => "domain_exists",
        "record_not_found" => "ddns_record_not_found",
        "record_disabled" => "ddns_record_disabled",
        "already_checking" => "ddns_already_checking",
        "probe_url_invalid" => "ddns_probe_url_invalid",
        "probes_required" => "ddns_probes_required",
        "save_failed" => "save_failed",
        _ => "ddns_request_failed",
    }
}

fn status_key(status: &str) -> &'static str {
    match status {
        "disabled" => "ddns_status_disabled",
        "checking" => "ddns_status_checking",
        "synced" => "ddns_status_synced",
        "error" => "ddns_status_error",
        _ => "ddns_status_pending",
    }
}

fn status_class(status: &str) -> &'static str {
    match status {
        "synced" => "cert-badge cert-valid",
        "checking" => "cert-badge cert-issuing",
        "error" => "cert-badge cert-error",
        _ => "cert-badge",
    }
}

#[component]
pub fn DdnsPage() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");

    let data = RwSignal::new(None::<Vec<DdnsView>>);
    let new_domain = RwSignal::new(String::new());
    let new_proxied = RwSignal::new(false);
    let add_msg = RwSignal::new(None::<(&'static str, bool)>);
    let probe_text = RwSignal::new(String::new());
    let probe_msg = RwSignal::new(None::<(&'static str, bool)>);

    // Per-record logs (hover preview + modal).
    let log_open = RwSignal::new(None::<String>);
    let log_preview = RwSignal::new(None::<String>);
    let log_entries = RwSignal::new(Vec::<DdnsLog>::new());
    let log_error = RwSignal::new(None::<&'static str>);
    let confirm_delete_record = RwSignal::new(None::<String>);

    let load_logs = move |domain: String| {
        log_entries.set(Vec::new());
        log_error.set(None);
        let target = domain.clone();
        spawn_local(async move {
            let is_current = || {
                log_open.get().as_deref() == Some(target.as_str())
                    || log_preview.get().as_deref() == Some(target.as_str())
            };
            match Request::get(&format!("/api/ddns/records/{}/logs", target))
                .send()
                .await
            {
                Ok(resp) if resp.ok() => match resp.json::<Vec<DdnsLog>>().await {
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

    let toggle_logs = move |domain: String| {
        log_preview.set(None);
        log_open.set(Some(domain.clone()));
        load_logs(domain);
    };

    let close_logs = move |_| {
        log_open.set(None);
        log_entries.set(Vec::new());
        log_error.set(None);
    };

    let show_log_preview = move |domain: String| {
        if log_open.get().is_some() {
            return;
        }
        log_preview.set(Some(domain.clone()));
        load_logs(domain);
    };

    let hide_log_preview = move |domain: String| {
        if log_preview.get().as_deref() == Some(domain.as_str()) {
            log_preview.set(None);
        }
    };

    let clear_logs = move |domain: String| {
        spawn_local(async move {
            if let Ok(resp) = Request::delete(&format!("/api/ddns/records/{}/logs", domain))
                .send()
                .await
            {
                if resp.ok() {
                    log_entries.set(Vec::new());
                    log_error.set(None);
                }
            }
        });
    };

    // Poll records so background checks update the page without reloading;
    // refresh an open or previewed log view once its record finishes checking.
    let poll_ddns = move || {
        spawn_local(async move {
            if let Ok(resp) = Request::get("/api/ddns").send().await {
                if resp.ok() {
                    if let Ok(list) = resp.json::<Vec<DdnsView>>().await {
                        let finished: Vec<String> = data
                            .get_untracked()
                            .map(|prev| {
                                prev.iter()
                                    .filter(|d| d.status == "checking")
                                    .filter(|d| {
                                        list.iter()
                                            .any(|n| n.domain == d.domain && n.status != "checking")
                                    })
                                    .map(|d| d.domain.clone())
                                    .collect()
                            })
                            .unwrap_or_default();
                        data.set(Some(list));
                        for domain in finished {
                            if log_open.get_untracked().as_deref() == Some(domain.as_str())
                                || log_preview.get_untracked().as_deref() == Some(domain.as_str())
                            {
                                load_logs(domain);
                            }
                        }
                    }
                }
            }
        });
    };
    Effect::new(move |_| poll_ddns());
    if let Ok(interval) = set_interval_with_handle(poll_ddns, Duration::from_secs(2)) {
        on_cleanup(move || interval.clear());
    }

    Effect::new(move |_| {
        spawn_local(async move {
            if let Ok(resp) = Request::get("/api/ddns/probes").send().await {
                if resp.ok() {
                    if let Ok(list) = resp.json::<Vec<String>>().await {
                        probe_text.set(list.join("\n"));
                    }
                }
            }
        });
    });

    let check_record = move |domain: String| {
        spawn_local(async move {
            if let Ok(resp) = Request::post(&format!("/api/ddns/records/{}/check", domain))
                .send()
                .await
            {
                if resp.ok() {
                    if let Ok(list) = resp.json::<Vec<DdnsView>>().await {
                        data.set(Some(list));
                    }
                }
            }
        });
    };

    let toggle_record = move |domain: String, enabled: bool| {
        let payload = UpdateRecord {
            enabled: Some(!enabled),
        };
        spawn_local(async move {
            let req = match Request::post(&format!("/api/ddns/records/{}", domain)).json(&payload) {
                Ok(req) => req,
                Err(_) => return,
            };
            if let Ok(resp) = req.send().await {
                if resp.ok() {
                    if let Ok(list) = resp.json::<Vec<DdnsView>>().await {
                        data.set(Some(list));
                    }
                }
            }
        });
    };

    let delete_record = move |domain: String| {
        let log_domain = domain.clone();
        spawn_local(async move {
            if let Ok(resp) = Request::delete(&format!("/api/ddns/records/{}", domain))
                .send()
                .await
            {
                if resp.ok() {
                    if log_open.get().as_deref() == Some(log_domain.as_str()) {
                        log_open.set(None);
                        log_entries.set(Vec::new());
                        log_error.set(None);
                    }
                    if log_preview.get().as_deref() == Some(log_domain.as_str()) {
                        log_preview.set(None);
                    }
                    if let Ok(list) = resp.json::<Vec<DdnsView>>().await {
                        data.set(Some(list));
                    }
                }
            }
        });
    };

    view! {
        <div class="card">
            <h2 class="card-title">{move || i18n.t("ddns_probes_title")}</h2>
            <div class="cert-hint ddns-hint">{move || i18n.t("ddns_probes_hint")}</div>
            <form
                class="ddns-form ddns-probes-form"
                on:submit=move |ev| {
                    ev.prevent_default();
                    let probes: Vec<String> = probe_text
                        .get()
                        .lines()
                        .map(|line| line.trim().to_string())
                        .filter(|line| !line.is_empty())
                        .collect();
                    let payload = UpdateProbes { probes };
                    probe_msg.set(None);
                    spawn_local(async move {
                        let req = match Request::post("/api/ddns/probes").json(&payload) {
                            Ok(req) => req,
                            Err(_) => {
                                probe_msg.set(Some(("ddns_request_failed", false)));
                                return;
                            }
                        };
                        let resp = match req.send().await {
                            Ok(resp) => resp,
                            Err(_) => {
                                probe_msg.set(Some(("ddns_request_failed", false)));
                                return;
                            }
                        };
                        if resp.ok() {
                            if let Ok(list) = resp.json::<Vec<String>>().await {
                                probe_text.set(list.join("\n"));
                            }
                            probe_msg.set(Some(("settings_saved", true)));
                        } else {
                            let key = match resp.json::<ApiError>().await {
                                Ok(err) => error_key(&err.error),
                                Err(_) => "ddns_request_failed",
                            };
                            probe_msg.set(Some((key, false)));
                        }
                    });
                }
            >
                <textarea
                    class="form-input ddns-probes-input"
                    rows="3"
                    placeholder="https://api.ipify.org"
                    prop:value=move || probe_text.get()
                    on:input=move |ev| {
                        probe_text.set(event_target_value(&ev));
                        probe_msg.set(None);
                    }
                />
                <button class="btn-primary" type="submit">
                    {move || i18n.t("ddns_probes_save_btn")}
                </button>
            </form>
            {move || match probe_msg.get() {
                Some((key, true)) => view! { <div class="form-success">{i18n.t(key)}</div> }.into_any(),
                Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                None => view! {}.into_any(),
            }}
        </div>

        <div class="card">
            <h2 class="card-title">{move || i18n.t("ddns_records")}</h2>
            <div class="cert-hint ddns-hint">{move || i18n.t("ddns_hint")}</div>
            <form
                class="ddns-form"
                on:submit=move |ev| {
                    ev.prevent_default();
                    let domain = new_domain.get().trim().to_string();
                    if domain.is_empty() {
                        add_msg.set(Some(("domain_invalid", false)));
                        return;
                    }
                    let payload = AddRecord {
                        domain,
                        proxied: new_proxied.get(),
                    };
                    add_msg.set(None);
                    spawn_local(async move {
                        let req = match Request::post("/api/ddns/records").json(&payload) {
                            Ok(req) => req,
                            Err(_) => {
                                add_msg.set(Some(("ddns_request_failed", false)));
                                return;
                            }
                        };
                        let resp = match req.send().await {
                            Ok(resp) => resp,
                            Err(_) => {
                                add_msg.set(Some(("ddns_request_failed", false)));
                                return;
                            }
                        };
                        if resp.ok() {
                            if let Ok(list) = resp.json::<Vec<DdnsView>>().await {
                                data.set(Some(list));
                            }
                            new_domain.set(String::new());
                            new_proxied.set(false);
                        } else {
                            let key = match resp.json::<ApiError>().await {
                                Ok(err) => error_key(&err.error),
                                Err(_) => "ddns_request_failed",
                            };
                            add_msg.set(Some((key, false)));
                        }
                    });
                }
            >
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("domain_label")}</label>
                    <input
                        class="form-input"
                        placeholder=move || i18n.t("ddns_domain_placeholder")
                        prop:value=move || new_domain.get()
                        on:input=move |ev| {
                            new_domain.set(event_target_value(&ev));
                            add_msg.set(None);
                        }
                    />
                </div>
                <label class="form-checkbox">
                    <input
                        type="checkbox"
                        prop:checked=move || new_proxied.get()
                        on:change=move |ev| {
                            new_proxied.set(event_target_checked(&ev));
                            add_msg.set(None);
                        }
                    />
                    <span>{move || i18n.t("ddns_proxied_label")}</span>
                </label>
                <button class="btn-primary" type="submit">
                    {move || i18n.t("ddns_add_btn")}
                </button>
            </form>
            {move || match add_msg.get() {
                Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                _ => view! {}.into_any(),
            }}
            {move || match data.get() {
                None => view! { <div class="empty-state">{move || i18n.t("loading")}</div> }.into_any(),
                Some(list) => {
                    if list.is_empty() {
                        view! { <div class="empty-state">{move || i18n.t("no_ddns_records")}</div> }.into_any()
                    } else {
                        view! {
                            <div class="cert-list">
                                {list.into_iter().map(|d| {
                                    let domain_name = d.domain.clone();
                                    let check_handler = {
                                        let check_record = check_record;
                                        let name = domain_name.clone();
                                        move |_| check_record(name.clone())
                                    };
                                    let toggle_handler = {
                                        let toggle_record = toggle_record;
                                        let name = domain_name.clone();
                                        let enabled = d.enabled;
                                        move |_| toggle_record(name.clone(), enabled)
                                    };
                                    let delete_handler = {
                                        let name = domain_name.clone();
                                        move |_| confirm_delete_record.set(Some(name.clone()))
                                    };
                                    let log_toggle_domain = domain_name.clone();
                                    let toggle_log_handler = move |_| toggle_logs(log_toggle_domain.clone());
                                    let preview_enter_domain = domain_name.clone();
                                    let preview_enter_handler = move |_| show_log_preview(preview_enter_domain.clone());
                                    let preview_leave_domain = domain_name.clone();
                                    let preview_leave_handler = move |_| hide_log_preview(preview_leave_domain.clone());
                                    let preview_check_domain = domain_name.clone();
                                    let log_preview_check = move || {
                                        log_preview.get().as_deref() == Some(preview_check_domain.as_str())
                                    };
                                    let status_text_key = status_key(&d.status);
                                    let badge_class = status_class(&d.status);
                                    let proxied_badge = if d.proxied {
                                        view! {
                                            <span class="proxy-badge tls">{move || i18n.t("ddns_proxied_badge")}</span>
                                        }.into_any()
                                    } else {
                                        view! {}.into_any()
                                    };
                                    let public_ip = d.public_ip.clone().unwrap_or_else(|| "-".to_string());
                                    let record_ip = d.record_ip.clone().unwrap_or_else(|| "-".to_string());
                                    let last_synced = d.last_synced.clone().unwrap_or_else(|| "-".to_string());
                                    let check_disabled = d.status == "checking" || !d.enabled;
                                    let toggle_text_key = if d.enabled { "ddns_disable_btn" } else { "ddns_enable_btn" };
                                    let error_view = match d.error.clone() {
                                        Some(err) => view! { <div class="cert-error">{err}</div> }.into_any(),
                                        None => view! {}.into_any(),
                                    };
                                    view! {
                                        <div class="cert-item">
                                            <div class="cert-item-row">
                                                <span class="cert-domain">{domain_name}</span>
                                                <span class=badge_class>{move || i18n.t(status_text_key)}</span>
                                                {proxied_badge}
                                                <span class="cert-meta">
                                                    {move || format!(
                                                        "{}: {} · {}: {} · {}: {}",
                                                        i18n.t("ddns_public_ip"), public_ip,
                                                        i18n.t("ddns_record_ip"), record_ip,
                                                        i18n.t("ddns_last_synced"), last_synced,
                                                    )}
                                                </span>
                                                <div class="cert-actions">
                                                    <div class="log-btn-wrap" on:mouseenter=preview_enter_handler on:mouseleave=preview_leave_handler>
                                                        <button class="btn-secondary" on:click=toggle_log_handler>
                                                            {move || i18n.t("logs_btn")}
                                                        </button>
                                                        {move || if log_preview_check() {
                                                            view! {
                                                                <div class="log-preview">
                                                                    <div class="log-preview-title">{move || i18n.t("ddns_logs_title")}</div>
                                                                    {move || match log_error.get() {
                                                                        Some(key) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                                                                        None => view! {}.into_any(),
                                                                    }}
                                                                    {move || {
                                                                        let entries = log_entries.get();
                                                                        if entries.is_empty() {
                                                                            view! { <div class="rule-empty">{move || i18n.t("no_ddns_logs")}</div> }.into_any()
                                                                        } else {
                                                                            view! {
                                                                                <div class="log-list log-preview-list">
                                                                                    {entries.into_iter().take(5).map(|l| {
                                                                                        let row_class = match l.level.as_str() {
                                                                                            "warn" => "acme-log-row acme-log-warn",
                                                                                            "error" => "acme-log-row acme-log-error",
                                                                                            _ => "acme-log-row",
                                                                                        };
                                                                                        view! {
                                                                                            <div class=row_class>
                                                                                                <span class="log-time">{l.time}</span>
                                                                                                <span class="acme-log-message">{l.message}</span>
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
                                                    <button
                                                        class="btn-secondary"
                                                        prop:disabled=move || check_disabled
                                                        on:click=check_handler
                                                    >
                                                        {move || i18n.t("ddns_check_btn")}
                                                    </button>
                                                    <button class="btn-secondary" on:click=toggle_handler>
                                                        {move || i18n.t(toggle_text_key)}
                                                    </button>
                                                    <button class="btn-delete" on:click=delete_handler>
                                                        "✕"
                                                    </button>
                                                </div>
                                            </div>
                                            {error_view}
                                        </div>
                                    }
                                }).collect::<Vec<_>>()}
                            </div>
                        }.into_any()
                    }
                }
            }}
        </div>

        {move || {
            let Some(domain_name) = log_open.get() else {
                return view! {}.into_any();
            };
            let refresh_domain = domain_name.clone();
            let refresh_handler = move |_| load_logs(refresh_domain.clone());
            let clear_domain = domain_name.clone();
            let clear_handler = move |_| clear_logs(clear_domain.clone());
            view! {
                <div class="log-modal-overlay" on:click=close_logs.clone()>
                    <div class="log-modal" on:click=|ev| ev.stop_propagation()>
                        <div class="log-modal-header">
                            <div class="log-modal-title">
                                <span>{move || i18n.t("ddns_logs_title")}</span>
                                <span class="log-modal-target">{domain_name.clone()}</span>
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
                                view! { <div class="rule-empty">{move || i18n.t("no_ddns_logs")}</div> }.into_any()
                            } else {
                                view! {
                                    <div class="log-list log-modal-list">
                                        {entries.into_iter().map(|l| {
                                            let row_class = match l.level.as_str() {
                                                "warn" => "acme-log-row acme-log-warn",
                                                "error" => "acme-log-row acme-log-error",
                                                _ => "acme-log-row",
                                            };
                                            view! {
                                                <div class=row_class>
                                                    <span class="log-time">{l.time}</span>
                                                    <span class="acme-log-message">{l.message}</span>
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
            target=Arc::new(move || confirm_delete_record.get())
            on_confirm=Arc::new(move || {
                if let Some(domain) = confirm_delete_record.get_untracked() {
                    confirm_delete_record.set(None);
                    delete_record(domain);
                }
            })
            on_cancel=Arc::new(move || confirm_delete_record.set(None))
        />
    }
}
