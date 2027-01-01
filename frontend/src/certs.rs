use crate::confirm::ConfirmDeleteDialog;
use crate::i18n::I18n;
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos::wasm_bindgen::{JsCast, JsValue};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Serialize, Deserialize)]
struct CertsResponse {
    directory_url: String,
    has_eab_kid: bool,
    has_eab_hmac_key: bool,
    domains: Vec<DomainView>,
}

#[derive(Clone, Serialize, Deserialize)]
struct DomainView {
    domain: String,
    status: String,
    expires_at: Option<String>,
    error: Option<String>,
}

#[derive(Clone, Deserialize)]
struct AcmeLog {
    time: String,
    level: String,
    message: String,
}

#[derive(Deserialize)]
struct ApiError {
    error: String,
}

#[derive(Serialize)]
struct UpdateSettings {
    directory_url: String,
    eab_kid: Option<String>,
    eab_hmac_key: Option<String>,
}

#[derive(Serialize)]
struct AddDomain {
    domain: String,
}

#[derive(Clone, Deserialize)]
struct MtlsOverview {
    clients: Vec<MtlsClientView>,
}

#[derive(Clone, Deserialize)]
struct MtlsClientView {
    serial: String,
    name: String,
    created_at: String,
    expires_at: String,
    status: String,
    revoked: bool,
}

#[derive(Serialize)]
struct IssueClient {
    name: String,
    valid_days: i64,
}

#[derive(Serialize)]
struct P12Request {
    password: String,
}

/// Maps a backend error code to a translation key.
fn error_key(code: &str) -> &'static str {
    match code {
        "invalid_directory" => "invalid_directory",
        "invalid_eab" => "invalid_eab",
        "domain_invalid" => "domain_invalid",
        "domain_exists" => "domain_exists",
        "domain_not_found" => "domain_not_found",
        "already_issuing" => "already_issuing",
        _ => "cert_request_failed",
    }
}

fn status_key(status: &str) -> &'static str {
    match status {
        "issuing" => "cert_status_issuing",
        "valid" => "cert_status_valid",
        "expired" => "cert_status_expired",
        "error" => "cert_status_error",
        _ => "cert_status_unissued",
    }
}

fn status_class(status: &str) -> &'static str {
    match status {
        "issuing" => "cert-badge cert-issuing",
        "valid" => "cert-badge cert-valid",
        "expired" => "cert-badge cert-expired",
        "error" => "cert-badge cert-error",
        _ => "cert-badge",
    }
}

fn mtls_error_key(code: &str) -> &'static str {
    match code {
        "mtls_name_invalid" => "mtls_name_invalid",
        "mtls_valid_days_invalid" => "mtls_valid_days_invalid",
        "mtls_client_not_found" => "mtls_client_not_found",
        "mtls_already_revoked" => "mtls_already_revoked",
        "save_failed" => "save_failed",
        _ => "mtls_failed",
    }
}

fn mtls_status_key(status: &str) -> &'static str {
    match status {
        "valid" => "mtls_status_valid",
        "revoked" => "mtls_status_revoked",
        _ => "mtls_status_expired",
    }
}

fn mtls_status_class(status: &str) -> &'static str {
    match status {
        "valid" => "cert-badge cert-valid",
        "revoked" => "cert-badge cert-error",
        _ => "cert-badge cert-expired",
    }
}

fn save_p12_file(filename: &str, bytes: &[u8]) -> Result<(), JsValue> {
    let parts = js_sys::Array::new();
    parts.push(&js_sys::Uint8Array::from(bytes));
    let blob = web_sys::Blob::new_with_u8_array_sequence(parts.as_ref())?;
    let url = web_sys::Url::create_object_url_with_blob(&blob)?;
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("no window"))?;
    let document = window
        .document()
        .ok_or_else(|| JsValue::from_str("no document"))?;
    let anchor = document
        .create_element("a")?
        .dyn_into::<web_sys::HtmlAnchorElement>()?;
    anchor.set_attribute("href", &url)?;
    anchor.set_attribute("download", filename)?;
    let body = document.body();
    if let Some(body) = &body {
        body.append_child(&anchor)?;
    }
    anchor.click();
    if let Some(body) = body {
        let _ = body.remove_child(&anchor);
    }
    let revoke_url = url;
    set_timeout(
        move || {
            let _ = web_sys::Url::revoke_object_url(&revoke_url);
        },
        Duration::from_secs(5),
    );
    Ok(())
}

#[component]
pub fn CertsPage() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");

    let data = RwSignal::new(None::<CertsResponse>);
    let directory_url = RwSignal::new(String::new());
    let eab_kid = RwSignal::new(String::new());
    let eab_hmac_key = RwSignal::new(String::new());
    let new_domain = RwSignal::new(String::new());
    // (translation key, is_success)
    let settings_msg = RwSignal::new(None::<(&'static str, bool)>);
    let domain_msg = RwSignal::new(None::<(&'static str, bool)>);
    let issuing = RwSignal::new(None::<String>);

    // Per-domain issuance logs (hover preview + modal).
    let log_open = RwSignal::new(None::<String>);
    let log_preview = RwSignal::new(None::<String>);
    let log_entries = RwSignal::new(Vec::<AcmeLog>::new());
    let log_error = RwSignal::new(None::<&'static str>);
    let confirm_delete_domain = RwSignal::new(None::<String>);

    // mTLS client certificates.
    let mtls = RwSignal::new(None::<MtlsOverview>);
    let mtls_name = RwSignal::new(String::new());
    let mtls_valid_days = RwSignal::new(String::from("365"));
    let mtls_days_notice = RwSignal::new(false);
    let mtls_msg = RwSignal::new(None::<(&'static str, bool)>);
    let mtls_busy = RwSignal::new(false);
    let p12_password = RwSignal::new(String::new());
    let p12_busy = RwSignal::new(false);
    let confirm_revoke = RwSignal::new(None::<(String, String)>);

    // Load ACME settings and certificate domains on mount.
    Effect::new(move |_| {
        spawn_local(async move {
            if let Ok(resp) = Request::get("/api/certs").send().await {
                if let Ok(info) = resp.json::<CertsResponse>().await {
                    directory_url.set(info.directory_url.clone());
                    data.set(Some(info));
                }
            }
        });
    });
    Effect::new(move |_| {
        spawn_local(async move {
            if let Ok(resp) = Request::get("/api/mtls").send().await {
                if let Ok(info) = resp.json::<MtlsOverview>().await {
                    mtls.set(Some(info));
                }
            }
        });
    });

    let load_logs = move |domain: String| {
        log_entries.set(Vec::new());
        log_error.set(None);
        let target = domain.clone();
        spawn_local(async move {
            let is_current = || {
                log_open.get().as_deref() == Some(target.as_str())
                    || log_preview.get().as_deref() == Some(target.as_str())
            };
            match Request::get(&format!("/api/certs/domains/{}/logs", target))
                .send()
                .await
            {
                Ok(resp) if resp.ok() => match resp.json::<Vec<AcmeLog>>().await {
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
            if let Ok(resp) = Request::delete(&format!("/api/certs/domains/{}/logs", domain))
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

    // Poll certificate status so background issuance updates are visible without
    // reloading the page; refresh an open log view once its domain finishes.
    let poll_certs = move || {
        spawn_local(async move {
            if let Ok(resp) = Request::get("/api/certs").send().await {
                if resp.ok() {
                    if let Ok(info) = resp.json::<CertsResponse>().await {
                        let finished: Vec<String> = data
                            .get_untracked()
                            .map(|prev| {
                                prev.domains
                                    .iter()
                                    .filter(|d| d.status == "issuing")
                                    .filter(|d| {
                                        info.domains
                                            .iter()
                                            .any(|n| n.domain == d.domain && n.status != "issuing")
                                    })
                                    .map(|d| d.domain.clone())
                                    .collect()
                            })
                            .unwrap_or_default();
                        data.set(Some(info));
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
    Effect::new(move |_| poll_certs());
    if let Ok(interval) = set_interval_with_handle(poll_certs, Duration::from_secs(2)) {
        on_cleanup(move || interval.clear());
    }

    let issue_domain = {
        let data = data;
        let issuing = issuing;
        move |domain: String| {
            issuing.set(Some(domain.clone()));
            let log_domain = domain.clone();
            spawn_local(async move {
                if let Ok(resp) = Request::post(&format!("/api/certs/domains/{}/issue", domain))
                    .send()
                    .await
                {
                    if resp.ok() {
                        if let Ok(info) = resp.json::<CertsResponse>().await {
                            data.set(Some(info));
                        }
                    }
                }
                if log_open.get().as_deref() == Some(log_domain.as_str())
                    || log_preview.get().as_deref() == Some(log_domain.as_str())
                {
                    load_logs(log_domain);
                }
                issuing.set(None);
            });
        }
    };

    let delete_domain = {
        let data = data;
        move |domain: String| {
            let log_domain = domain.clone();
            spawn_local(async move {
                if let Ok(resp) = Request::delete(&format!("/api/certs/domains/{}", domain))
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
                        if let Ok(info) = resp.json::<CertsResponse>().await {
                            data.set(Some(info));
                        }
                    }
                }
            });
        }
    };

    let issue_client = move |_| {
        let name = mtls_name.get_untracked().trim().to_string();
        if name.is_empty() {
            mtls_msg.set(Some(("mtls_name_invalid", false)));
            return;
        }
        let valid_days = match mtls_valid_days.get_untracked().trim().parse::<i64>() {
            Ok(days) if days >= 1 => days.min(3650),
            _ => {
                mtls_msg.set(Some(("mtls_valid_days_invalid", false)));
                return;
            }
        };
        mtls_msg.set(None);
        mtls_busy.set(true);
        spawn_local(async move {
            let payload = IssueClient { name, valid_days };
            let req = match Request::post("/api/mtls/clients").json(&payload) {
                Ok(req) => req,
                Err(_) => {
                    mtls_busy.set(false);
                    mtls_msg.set(Some(("mtls_failed", false)));
                    return;
                }
            };
            match req.send().await {
                Ok(resp) if resp.ok() => {
                    if let Ok(info) = resp.json::<MtlsOverview>().await {
                        mtls.set(Some(info));
                    }
                    mtls_name.set(String::new());
                    mtls_valid_days.set(String::from("365"));
                    mtls_busy.set(false);
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => mtls_error_key(&err.error),
                        Err(_) => "mtls_failed",
                    };
                    mtls_busy.set(false);
                    mtls_msg.set(Some((key, false)));
                }
                Err(_) => {
                    mtls_busy.set(false);
                    mtls_msg.set(Some(("mtls_failed", false)));
                }
            }
        });
    };

    let revoke_client = move |serial: String| {
        mtls_msg.set(None);
        spawn_local(async move {
            match Request::post(&format!("/api/mtls/clients/{}/revoke", serial))
                .send()
                .await
            {
                Ok(resp) if resp.ok() => {
                    if let Ok(info) = resp.json::<MtlsOverview>().await {
                        mtls.set(Some(info));
                    }
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => mtls_error_key(&err.error),
                        Err(_) => "mtls_failed",
                    };
                    mtls_msg.set(Some((key, false)));
                }
                Err(_) => mtls_msg.set(Some(("mtls_failed", false))),
            }
        });
    };

    let download_p12 = move |serial: String| {
        if p12_busy.get_untracked() {
            return;
        }
        mtls_msg.set(None);
        let password = p12_password.get_untracked();
        p12_busy.set(true);
        spawn_local(async move {
            let req = match Request::post(&format!("/api/mtls/clients/{}/p12", serial))
                .json(&P12Request { password })
            {
                Ok(req) => req,
                Err(_) => {
                    p12_busy.set(false);
                    mtls_msg.set(Some(("mtls_failed", false)));
                    return;
                }
            };
            match req.send().await {
                Ok(resp) if resp.ok() => {
                    match resp.binary().await {
                        Ok(bytes) => {
                            let filename = format!("mtls-client-{}.p12", serial);
                            if save_p12_file(&filename, &bytes).is_err() {
                                mtls_msg.set(Some(("mtls_failed", false)));
                            }
                        }
                        Err(_) => mtls_msg.set(Some(("mtls_failed", false))),
                    }
                    p12_busy.set(false);
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => mtls_error_key(&err.error),
                        Err(_) => "mtls_failed",
                    };
                    p12_busy.set(false);
                    mtls_msg.set(Some((key, false)));
                }
                Err(_) => {
                    p12_busy.set(false);
                    mtls_msg.set(Some(("mtls_failed", false)));
                }
            }
        });
    };

    view! {
        <div class="card">
            <h2 class="card-title">{move || i18n.t("acme_settings")}</h2>
            <form
                class="cert-form"
                on:submit=move |ev| {
                    ev.prevent_default();
                    let kid = eab_kid.get().trim().to_string();
                    let eab_key = eab_hmac_key.get().trim().to_string();
                    let payload = UpdateSettings {
                        directory_url: directory_url.get().trim().to_string(),
                        eab_kid: if kid.is_empty() { None } else { Some(kid) },
                        eab_hmac_key: if eab_key.is_empty() { None } else { Some(eab_key) },
                    };
                    settings_msg.set(None);
                    spawn_local(async move {
                        let req = match Request::post("/api/certs/settings").json(&payload) {
                            Ok(req) => req,
                            Err(_) => {
                                settings_msg.set(Some(("cert_request_failed", false)));
                                return;
                            }
                        };
                        let resp = match req.send().await {
                            Ok(resp) => resp,
                            Err(_) => {
                                settings_msg.set(Some(("cert_request_failed", false)));
                                return;
                            }
                        };
                        if resp.ok() {
                            if let Ok(info) = resp.json::<CertsResponse>().await {
                                directory_url.set(info.directory_url.clone());
                                eab_kid.set(String::new());
                                eab_hmac_key.set(String::new());
                                data.set(Some(info));
                            }
                            settings_msg.set(Some(("settings_saved", true)));
                        } else {
                            let key = match resp.json::<ApiError>().await {
                                Ok(err) => error_key(&err.error),
                                Err(_) => "cert_request_failed",
                            };
                            settings_msg.set(Some((key, false)));
                        }
                    });
                }
            >
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("acme_directory_url")}</label>
                    <input
                        class="form-input"
                        placeholder=move || i18n.t("acme_directory_placeholder")
                        prop:value=move || directory_url.get()
                        on:input=move |ev| {
                            directory_url.set(event_target_value(&ev));
                            settings_msg.set(None);
                        }
                    />
                </div>
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("acme_eab_kid")}</label>
                    <input
                        class="form-input"
                        placeholder=move || {
                            if data.get().map(|d| d.has_eab_kid).unwrap_or(false) {
                                i18n.t("secret_configured_placeholder")
                            } else {
                                i18n.t("acme_eab_kid_placeholder")
                            }
                        }
                        prop:value=move || eab_kid.get()
                        on:input=move |ev| {
                            eab_kid.set(event_target_value(&ev));
                            settings_msg.set(None);
                        }
                    />
                </div>
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("acme_eab_hmac")}</label>
                    <input
                        class="form-input"
                        placeholder=move || {
                            if data.get().map(|d| d.has_eab_hmac_key).unwrap_or(false) {
                                i18n.t("secret_configured_placeholder")
                            } else {
                                i18n.t("acme_eab_hmac_placeholder")
                            }
                        }
                        prop:value=move || eab_hmac_key.get()
                        on:input=move |ev| {
                            eab_hmac_key.set(event_target_value(&ev));
                            settings_msg.set(None);
                        }
                    />
                </div>
                {move || match settings_msg.get() {
                    Some((key, true)) => view! { <div class="form-success">{i18n.t(key)}</div> }.into_any(),
                    Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                    None => view! {}.into_any(),
                }}
                <div>
                    <button class="btn-primary" type="submit">
                        {move || i18n.t("save_btn")}
                    </button>
                </div>
            </form>
        </div>

        <div class="card" style="margin-top: 20px;">
            <h2 class="card-title">{move || i18n.t("cert_domains")}</h2>
            <form
                class="cert-domain-form"
                on:submit=move |ev| {
                    ev.prevent_default();
                    let domain = new_domain.get().trim().to_string();
                    if domain.is_empty() {
                        return;
                    }
                    let payload = AddDomain { domain };
                    domain_msg.set(None);
                    spawn_local(async move {
                        let req = match Request::post("/api/certs/domains").json(&payload) {
                            Ok(req) => req,
                            Err(_) => {
                                domain_msg.set(Some(("cert_request_failed", false)));
                                return;
                            }
                        };
                        let resp = match req.send().await {
                            Ok(resp) => resp,
                            Err(_) => {
                                domain_msg.set(Some(("cert_request_failed", false)));
                                return;
                            }
                        };
                        if resp.ok() {
                            if let Ok(info) = resp.json::<CertsResponse>().await {
                                data.set(Some(info));
                            }
                            new_domain.set(String::new());
                        } else {
                            let key = match resp.json::<ApiError>().await {
                                Ok(err) => error_key(&err.error),
                                Err(_) => "cert_request_failed",
                            };
                            domain_msg.set(Some((key, false)));
                        }
                    });
                }
            >
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("domain_label")}</label>
                    <input
                        class="form-input"
                        placeholder=move || i18n.t("cert_domain_placeholder")
                        prop:value=move || new_domain.get()
                        on:input=move |ev| {
                            new_domain.set(event_target_value(&ev));
                            domain_msg.set(None);
                        }
                    />
                </div>
                <button class="btn-primary" type="submit">
                    {move || i18n.t("add_domain_btn")}
                </button>
            </form>
            {move || match domain_msg.get() {
                Some((key, true)) => view! { <div class="form-success">{i18n.t(key)}</div> }.into_any(),
                Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                None => view! {}.into_any(),
            }}
            {move || match data.get() {
                None => view! { <div class="empty-state">{move || i18n.t("loading")}</div> }.into_any(),
                Some(info) => {
                    if info.domains.is_empty() {
                        view! { <div class="empty-state">{move || i18n.t("no_cert_domains")}</div> }.into_any()
                    } else {
                        view! {
                            <div class="cert-list">
                                {info.domains.into_iter().map(|d| {
                                    let domain_name = d.domain.clone();
                                    let issue_handler = {
                                        let issue_domain = issue_domain;
                                        let name = domain_name.clone();
                                        move |_| issue_domain(name.clone())
                                    };
                                    let delete_handler = {
                                        let name = domain_name.clone();
                                        move |_| confirm_delete_domain.set(Some(name.clone()))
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
                                    let busy_name_disabled = domain_name.clone();
                                    let disabled = move || {
                                        issuing.get().as_deref() == Some(busy_name_disabled.as_str())
                                    };
                                    let busy_name_text = domain_name.clone();
                                    let backend_issuing = d.status == "issuing";
                                    let button_text = move || {
                                        let busy = issuing.get().as_deref() == Some(busy_name_text.as_str());
                                        if busy || backend_issuing {
                                            i18n.t("issuing_cert")
                                        } else {
                                            i18n.t("issue_cert")
                                        }
                                    };
                                    let status_text_key = status_key(&d.status);
                                    let badge_class = status_class(&d.status);
                                    let expires = d.expires_at.clone().unwrap_or_else(|| "-".to_string());
                                    let error_view = match d.error.clone() {
                                        Some(err) => view! { <div class="cert-error">{err}</div> }.into_any(),
                                        None => view! {}.into_any(),
                                    };
                                    view! {
                                        <div class="cert-item">
                                            <div class="cert-item-row">
                                                <span class="cert-domain">{domain_name}</span>
                                                <span class=badge_class>{move || i18n.t(status_text_key)}</span>
                                                <span class="cert-meta">
                                                    {move || format!("{}: {}", i18n.t("cert_expires_at"), expires.clone())}
                                                </span>
                                                <div class="cert-actions">
                                                    <div class="log-btn-wrap" on:mouseenter=preview_enter_handler on:mouseleave=preview_leave_handler>
                                                        <button class="btn-secondary" on:click=toggle_log_handler>
                                                            {move || i18n.t("logs_btn")}
                                                        </button>
                                                        {move || if log_preview_check() {
                                                            view! {
                                                                <div class="log-preview">
                                                                    <div class="log-preview-title">{move || i18n.t("cert_logs_title")}</div>
                                                                    {move || match log_error.get() {
                                                                        Some(key) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                                                                        None => view! {}.into_any(),
                                                                    }}
                                                                    {move || {
                                                                        let entries = log_entries.get();
                                                                        if entries.is_empty() {
                                                                            view! { <div class="rule-empty">{move || i18n.t("no_cert_logs")}</div> }.into_any()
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
                                                        class="btn-primary"
                                                        prop:disabled=move || backend_issuing || disabled()
                                                        on:click=issue_handler
                                                    >
                                                        {move || button_text()}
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

        <div class="card" style="margin-top: 20px;">
            <h2 class="card-title">{move || i18n.t("mtls_clients_title")}</h2>
            <div class="mtls-hint">
                <a class="btn-secondary mtls-link" href="/api/mtls/ca">
                    {move || i18n.t("mtls_ca_download")}
                </a>
            </div>
            <div class="mtls-hint">
                <span>{move || i18n.t("mtls_hint")}</span>
            </div>
            <form
                class="cert-domain-form"
                on:submit=move |ev| {
                    ev.prevent_default();
                    issue_client(());
                }
            >
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("mtls_client_name_label")}</label>
                    <input
                        class="form-input"
                        placeholder=move || i18n.t("mtls_client_name_placeholder")
                        prop:value=move || mtls_name.get()
                        on:input=move |ev| {
                            mtls_name.set(event_target_value(&ev));
                            mtls_msg.set(None);
                        }
                    />
                </div>
                <div class="form-group days">
                    <label class="form-label">{move || i18n.t("mtls_valid_days_label")}</label>
                    <input
                        class="form-input"
                        type="number"
                        min="1"
                        max="3650"
                        prop:value=move || mtls_valid_days.get()
                        on:input=move |ev| {
                            let value = event_target_value(&ev);
                            // Typing past the maximum is corrected to 3650 right away.
                            let too_large =
                                matches!(value.trim().parse::<i64>(), Ok(days) if days > 3650);
                            if too_large {
                                mtls_valid_days.set(String::from("3650"));
                                mtls_days_notice.set(true);
                            } else {
                                mtls_valid_days.set(value);
                            }
                            mtls_msg.set(None);
                        }
                    />
                </div>
                <button class="btn-primary" type="submit" prop:disabled=move || mtls_busy.get()>
                    {move || i18n.t("mtls_issue_btn")}
                </button>
            </form>
            <div class="cert-domain-form">
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("mtls_p12_password_label")}</label>
                    <input
                        class="form-input"
                        type="password"
                        placeholder=move || i18n.t("mtls_p12_password_placeholder")
                        prop:value=move || p12_password.get()
                        on:input=move |ev| p12_password.set(event_target_value(&ev))
                    />
                </div>
            </div>
            {move || match mtls_msg.get() {
                Some((key, true)) => view! { <div class="form-success">{i18n.t(key)}</div> }.into_any(),
                Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                None => view! {}.into_any(),
            }}
            {move || match mtls.get() {
                None => view! { <div class="empty-state">{move || i18n.t("loading")}</div> }.into_any(),
                Some(info) => {
                    if info.clients.is_empty() {
                        view! { <div class="empty-state">{move || i18n.t("mtls_no_clients")}</div> }.into_any()
                    } else {
                        view! {
                            <div class="cert-list">
                                {info.clients.into_iter().map(|c| {
                                    let serial = c.serial.clone();
                                    let revoke_name = c.name.clone();
                                    let revoke_serial = serial.clone();
                                    let revoke_handler = move |_| {
                                        confirm_revoke.set(Some((
                                            revoke_name.clone(),
                                            revoke_serial.clone(),
                                        )))
                                    };
                                    let cert_url = format!("/api/mtls/clients/{}/cert", serial);
                                    let key_url = format!("/api/mtls/clients/{}/key", serial);
                                    let p12_serial = serial.clone();
                                    let p12_handler = move |_| download_p12(p12_serial.clone());
                                    let serial_text = serial;
                                    let name_text = c.name.clone();
                                    let status_text_key = mtls_status_key(&c.status);
                                    let badge_class = mtls_status_class(&c.status);
                                    let revoked = c.revoked;
                                    let expires = c.expires_at.clone();
                                    let created = c.created_at.clone();
                                    view! {
                                        <div class="cert-item">
                                            <div class="cert-item-row">
                                                <span class="cert-domain">{name_text}</span>
                                                <span class=badge_class>{move || i18n.t(status_text_key)}</span>
                                                <span class="cert-meta">
                                                    {move || format!("{}: {}", i18n.t("mtls_serial_label"), serial_text.clone())}
                                                </span>
                                                <span class="cert-meta">
                                                    {move || format!("{}: {}", i18n.t("mtls_expires_at"), expires.clone())}
                                                </span>
                                                <span class="cert-meta">
                                                    {move || format!("{}: {}", i18n.t("mtls_created_at"), created.clone())}
                                                </span>
                                                <div class="cert-actions">
                                                    <a class="btn-secondary cert-link" href=cert_url>
                                                        {move || i18n.t("mtls_download_cert")}
                                                    </a>
                                                    <a class="btn-secondary cert-link" href=key_url>
                                                        {move || i18n.t("mtls_download_key")}
                                                    </a>
                                                    <button
                                                        class="btn-secondary"
                                                        type="button"
                                                        prop:disabled=move || p12_busy.get()
                                                        on:click=p12_handler
                                                    >
                                                        {move || i18n.t("mtls_download_p12")}
                                                    </button>
                                                    <button
                                                        class="btn-delete"
                                                        prop:disabled=move || revoked
                                                        on:click=revoke_handler
                                                    >
                                                        {move || if revoked { i18n.t("mtls_revoked_btn") } else { i18n.t("mtls_revoke_btn") }}
                                                    </button>
                                                </div>
                                            </div>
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
                                <span>{move || i18n.t("cert_logs_title")}</span>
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
                                view! { <div class="rule-empty">{move || i18n.t("no_cert_logs")}</div> }.into_any()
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

        {move || {
            let Some((name, serial)) = confirm_revoke.get() else {
                return view! {}.into_any();
            };
            let target = format!("{} · {}", name, serial);
            let confirm_serial = serial.clone();
            view! {
                <div class="log-modal-overlay" on:click=move |_| confirm_revoke.set(None)>
                    <div class="confirm-modal" on:click=|ev| ev.stop_propagation()>
                        <div class="confirm-title">{move || i18n.t("mtls_revoke_confirm_title")}</div>
                        <div class="confirm-message">{move || i18n.t("mtls_revoke_confirm_message")}</div>
                        <div class="confirm-target">{target}</div>
                        <div class="confirm-actions">
                            <button class="btn-secondary" on:click=move |_| confirm_revoke.set(None)>
                                {move || i18n.t("cancel_btn")}
                            </button>
                            <button
                                class="btn-delete"
                                on:click=move |_| {
                                    let serial = confirm_serial.clone();
                                    confirm_revoke.set(None);
                                    revoke_client(serial);
                                }
                            >
                                {move || i18n.t("mtls_revoke_confirm_btn")}
                            </button>
                        </div>
                    </div>
                </div>
            }.into_any()
        }}

        {move || {
            if !mtls_days_notice.get() {
                return view! {}.into_any();
            }
            view! {
                <div class="log-modal-overlay" on:click=move |_| mtls_days_notice.set(false)>
                    <div class="confirm-modal" on:click=|ev| ev.stop_propagation()>
                        <div class="confirm-title">{move || i18n.t("mtls_valid_days_label")}</div>
                        <div class="confirm-message">{move || i18n.t("mtls_valid_days_max")}</div>
                        <div class="confirm-actions">
                            <button class="btn-secondary" on:click=move |_| mtls_days_notice.set(false)>
                                {move || i18n.t("close_btn")}
                            </button>
                        </div>
                    </div>
                </div>
            }.into_any()
        }}

        <ConfirmDeleteDialog
            target=Arc::new(move || confirm_delete_domain.get())
            on_confirm=Arc::new(move || {
                if let Some(domain) = confirm_delete_domain.get_untracked() {
                    confirm_delete_domain.set(None);
                    delete_domain(domain);
                }
            })
            on_cancel=Arc::new(move || confirm_delete_domain.set(None))
        />
    }
}
