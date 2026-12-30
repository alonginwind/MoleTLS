use crate::confirm::ConfirmDeleteDialog;
use crate::i18n::I18n;
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Deserialize)]
struct DnsEntryView {
    domain: String,
    provider: String,
    has_cf_api_token: bool,
}

#[derive(Deserialize)]
struct ApiError {
    error: String,
}

#[derive(Serialize)]
struct AddEntry {
    domain: String,
    provider: String,
    cf_api_token: String,
}

#[derive(Serialize)]
struct UpdateEntry {
    cf_api_token: Option<String>,
}

/// Maps a backend error code to a translation key.
fn error_key(code: &str) -> &'static str {
    match code {
        "domain_invalid" => "domain_invalid",
        "domain_exists" => "domain_exists",
        "provider_invalid" => "dns_provider_invalid",
        "token_required" => "dns_token_required",
        "entry_not_found" => "dns_entry_not_found",
        "save_failed" => "save_failed",
        _ => "dns_request_failed",
    }
}

fn provider_label(code: &str) -> String {
    match code {
        "cloudflare" => "Cloudflare".to_string(),
        other => other.to_string(),
    }
}

#[component]
pub fn DnsPage() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");

    let data = RwSignal::new(None::<Vec<DnsEntryView>>);
    let new_domain = RwSignal::new(String::new());
    let new_provider = RwSignal::new("cloudflare".to_string());
    let new_token = RwSignal::new(String::new());
    // Add-form error: translation key.
    let add_msg = RwSignal::new(None::<&'static str>);

    // Inline token update for one entry at a time.
    let editing = RwSignal::new(None::<String>);
    let edit_token = RwSignal::new(String::new());
    // (translation key, is_success)
    let edit_msg = RwSignal::new(None::<(&'static str, bool)>);
    let confirm_delete_entry = RwSignal::new(None::<String>);

    // Load configured DNS providers on mount.
    Effect::new(move |_| {
        spawn_local(async move {
            if let Ok(resp) = Request::get("/api/dns").send().await {
                if let Ok(list) = resp.json::<Vec<DnsEntryView>>().await {
                    data.set(Some(list));
                }
            }
        });
    });

    let start_edit = move |domain: String| {
        if editing.get().as_deref() == Some(domain.as_str()) {
            editing.set(None);
        } else {
            editing.set(Some(domain));
        }
        edit_token.set(String::new());
        edit_msg.set(None);
    };

    let save_token = move |domain: String| {
        let token = edit_token.get().trim().to_string();
        let payload = UpdateEntry {
            cf_api_token: if token.is_empty() { None } else { Some(token) },
        };
        edit_msg.set(None);
        spawn_local(async move {
            let req = match Request::post(&format!("/api/dns/entries/{}", domain)).json(&payload) {
                Ok(req) => req,
                Err(_) => {
                    edit_msg.set(Some(("dns_request_failed", false)));
                    return;
                }
            };
            let resp = match req.send().await {
                Ok(resp) => resp,
                Err(_) => {
                    edit_msg.set(Some(("dns_request_failed", false)));
                    return;
                }
            };
            if resp.ok() {
                if let Ok(list) = resp.json::<Vec<DnsEntryView>>().await {
                    data.set(Some(list));
                }
                edit_token.set(String::new());
                edit_msg.set(Some(("settings_saved", true)));
            } else {
                let key = match resp.json::<ApiError>().await {
                    Ok(err) => error_key(&err.error),
                    Err(_) => "dns_request_failed",
                };
                edit_msg.set(Some((key, false)));
            }
        });
    };

    let delete_entry = move |domain: String| {
        let closing = editing.get_untracked().as_deref() == Some(domain.as_str());
        spawn_local(async move {
            if let Ok(resp) = Request::delete(&format!("/api/dns/entries/{}", domain))
                .send()
                .await
            {
                if resp.ok() {
                    if closing {
                        editing.set(None);
                        edit_token.set(String::new());
                        edit_msg.set(None);
                    }
                    if let Ok(list) = resp.json::<Vec<DnsEntryView>>().await {
                        data.set(Some(list));
                    }
                }
            }
        });
    };

    view! {
        <div class="card">
            <h2 class="card-title">{move || i18n.t("dns_settings")}</h2>
            <div class="cert-hint ddns-hint">{move || i18n.t("dns_hint")}</div>
            <form
                class="ddns-form"
                autocomplete="off"
                on:submit=move |ev| {
                    ev.prevent_default();
                    let domain = new_domain.get().trim().to_string();
                    let token = new_token.get().trim().to_string();
                    if domain.is_empty() {
                        add_msg.set(Some("domain_invalid"));
                        return;
                    }
                    if token.is_empty() {
                        add_msg.set(Some("dns_token_required"));
                        return;
                    }
                    let payload = AddEntry {
                        domain,
                        provider: new_provider.get(),
                        cf_api_token: token,
                    };
                    add_msg.set(None);
                    spawn_local(async move {
                        let req = match Request::post("/api/dns/entries").json(&payload) {
                            Ok(req) => req,
                            Err(_) => {
                                add_msg.set(Some("dns_request_failed"));
                                return;
                            }
                        };
                        let resp = match req.send().await {
                            Ok(resp) => resp,
                            Err(_) => {
                                add_msg.set(Some("dns_request_failed"));
                                return;
                            }
                        };
                        if resp.ok() {
                            if let Ok(list) = resp.json::<Vec<DnsEntryView>>().await {
                                data.set(Some(list));
                            }
                            new_domain.set(String::new());
                            new_token.set(String::new());
                        } else {
                            let key = match resp.json::<ApiError>().await {
                                Ok(err) => error_key(&err.error),
                                Err(_) => "dns_request_failed",
                            };
                            add_msg.set(Some(key));
                        }
                    });
                }
            >
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("domain_label")}</label>
                    <input
                        class="form-input"
                        autocomplete="off"
                        placeholder=move || i18n.t("dns_domain_placeholder")
                        prop:value=move || new_domain.get()
                        on:input=move |ev| {
                            new_domain.set(event_target_value(&ev));
                            add_msg.set(None);
                        }
                    />
                </div>
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("dns_provider_label")}</label>
                    <select
                        class="form-input"
                        prop:value=move || new_provider.get()
                        on:change=move |ev| {
                            new_provider.set(event_target_value(&ev));
                            add_msg.set(None);
                        }
                    >
                        <option value="cloudflare">"Cloudflare"</option>
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("cf_api_token")}</label>
                    <input
                        type="password"
                        class="form-input"
                        autocomplete="new-password"
                        placeholder=move || i18n.t("cf_api_token_placeholder")
                        prop:value=move || new_token.get()
                        on:input=move |ev| {
                            new_token.set(event_target_value(&ev));
                            add_msg.set(None);
                        }
                    />
                </div>
                <button class="btn-primary" type="submit">
                    {move || i18n.t("dns_add_btn")}
                </button>
            </form>
            {move || match add_msg.get() {
                Some(key) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                None => view! {}.into_any(),
            }}
            {move || match data.get() {
                None => view! { <div class="empty-state">{move || i18n.t("loading")}</div> }.into_any(),
                Some(list) => {
                    if list.is_empty() {
                        view! { <div class="empty-state">{move || i18n.t("no_dns_entries")}</div> }.into_any()
                    } else {
                        view! {
                            <div class="cert-list">
                                {list.into_iter().map(|entry| {
                                    let domain_name = entry.domain.clone();
                                    let provider = provider_label(&entry.provider);
                                    let edit_handler = {
                                        let start_edit = start_edit;
                                        let name = domain_name.clone();
                                        move |_| start_edit(name.clone())
                                    };
                                    let delete_handler = {
                                        let name = domain_name.clone();
                                        move |_| confirm_delete_entry.set(Some(name.clone()))
                                    };
                                    let save_handler = {
                                        let save_token = save_token;
                                        let name = domain_name.clone();
                                        move |_| save_token(name.clone())
                                    };
                                    let is_editing = {
                                        let name = domain_name.clone();
                                        move || editing.get().as_deref() == Some(name.as_str())
                                    };
                                    let token_badge = if entry.has_cf_api_token {
                                        view! {
                                            <span class="cert-badge cert-valid">{move || i18n.t("dns_token_configured")}</span>
                                        }.into_any()
                                    } else {
                                        view! {
                                            <span class="cert-badge cert-error">{move || i18n.t("dns_token_missing")}</span>
                                        }.into_any()
                                    };
                                    view! {
                                        <div class="cert-item">
                                            <div class="cert-item-row">
                                                <span class="cert-domain">{domain_name}</span>
                                                <span class="proxy-badge">{provider}</span>
                                                {token_badge}
                                                <span class="cert-meta"></span>
                                                <div class="cert-actions">
                                                    <button class="btn-secondary" on:click=edit_handler>
                                                        {move || i18n.t("dns_update_token_btn")}
                                                    </button>
                                                    <button class="btn-delete" on:click=delete_handler>"✕"</button>
                                                </div>
                                            </div>
                                            <div
                                                class="ddns-form"
                                                style:display=move || if is_editing() { "flex" } else { "none" }
                                            >
                                                <div class="form-group">
                                                    <label class="form-label">{move || i18n.t("cf_api_token")}</label>
                                                    <input
                                                        type="password"
                                                        class="form-input"
                                                        autocomplete="new-password"
                                                        placeholder=move || i18n.t("secret_configured_placeholder")
                                                        prop:value=move || edit_token.get()
                                                        on:input=move |ev| {
                                                            edit_token.set(event_target_value(&ev));
                                                            edit_msg.set(None);
                                                        }
                                                    />
                                                </div>
                                                <button class="btn-primary" type="button" on:click=save_handler>
                                                    {move || i18n.t("save_btn")}
                                                </button>
                                                {move || match edit_msg.get() {
                                                    Some((key, true)) => view! { <div class="form-success">{i18n.t(key)}</div> }.into_any(),
                                                    Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                                                    None => view! {}.into_any(),
                                                }}
                                            </div>
                                        </div>
                                    }
                                }).collect::<Vec<_>>()}
                            </div>
                        }.into_any()
                    }
                }
            }}

            <ConfirmDeleteDialog
                target=Arc::new(move || confirm_delete_entry.get())
                on_confirm=Arc::new(move || {
                    if let Some(domain) = confirm_delete_entry.get_untracked() {
                        confirm_delete_entry.set(None);
                        delete_entry(domain);
                    }
                })
                on_cancel=Arc::new(move || confirm_delete_entry.set(None))
            />
        </div>
    }
}
