use crate::i18n::I18n;
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};

#[derive(Clone, Deserialize)]
struct WhitelistOverview {
    token_set: bool,
    permanent_entries: Vec<WhitelistEntryView>,
    temporary_entries: Vec<WhitelistEntryView>,
    temporary_max_entries: usize,
}

#[derive(Clone, Deserialize)]
struct WhitelistEntryView {
    ip: String,
    added_at: String,
}

#[derive(Serialize)]
struct AddEntry {
    ip: String,
}

#[derive(Serialize)]
struct UpdateTemporary {
    max_entries: usize,
}

#[derive(Serialize)]
struct UpdateToken {
    token: String,
}

#[derive(Deserialize)]
struct ApiError {
    error: String,
}

fn whitelist_error_key(code: &str) -> &'static str {
    match code {
        "whitelist_max_entries_invalid" => "whitelist_max_entries_invalid",
        "whitelist_ip_invalid" => "whitelist_ip_invalid",
        "whitelist_entry_not_found" => "whitelist_entry_not_found",
        "whitelist_token_invalid" => "whitelist_token_invalid",
        "save_failed" => "save_failed",
        _ => "whitelist_failed",
    }
}

fn add_entry(
    kind: &'static str,
    ip: String,
    overview: RwSignal<Option<WhitelistOverview>>,
    msg: RwSignal<Option<(&'static str, bool)>>,
    input: RwSignal<String>,
) {
    msg.set(None);
    spawn_local(async move {
        let req = match Request::post(&format!("/api/ip-whitelist/{}/entries", kind))
            .json(&AddEntry { ip })
        {
            Ok(req) => req,
            Err(_) => {
                msg.set(Some(("whitelist_failed", false)));
                return;
            }
        };
        match req.send().await {
            Ok(resp) if resp.ok() => {
                if let Ok(info) = resp.json::<WhitelistOverview>().await {
                    overview.set(Some(info));
                    input.set(String::new());
                }
            }
            Ok(resp) => {
                let key = match resp.json::<ApiError>().await {
                    Ok(err) => whitelist_error_key(&err.error),
                    Err(_) => "whitelist_failed",
                };
                msg.set(Some((key, false)));
            }
            Err(_) => msg.set(Some(("whitelist_failed", false))),
        }
    });
}

fn delete_entry(
    kind: &'static str,
    ip: String,
    overview: RwSignal<Option<WhitelistOverview>>,
    msg: RwSignal<Option<(&'static str, bool)>>,
) {
    msg.set(None);
    spawn_local(async move {
        match Request::delete(&format!("/api/ip-whitelist/{}/entries/{}", kind, ip))
            .send()
            .await
        {
            Ok(resp) if resp.ok() => {
                if let Ok(info) = resp.json::<WhitelistOverview>().await {
                    overview.set(Some(info));
                }
            }
            Ok(resp) => {
                let key = match resp.json::<ApiError>().await {
                    Ok(err) => whitelist_error_key(&err.error),
                    Err(_) => "whitelist_failed",
                };
                msg.set(Some((key, false)));
            }
            Err(_) => msg.set(Some(("whitelist_failed", false))),
        }
    });
}

#[component]
pub fn WhitelistPage() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");

    let overview = RwSignal::new(None::<WhitelistOverview>);
    let permanent_ip = RwSignal::new(String::new());
    let temporary_ip = RwSignal::new(String::new());
    let temporary_max = RwSignal::new(String::from("100"));
    let max_entries_notice = RwSignal::new(false);
    let token_input = RwSignal::new(String::new());
    let permanent_msg = RwSignal::new(None::<(&'static str, bool)>);
    let temporary_msg = RwSignal::new(None::<(&'static str, bool)>);
    let token_msg = RwSignal::new(None::<(&'static str, bool)>);

    Effect::new(move |_| {
        spawn_local(async move {
            if let Ok(resp) = Request::get("/api/ip-whitelist").send().await {
                if let Ok(info) = resp.json::<WhitelistOverview>().await {
                    temporary_max.set(info.temporary_max_entries.to_string());
                    overview.set(Some(info));
                }
            }
        });
    });

    let add_permanent = move |ev: web_sys::SubmitEvent| {
        ev.prevent_default();
        let ip = permanent_ip.get_untracked().trim().to_string();
        if ip.is_empty() {
            permanent_msg.set(Some(("whitelist_ip_invalid", false)));
            return;
        }
        add_entry("permanent", ip, overview, permanent_msg, permanent_ip);
    };

    let add_temporary = move |ev: web_sys::SubmitEvent| {
        ev.prevent_default();
        let ip = temporary_ip.get_untracked().trim().to_string();
        if ip.is_empty() {
            temporary_msg.set(Some(("whitelist_ip_invalid", false)));
            return;
        }
        add_entry("temporary", ip, overview, temporary_msg, temporary_ip);
    };

    let save_temporary_max = move |ev: web_sys::SubmitEvent| {
        ev.prevent_default();
        temporary_msg.set(None);
        let limit = match temporary_max.get_untracked().trim().parse::<usize>() {
            Ok(value) if (1..=100_000).contains(&value) => value,
            _ => {
                temporary_msg.set(Some(("whitelist_max_entries_invalid", false)));
                return;
            }
        };
        spawn_local(async move {
            let req = match Request::post("/api/ip-whitelist/temporary")
                .json(&UpdateTemporary { max_entries: limit })
            {
                Ok(req) => req,
                Err(_) => {
                    temporary_msg.set(Some(("whitelist_failed", false)));
                    return;
                }
            };
            match req.send().await {
                Ok(resp) if resp.ok() => {
                    if let Ok(info) = resp.json::<WhitelistOverview>().await {
                        temporary_max.set(info.temporary_max_entries.to_string());
                        overview.set(Some(info));
                    }
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => whitelist_error_key(&err.error),
                        Err(_) => "whitelist_failed",
                    };
                    temporary_msg.set(Some((key, false)));
                }
                Err(_) => temporary_msg.set(Some(("whitelist_failed", false))),
            }
        });
    };

    let save_token = move |ev: web_sys::SubmitEvent| {
        ev.prevent_default();
        token_msg.set(None);
        let token = token_input.get_untracked().trim().to_string();
        if token.len() > 64
            || !token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            token_msg.set(Some(("whitelist_token_invalid", false)));
            return;
        }
        spawn_local(async move {
            let req = match Request::post("/api/ip-whitelist/token").json(&UpdateToken { token }) {
                Ok(req) => req,
                Err(_) => {
                    token_msg.set(Some(("whitelist_failed", false)));
                    return;
                }
            };
            match req.send().await {
                Ok(resp) if resp.ok() => {
                    if let Ok(info) = resp.json::<WhitelistOverview>().await {
                        token_input.set(String::new());
                        overview.set(Some(info));
                    }
                    token_msg.set(Some(("whitelist_token_saved", true)));
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => whitelist_error_key(&err.error),
                        Err(_) => "whitelist_failed",
                    };
                    token_msg.set(Some((key, false)));
                }
                Err(_) => token_msg.set(Some(("whitelist_failed", false))),
            }
        });
    };

    view! {
        <div class="card">
            <h2 class="card-title">{move || i18n.t("whitelist_title")}</h2>
            <div class="mtls-hint">
                <span>{move || i18n.t("whitelist_hint")}</span>
            </div>

            <div class="whitelist-section">
                <h3 class="whitelist-section-title">{move || i18n.t("whitelist_token_label")}</h3>
                <div class="mtls-hint">
                    <span>{move || i18n.t("whitelist_token_hint")}</span>
                </div>
                <form class="cert-domain-form" on:submit=save_token>
                    <div class="form-group">
                        <label class="form-label">{move || i18n.t("whitelist_token_label")}</label>
                        <input
                            class="form-input"
                            placeholder=move || {
                                if overview.get().map(|o| o.token_set).unwrap_or(false) {
                                    i18n.t("whitelist_token_placeholder_set")
                                } else {
                                    i18n.t("whitelist_token_placeholder")
                                }
                            }
                            prop:value=move || token_input.get()
                            on:input=move |ev| {
                                token_input.set(event_target_value(&ev));
                                token_msg.set(None);
                            }
                        />
                    </div>
                    <button class="btn-secondary" type="submit">
                        {move || i18n.t("save_btn")}
                    </button>
                </form>
                {move || match token_msg.get() {
                    Some((key, true)) => view! { <div class="form-success">{i18n.t(key)}</div> }.into_any(),
                    Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                    None => view! {}.into_any(),
                }}
            </div>

            <div class="whitelist-section">
                <h3 class="whitelist-section-title">{move || i18n.t("whitelist_kind_permanent")}</h3>
                <form class="cert-domain-form" on:submit=add_permanent>
                    <div class="form-group">
                        <label class="form-label">{move || i18n.t("whitelist_add_ip_label")}</label>
                        <input
                            class="form-input"
                            placeholder=move || i18n.t("whitelist_add_ip_placeholder")
                            prop:value=move || permanent_ip.get()
                            on:input=move |ev| {
                                permanent_ip.set(event_target_value(&ev));
                                permanent_msg.set(None);
                            }
                        />
                    </div>
                    <button class="btn-primary" type="submit">
                        {move || i18n.t("whitelist_add_ip_btn")}
                    </button>
                </form>
                {move || match permanent_msg.get() {
                    Some((key, true)) => view! { <div class="form-success">{i18n.t(key)}</div> }.into_any(),
                    Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                    None => view! {}.into_any(),
                }}
                {move || match overview.get() {
                    None => view! { <div class="empty-state">{move || i18n.t("loading")}</div> }.into_any(),
                    Some(info) => {
                        if info.permanent_entries.is_empty() {
                            view! { <div class="rule-empty">{move || i18n.t("whitelist_entries_empty")}</div> }.into_any()
                        } else {
                            view! {
                                <div class="cert-list whitelist-entries">
                                    {info.permanent_entries.into_iter().map(|e| {
                                        let ip_text = e.ip.clone();
                                        let del_ip = e.ip.clone();
                                        let del_handler = move |_| delete_entry("permanent", del_ip.clone(), overview, permanent_msg);
                                        let added_text = format!("{}: {}", i18n.t("whitelist_added_at"), e.added_at);
                                        view! {
                                            <div class="cert-item-row">
                                                <span class="proxy-route">{ip_text}</span>
                                                <span class="cert-meta">{added_text}</span>
                                                <div class="cert-actions">
                                                    <button class="btn-delete" on:click=del_handler>"✕"</button>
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

            <div class="whitelist-section">
                <h3 class="whitelist-section-title">{move || i18n.t("whitelist_kind_temporary")}</h3>
                <form class="cert-domain-form" on:submit=save_temporary_max>
                    <div class="form-group days">
                        <label class="form-label">{move || i18n.t("whitelist_max_entries_label")}</label>
                        <input
                            class="form-input"
                            type="number"
                            min="1"
                            max="100000"
                            prop:value=move || temporary_max.get()
                            on:input=move |ev| {
                                let value = event_target_value(&ev);
                                // Typing past the maximum is corrected to 100000 right away.
                                let too_large =
                                    matches!(value.trim().parse::<u128>(), Ok(n) if n > 100_000);
                                if too_large {
                                    temporary_max.set(String::from("100000"));
                                    max_entries_notice.set(true);
                                } else {
                                    temporary_max.set(value);
                                }
                                temporary_msg.set(None);
                            }
                        />
                    </div>
                    <button class="btn-secondary" type="submit">
                        {move || i18n.t("save_btn")}
                    </button>
                </form>
                <form class="cert-domain-form" on:submit=add_temporary>
                    <div class="form-group">
                        <label class="form-label">{move || i18n.t("whitelist_add_ip_label")}</label>
                        <input
                            class="form-input"
                            placeholder=move || i18n.t("whitelist_add_ip_placeholder")
                            prop:value=move || temporary_ip.get()
                            on:input=move |ev| {
                                temporary_ip.set(event_target_value(&ev));
                                temporary_msg.set(None);
                            }
                        />
                    </div>
                    <button class="btn-primary" type="submit">
                        {move || i18n.t("whitelist_add_ip_btn")}
                    </button>
                </form>
                {move || match temporary_msg.get() {
                    Some((key, true)) => view! { <div class="form-success">{i18n.t(key)}</div> }.into_any(),
                    Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                    None => view! {}.into_any(),
                }}
                {move || match overview.get() {
                    None => view! { <div class="empty-state">{move || i18n.t("loading")}</div> }.into_any(),
                    Some(info) => {
                        if info.temporary_entries.is_empty() {
                            view! { <div class="rule-empty">{move || i18n.t("whitelist_entries_empty")}</div> }.into_any()
                        } else {
                            view! {
                                <div class="cert-list whitelist-entries">
                                    {info.temporary_entries.into_iter().map(|e| {
                                        let ip_text = e.ip.clone();
                                        let del_ip = e.ip.clone();
                                        let del_handler = move |_| delete_entry("temporary", del_ip.clone(), overview, temporary_msg);
                                        let added_text = format!("{}: {}", i18n.t("whitelist_added_at"), e.added_at);
                                        view! {
                                            <div class="cert-item-row">
                                                <span class="proxy-route">{ip_text}</span>
                                                <span class="cert-meta">{added_text}</span>
                                                <div class="cert-actions">
                                                    <button class="btn-delete" on:click=del_handler>"✕"</button>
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
                if !max_entries_notice.get() {
                    return view! {}.into_any();
                }
                view! {
                    <div class="log-modal-overlay" on:click=move |_| max_entries_notice.set(false)>
                        <div class="confirm-modal" on:click=|ev| ev.stop_propagation()>
                            <div class="confirm-title">{move || i18n.t("whitelist_max_entries_label")}</div>
                            <div class="confirm-message">{move || i18n.t("whitelist_max_entries_max")}</div>
                            <div class="confirm-actions">
                                <button class="btn-secondary" on:click=move |_| max_entries_notice.set(false)>
                                    {move || i18n.t("close_btn")}
                                </button>
                            </div>
                        </div>
                    </div>
                }.into_any()
            }}
        </div>
    }
}
