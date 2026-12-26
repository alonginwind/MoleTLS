use crate::auth::Auth;
use crate::i18n::{I18n, Locale};
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};

const MIN_PASSWORD_LEN: usize = 4;

#[derive(Clone, Serialize, Deserialize)]
struct AccountInfo {
    username: String,
}

#[derive(Serialize)]
struct UpdateAccount {
    current_password: String,
    username: String,
    new_password: Option<String>,
}

#[derive(Deserialize)]
struct ApiError {
    error: String,
}

/// Maps a backend error code to a translation key.
fn error_key(code: &str) -> &'static str {
    match code {
        "username_required" => "username_required",
        "invalid_username" => "invalid_username",
        "password_too_short" => "password_too_short",
        "wrong_password" => "wrong_current_password",
        _ => "account_update_failed",
    }
}

#[component]
pub fn SettingsPage() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");
    let auth = use_context::<Auth>().expect("auth context");

    let account = RwSignal::new(String::new());
    let current_password = RwSignal::new(String::new());
    let new_username = RwSignal::new(String::new());
    let new_password = RwSignal::new(String::new());
    let confirm_password = RwSignal::new(String::new());
    // (translation key, is_success)
    let message = RwSignal::new(None::<(&'static str, bool)>);

    // Load the current account name on mount.
    Effect::new(move |_| {
        spawn_local(async move {
            if let Ok(resp) = auth.sign(Request::get("/api/account")).send().await {
                if let Ok(info) = resp.json::<AccountInfo>().await {
                    account.set(info.username.clone());
                    new_username.set(info.username);
                }
            }
        });
    });

    view! {
        <div class="card">
            <h2 class="card-title">{move || i18n.t("settings")}</h2>
            <div class="setting-group">
                <div class="setting-label">{move || i18n.t("language")}</div>
                <div class="lang-buttons">
                    {Locale::all().iter().map(|loc| {
                        let loc = *loc;
                        let is_current = move || i18n.locale.get() == loc;
                        view! {
                            <button
                                on:click=move |_| i18n.locale.set(loc)
                                class=move || if is_current() { "lang-btn active" } else { "lang-btn" }
                            >
                                {loc.name()}
                            </button>
                        }
                    }).collect::<Vec<_>>()}
                </div>
            </div>
        </div>

        <div class="card" style="margin-top: 20px;">
            <h2 class="card-title">{move || i18n.t("account_management")}</h2>
            <div class="account-current">
                <span class="setting-label">{move || i18n.t("current_account")}</span>
                <span class="account-name">{move || account.get()}</span>
            </div>
            <form
                class="account-form"
                on:submit=move |ev| {
                    ev.prevent_default();
                    let cur = current_password.get();
                    let username = new_username.get().trim().to_string();
                    let new_pw = new_password.get();
                    let confirm = confirm_password.get();

                    if username.is_empty() {
                        message.set(Some(("username_required", false)));
                        return;
                    }
                    if cur.is_empty() {
                        message.set(Some(("current_password_required", false)));
                        return;
                    }
                    if !new_pw.is_empty() {
                        if new_pw.chars().count() < MIN_PASSWORD_LEN {
                            message.set(Some(("password_too_short", false)));
                            return;
                        }
                        if new_pw != confirm {
                            message.set(Some(("password_mismatch", false)));
                            return;
                        }
                    }

                    let payload = UpdateAccount {
                        current_password: cur.clone(),
                        username: username.clone(),
                        new_password: if new_pw.is_empty() { None } else { Some(new_pw.clone()) },
                    };
                    // Password to keep in the session after a successful update.
                    let next_password = if new_pw.is_empty() { cur } else { new_pw };
                    message.set(None);

                    spawn_local(async move {
                        let req = match auth.sign(Request::post("/api/account")).json(&payload) {
                            Ok(req) => req,
                            Err(_) => {
                                message.set(Some(("account_update_failed", false)));
                                return;
                            }
                        };
                        let resp = match req.send().await {
                            Ok(resp) => resp,
                            Err(_) => {
                                message.set(Some(("account_update_failed", false)));
                                return;
                            }
                        };
                        if resp.ok() {
                            let saved = resp
                                .json::<AccountInfo>()
                                .await
                                .map(|info| info.username)
                                .unwrap_or_else(|_| payload.username.clone());
                            account.set(saved.clone());
                            new_username.set(saved.clone());
                            // The old Authorization header is now stale; re-sign with the new credentials.
                            auth.sign_in(Auth::basic(&saved, &next_password));
                            current_password.set(String::new());
                            new_password.set(String::new());
                            confirm_password.set(String::new());
                            message.set(Some(("account_updated", true)));
                        } else {
                            let key = match resp.json::<ApiError>().await {
                                Ok(err) => error_key(&err.error),
                                Err(_) => "account_update_failed",
                            };
                            message.set(Some((key, false)));
                        }
                    });
                }
            >
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("username")}</label>
                    <input
                        class="form-input"
                        placeholder=move || i18n.t("username_placeholder")
                        prop:value=move || new_username.get()
                        on:input=move |ev| {
                            new_username.set(event_target_value(&ev));
                            message.set(None);
                        }
                    />
                </div>
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("current_password")}</label>
                    <input
                        type="password"
                        class="form-input"
                        placeholder=move || i18n.t("current_password_placeholder")
                        prop:value=move || current_password.get()
                        on:input=move |ev| {
                            current_password.set(event_target_value(&ev));
                            message.set(None);
                        }
                    />
                </div>
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("new_password")}</label>
                    <input
                        type="password"
                        class="form-input"
                        placeholder=move || i18n.t("new_password_placeholder")
                        prop:value=move || new_password.get()
                        on:input=move |ev| {
                            new_password.set(event_target_value(&ev));
                            message.set(None);
                        }
                    />
                </div>
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("confirm_password")}</label>
                    <input
                        type="password"
                        class="form-input"
                        placeholder=move || i18n.t("confirm_password_placeholder")
                        prop:value=move || confirm_password.get()
                        on:input=move |ev| {
                            confirm_password.set(event_target_value(&ev));
                            message.set(None);
                        }
                    />
                </div>
                {move || match message.get() {
                    Some((key, true)) => view! { <div class="form-success">{i18n.t(key)}</div> }.into_any(),
                    Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                    None => view! {}.into_any(),
                }}
                <button class="btn-primary" type="submit">
                    {move || i18n.t("save_btn")}
                </button>
            </form>
            <button class="lang-btn" on:click=move |_| auth.sign_out()>
                {move || i18n.t("logout")}
            </button>
        </div>
    }
}
