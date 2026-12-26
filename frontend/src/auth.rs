use crate::i18n::{I18n, Locale};
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct SessionResponse {
    authenticated: bool,
    must_change_password: bool,
    username: String,
}

#[derive(Deserialize)]
struct LoginResponse {
    username: String,
    must_change_password: bool,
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

fn account_error_key(code: &str) -> &'static str {
    match code {
        "username_required" => "username_required",
        "invalid_username" => "invalid_username",
        "password_too_short" => "password_too_short",
        "wrong_password" => "wrong_current_password",
        "new_password_required" => "new_password_required",
        "password_change_required" => "new_password_required",
        _ => "account_update_failed",
    }
}

/// Admin session: the server keeps sessions and sets an HttpOnly cookie, so
/// the frontend only tracks whether the browser is signed in.
#[derive(Clone, Copy)]
pub struct Auth {
    logged_in: RwSignal<bool>,
    ready: RwSignal<bool>,
    must_change_password: RwSignal<bool>,
    username: RwSignal<String>,
}

impl Auth {
    pub fn new() -> Self {
        let logged_in = RwSignal::new(false);
        let ready = RwSignal::new(false);
        let must_change_password = RwSignal::new(false);
        let username = RwSignal::new(String::new());
        // Probe the existing session cookie once on startup.
        spawn_local(async move {
            let (is_logged_in, must_change, name) =
                match Request::get("/api/session").send().await {
                    Ok(resp) => match resp.json::<SessionResponse>().await {
                        Ok(info) => (
                            info.authenticated,
                            info.must_change_password,
                            info.username,
                        ),
                        Err(_) => (false, false, String::new()),
                    },
                    Err(_) => (false, false, String::new()),
                };
            logged_in.set(is_logged_in);
            must_change_password.set(is_logged_in && must_change);
            username.set(name);
            ready.set(true);
        });
        Self {
            logged_in,
            ready,
            must_change_password,
            username,
        }
    }

    pub fn is_ready(&self) -> bool {
        self.ready.get()
    }

    pub fn is_logged_in(&self) -> bool {
        self.logged_in.get()
    }

    pub fn must_change_password(&self) -> bool {
        self.must_change_password.get()
    }

    pub fn username(&self) -> String {
        self.username.get()
    }

    pub fn sign_in(&self, name: String, must_change: bool) {
        self.username.set(name);
        self.must_change_password.set(must_change);
        self.logged_in.set(true);
    }

    pub fn sign_out(&self) {
        self.logged_in.set(false);
        self.must_change_password.set(false);
        self.username.set(String::new());
    }

    pub fn password_changed(&self) {
        self.must_change_password.set(false);
    }
}

#[component]
pub fn LoginPage() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");
    let auth = use_context::<Auth>().expect("auth context");
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let error = RwSignal::new(None::<&'static str>);
    let busy = RwSignal::new(false);

    view! {
        <div class="login-page">
            <div class="card login-card">
                <h2 class="card-title">{move || i18n.t("login_title")}</h2>
                <form
                    class="login-form"
                    on:submit=move |ev| {
                        ev.prevent_default();
                        let payload = LoginRequest {
                            username: username.get(),
                            password: password.get(),
                        };
                        busy.set(true);
                        error.set(None);
                        spawn_local(async move {
                            let req = match Request::post("/api/login").json(&payload) {
                                Ok(req) => req,
                                Err(_) => {
                                    busy.set(false);
                                    error.set(Some("login_failed"));
                                    return;
                                }
                            };
                            let outcome: Result<(String, bool), &'static str> = match req.send().await {
                                Ok(resp) if resp.ok() => match resp.json::<LoginResponse>().await {
                                    Ok(info) => Ok((info.username, info.must_change_password)),
                                    Err(_) => Err("login_failed"),
                                },
                                Ok(resp) if resp.status() == 429 => Err("too_many_attempts"),
                                Ok(_) | Err(_) => Err("login_failed"),
                            };
                            busy.set(false);
                            match outcome {
                                Ok((name, must_change)) => {
                                    password.set(String::new());
                                    auth.sign_in(name, must_change);
                                }
                                Err(key) => error.set(Some(key)),
                            }
                        });
                    }
                >
                    <div class="form-group">
                        <label class="form-label">{move || i18n.t("username")}</label>
                        <input
                            class="form-input"
                            placeholder=move || i18n.t("username_placeholder")
                            prop:value=move || username.get()
                            on:input=move |ev| {
                                username.set(event_target_value(&ev));
                                error.set(None);
                            }
                        />
                    </div>
                    <div class="form-group">
                        <label class="form-label">{move || i18n.t("password")}</label>
                        <input
                            type="password"
                            class="form-input"
                            placeholder=move || i18n.t("password_placeholder")
                            prop:value=move || password.get()
                            on:input=move |ev| {
                                password.set(event_target_value(&ev));
                                error.set(None);
                            }
                        />
                    </div>
                    {move || match error.get() {
                        Some(key) => view! { <div class="login-error">{i18n.t(key)}</div> }.into_any(),
                        None => view! {}.into_any(),
                    }}
                    <button class="btn-primary" type="submit" prop:disabled=move || busy.get()>
                        {move || i18n.t("login_btn")}
                    </button>
                </form>
                <div class="lang-buttons" style="margin-top: 20px;">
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
    }
}

/// Shown after signing in with the default password; the backend also rejects
/// every other admin API until the password is changed.
#[component]
pub fn ForcePasswordChange() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");
    let auth = use_context::<Auth>().expect("auth context");
    let current_password = RwSignal::new(String::new());
    let new_password = RwSignal::new(String::new());
    let confirm_password = RwSignal::new(String::new());
    let error = RwSignal::new(None::<&'static str>);
    let busy = RwSignal::new(false);

    view! {
        <div class="login-page">
            <div class="card login-card">
                <h2 class="card-title">{move || i18n.t("force_password_title")}</h2>
                <p class="form-label">{move || i18n.t("force_password_hint")}</p>
                <form
                    class="login-form"
                    on:submit=move |ev| {
                        ev.prevent_default();
                        let cur = current_password.get();
                        let new_pw = new_password.get();
                        let confirm = confirm_password.get();
                        if cur.is_empty() {
                            error.set(Some("current_password_required"));
                            return;
                        }
                        if new_pw.is_empty() {
                            error.set(Some("new_password_required"));
                            return;
                        }
                        if new_pw.chars().count() < 8 {
                            error.set(Some("password_too_short"));
                            return;
                        }
                        if new_pw != confirm {
                            error.set(Some("password_mismatch"));
                            return;
                        }
                        let payload = UpdateAccount {
                            current_password: cur,
                            username: auth.username(),
                            new_password: Some(new_pw),
                        };
                        busy.set(true);
                        error.set(None);
                        spawn_local(async move {
                            let req = match Request::post("/api/account").json(&payload) {
                                Ok(req) => req,
                                Err(_) => {
                                    busy.set(false);
                                    error.set(Some("account_update_failed"));
                                    return;
                                }
                            };
                            let resp = match req.send().await {
                                Ok(resp) => resp,
                                Err(_) => {
                                    busy.set(false);
                                    error.set(Some("account_update_failed"));
                                    return;
                                }
                            };
                            busy.set(false);
                            if resp.ok() {
                                current_password.set(String::new());
                                new_password.set(String::new());
                                confirm_password.set(String::new());
                                auth.password_changed();
                            } else {
                                let key = match resp.json::<ApiError>().await {
                                    Ok(err) => account_error_key(&err.error),
                                    Err(_) => "account_update_failed",
                                };
                                error.set(Some(key));
                            }
                        });
                    }
                >
                    <div class="form-group">
                        <label class="form-label">{move || i18n.t("current_password")}</label>
                        <input
                            type="password"
                            class="form-input"
                            placeholder=move || i18n.t("current_password_placeholder")
                            prop:value=move || current_password.get()
                            on:input=move |ev| {
                                current_password.set(event_target_value(&ev));
                                error.set(None);
                            }
                        />
                    </div>
                    <div class="form-group">
                        <label class="form-label">{move || i18n.t("new_password")}</label>
                        <input
                            type="password"
                            class="form-input"
                            placeholder=move || i18n.t("new_password_force_placeholder")
                            prop:value=move || new_password.get()
                            on:input=move |ev| {
                                new_password.set(event_target_value(&ev));
                                error.set(None);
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
                                error.set(None);
                            }
                        />
                    </div>
                    {move || match error.get() {
                        Some(key) => view! { <div class="login-error">{i18n.t(key)}</div> }.into_any(),
                        None => view! {}.into_any(),
                    }}
                    <button class="btn-primary" type="submit" prop:disabled=move || busy.get()>
                        {move || i18n.t("force_password_btn")}
                    </button>
                </form>
                <button
                    class="lang-btn"
                    style="margin-top: 20px;"
                    on:click=move |_| {
                        spawn_local(async move {
                            let _ = Request::post("/api/logout").send().await;
                            auth.sign_out();
                        });
                    }
                >
                    {move || i18n.t("logout")}
                </button>
            </div>
        </div>
    }
}
