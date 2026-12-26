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
}

/// Admin session: the server keeps sessions and sets an HttpOnly cookie, so
/// the frontend only tracks whether the browser is signed in.
#[derive(Clone, Copy)]
pub struct Auth {
    logged_in: RwSignal<bool>,
    ready: RwSignal<bool>,
}

impl Auth {
    pub fn new() -> Self {
        let logged_in = RwSignal::new(false);
        let ready = RwSignal::new(false);
        // Probe the existing session cookie once on startup.
        spawn_local(async move {
            let logged_in_state = match Request::get("/api/session").send().await {
                Ok(resp) => resp
                    .json::<SessionResponse>()
                    .await
                    .map(|info| info.authenticated)
                    .unwrap_or(false),
                Err(_) => false,
            };
            logged_in.set(logged_in_state);
            ready.set(true);
        });
        Self { logged_in, ready }
    }

    pub fn is_ready(&self) -> bool {
        self.ready.get()
    }

    pub fn is_logged_in(&self) -> bool {
        self.logged_in.get()
    }

    pub fn sign_in(&self) {
        self.logged_in.set(true);
    }

    pub fn sign_out(&self) {
        self.logged_in.set(false);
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
                            let outcome: Result<(), &'static str> = match req.send().await {
                                Ok(resp) if resp.ok() => Ok(()),
                                Ok(resp) if resp.status() == 429 => Err("too_many_attempts"),
                                Ok(_) | Err(_) => Err("login_failed"),
                            };
                            busy.set(false);
                            match outcome {
                                Ok(()) => {
                                    password.set(String::new());
                                    auth.sign_in();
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
