mod auth;
mod certs;
mod i18n;
mod lang;
mod services;
mod settings;
mod sidebar;
mod status;
mod tunnels;

use auth::{Auth, ForcePasswordChange, LoginPage};
use certs::CertsPage;
use i18n::{I18n, Locale};
use leptos::prelude::*;
use services::ServicesPage;
use settings::SettingsPage;
use sidebar::Sidebar;
use status::StatusPage;
use tunnels::TunnelsPage;

#[component]
fn App() -> impl IntoView {
    let page = RwSignal::new("status");
    let i18n = I18n::new(Locale::Zh);
    provide_context(i18n);
    let auth = Auth::new();
    provide_context(auth);

    // Everything behind the sidebar is only rendered once logged in.
    view! {
        {move || if !auth.is_ready() {
            view! {
                <div class="login-page">
                    <div class="card login-card">
                        <div class="empty-state">{move || i18n.t("loading")}</div>
                    </div>
                </div>
            }
            .into_any()
        } else if auth.is_logged_in() {
            if auth.must_change_password() {
                view! { <ForcePasswordChange /> }.into_any()
            } else {
                view! {
                    <div class="app-layout">
                        <Sidebar page=page />
                        <div class="content">
                            {move || match page.get() {
                                "status" => view! { <StatusPage /> }.into_any(),
                                "services" => view! { <ServicesPage /> }.into_any(),
                                "tunnels" => view! { <TunnelsPage /> }.into_any(),
                                "certs" => view! { <CertsPage /> }.into_any(),
                                "settings" => view! { <SettingsPage /> }.into_any(),
                                _ => view! {}.into_any(),
                            }}
                        </div>
                    </div>
                }
                .into_any()
            }
        } else {
            view! { <LoginPage /> }.into_any()
        }}
    }
}

fn main() {
    mount_to_body(|| view! { <App /> });
}
