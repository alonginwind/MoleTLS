mod about;
mod auth;
mod certs;
mod confirm;
mod ddns;
mod dns;
mod i18n;
mod lang;
mod services;
mod settings;
mod sidebar;
mod status;
mod tunnels;
mod whitelist;

use about::AboutPage;
use auth::{Auth, LoginPage};
use certs::CertsPage;
use ddns::DdnsPage;
use dns::DnsPage;
use i18n::{I18n, Locale};
use leptos::prelude::*;
use services::ServicesPage;
use settings::SettingsPage;
use sidebar::Sidebar;
use status::StatusPage;
use tunnels::TunnelsPage;
use whitelist::WhitelistPage;

const PAGE_STORAGE_KEY: &str = "mole_tls_page";
const PAGES: [&'static str; 9] = [
    "status",
    "services",
    "tunnels",
    "certs",
    "whitelist",
    "ddns",
    "dns",
    "settings",
    "about",
];

fn load_page() -> &'static str {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(PAGE_STORAGE_KEY).ok().flatten())
        .and_then(|v| PAGES.iter().copied().find(|p| *p == v))
        .unwrap_or("status")
}

fn save_page(page: &'static str) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.set_item(PAGE_STORAGE_KEY, page);
    }
}

#[component]
fn App() -> impl IntoView {
    let page = RwSignal::new(load_page());
    Effect::new(move |_| save_page(page.get()));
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
            view! {
                <div class="app-layout">
                    <Sidebar page=page />
                    <div class="content">
                        {move || match page.get() {
                            "status" => view! { <StatusPage /> }.into_any(),
                            "services" => view! { <ServicesPage /> }.into_any(),
                            "tunnels" => view! { <TunnelsPage /> }.into_any(),
                            "certs" => view! { <CertsPage /> }.into_any(),
                            "whitelist" => view! { <WhitelistPage /> }.into_any(),
                            "ddns" => view! { <DdnsPage /> }.into_any(),
                            "dns" => view! { <DnsPage /> }.into_any(),
                            "settings" => view! { <SettingsPage /> }.into_any(),
                            "about" => view! { <AboutPage /> }.into_any(),
                            _ => view! {}.into_any(),
                        }}
                    </div>
                </div>
            }
            .into_any()
        } else {
            view! { <LoginPage /> }.into_any()
        }}
    }
}

fn main() {
    mount_to_body(|| view! { <App /> });
}
