use crate::i18n::I18n;
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos::wasm_bindgen::closure::Closure;
use leptos::wasm_bindgen::JsCast;
use serde::Deserialize;
use std::time::Duration;

#[derive(Deserialize)]
struct VersionInfo {
    version: String,
    build_time: String,
    restart_supported: bool,
}

#[derive(Deserialize)]
struct ApiError {
    error: String,
}

/// Maps a backend update error code to a translation key.
fn error_key(code: &str) -> &'static str {
    match code {
        "invalid_binary" => "update_invalid_binary",
        "update_in_progress" => "update_in_progress",
        "update_write_failed" => "update_write_failed",
        _ => "update_failed",
    }
}

/// Maps a backend restart error code to a translation key.
fn restart_error_key(code: &str) -> &'static str {
    match code {
        "restart_in_progress" => "restart_in_progress",
        _ => "restart_failed",
    }
}

#[component]
pub fn AboutPage() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");

    let version = RwSignal::new(String::new());
    let build_time = RwSignal::new(String::new());
    let file_name = RwSignal::new(String::new());
    let file_bytes = RwSignal::new(None::<Vec<u8>>);
    let updating = RwSignal::new(false);
    // (translation key, is_success)
    let message = RwSignal::new(None::<(&'static str, bool)>);
    let restarting = RwSignal::new(false);
    let restart_confirm = RwSignal::new(false);
    let restart_supported = RwSignal::new(false);
    // (translation key, is_success)
    let restart_message = RwSignal::new(None::<(&'static str, bool)>);

    Effect::new(move |_| {
        spawn_local(async move {
            if let Ok(resp) = Request::get("/api/version").send().await {
                if let Ok(info) = resp.json::<VersionInfo>().await {
                    version.set(info.version);
                    build_time.set(info.build_time);
                    restart_supported.set(info.restart_supported);
                }
            }
        });
    });

    let on_file_change = move |ev: web_sys::Event| {
        message.set(None);
        file_bytes.set(None);
        let input: web_sys::HtmlInputElement = event_target(&ev);
        let Some(file) = input.files().and_then(|files| files.get(0)) else {
            file_name.set(String::new());
            return;
        };
        file_name.set(file.name());
        let Ok(reader) = web_sys::FileReader::new() else {
            message.set(Some(("update_read_failed", false)));
            return;
        };
        let reader_for_load = reader.clone();
        let onload: Closure<dyn FnMut()> = Closure::own_assert_unwind_safe(move || {
            if let Ok(result) = reader_for_load.result() {
                if let Ok(buffer) = result.dyn_into::<js_sys::ArrayBuffer>() {
                    let bytes = js_sys::Uint8Array::new(&buffer).to_vec();
                    file_bytes.set(Some(bytes));
                }
            }
        });
        let onerror: Closure<dyn FnMut()> = Closure::own_assert_unwind_safe(move || {
            message.set(Some(("update_read_failed", false)));
        });
        reader.set_onload(Some(onload.as_js_value().unchecked_ref()));
        reader.set_onerror(Some(onerror.as_js_value().unchecked_ref()));
        if reader.read_as_array_buffer(&file).is_err() {
            message.set(Some(("update_read_failed", false)));
        }
        onload.forget();
        onerror.forget();
    };

    let on_upload = move |_| {
        if updating.get_untracked() {
            return;
        }
        let Some(bytes) = file_bytes.get_untracked() else {
            message.set(Some(("update_no_file", false)));
            return;
        };
        updating.set(true);
        message.set(None);
        spawn_local(async move {
            let array = js_sys::Uint8Array::from(&bytes[..]);
            let req = match Request::post("/api/update")
                .header("Content-Type", "application/octet-stream")
                .body(array)
            {
                Ok(req) => req,
                Err(_) => {
                    updating.set(false);
                    message.set(Some(("update_failed", false)));
                    return;
                }
            };
            match req.send().await {
                Ok(resp) if resp.ok() => {
                    message.set(Some(("update_restarting", true)));
                    set_timeout(
                        move || {
                            let _ = window().location().reload();
                        },
                        Duration::from_secs(3),
                    );
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => error_key(&err.error),
                        Err(_) => "update_failed",
                    };
                    updating.set(false);
                    message.set(Some((key, false)));
                }
                Err(_) => {
                    updating.set(false);
                    message.set(Some(("update_failed", false)));
                }
            }
        });
    };

    let on_restart = move |_| {
        if restarting.get_untracked() {
            return;
        }
        restart_confirm.set(false);
        restarting.set(true);
        restart_message.set(None);
        spawn_local(async move {
            match Request::post("/api/restart").send().await {
                Ok(resp) if resp.ok() => {
                    restart_message.set(Some(("restart_restarting", true)));
                    set_timeout(
                        move || {
                            let _ = window().location().reload();
                        },
                        Duration::from_secs(3),
                    );
                }
                Ok(resp) => {
                    let key = match resp.json::<ApiError>().await {
                        Ok(err) => restart_error_key(&err.error),
                        Err(_) => "restart_failed",
                    };
                    restarting.set(false);
                    restart_message.set(Some((key, false)));
                }
                Err(_) => {
                    restarting.set(false);
                    restart_message.set(Some(("restart_failed", false)));
                }
            }
        });
    };

    view! {
        <div class="card">
            <h2 class="card-title">{move || i18n.t("about")}</h2>
            <div class="account-current">
                <span class="setting-label">{move || i18n.t("version")}</span>
                <span class="account-name">
                    {move || {
                        let version = version.get();
                        let build_time = build_time.get();
                        if build_time.is_empty() {
                            version
                        } else {
                            format!("{} ({}: {})", version, i18n.t("build_time"), build_time)
                        }
                    }}
                </span>
            </div>
        </div>

        <div class="card card-gap">
            <h2 class="card-title">{move || i18n.t("software_update")}</h2>
            <div class="setting-label">{move || i18n.t("update_hint")}</div>
            <div class="account-form">
                <div class="form-group">
                    <label class="form-label">{move || i18n.t("update_binary_label")}</label>
                    <input
                        id="update-file-input"
                        type="file"
                        class="update-file-input"
                        on:change=on_file_change
                    />
                    <div class="update-file-row">
                        <label for="update-file-input" class="update-file-btn">
                            {move || i18n.t("update_choose_file")}
                        </label>
                        {move || {
                            let name = file_name.get();
                            if name.is_empty() {
                                view! {
                                    <span class="update-file-name empty">
                                        {i18n.t("update_no_selected_file")}
                                    </span>
                                }
                                .into_any()
                            } else {
                                view! { <span class="update-file-name">{name}</span> }.into_any()
                            }
                        }}
                    </div>
                </div>
                {move || match message.get() {
                    Some((key, true)) => view! { <div class="form-success">{i18n.t(key)}</div> }.into_any(),
                    Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                    None => view! {}.into_any(),
                }}
                <button
                    class="btn-primary"
                    on:click=on_upload
                    prop:disabled=move || updating.get() || file_bytes.get().is_none()
                >
                    {move || if updating.get() { i18n.t("updating") } else { i18n.t("update_btn") }}
                </button>
            </div>
        </div>

        {move || {
            // Restarting in place is only implemented on Unix; hide the card elsewhere.
            if !restart_supported.get() {
                return view! {}.into_any();
            }
            view! {
                <div class="card card-gap">
                    <h2 class="card-title">{move || i18n.t("restart_service")}</h2>
                    <div class="setting-label">{move || i18n.t("restart_hint")}</div>
                    <div class="account-form">
                        {move || match restart_message.get() {
                            Some((key, true)) => view! { <div class="form-success">{i18n.t(key)}</div> }.into_any(),
                            Some((key, false)) => view! { <div class="form-error">{i18n.t(key)}</div> }.into_any(),
                            None => view! {}.into_any(),
                        }}
                        <button
                            class="btn-primary"
                            on:click=move |_| restart_confirm.set(true)
                            prop:disabled=move || restarting.get()
                        >
                            {move || if restarting.get() { i18n.t("restarting") } else { i18n.t("restart_btn") }}
                        </button>
                    </div>
                </div>
            }.into_any()
        }}

        {move || {
            if !restart_confirm.get() {
                return view! {}.into_any();
            }
            view! {
                <div class="log-modal-overlay" on:click=move |_| restart_confirm.set(false)>
                    <div class="confirm-modal" on:click=|ev| ev.stop_propagation()>
                        <div class="confirm-title">{move || i18n.t("restart_confirm_title")}</div>
                        <div class="confirm-message">{move || i18n.t("restart_confirm_message")}</div>
                        <div class="confirm-actions">
                            <button class="btn-secondary" on:click=move |_| restart_confirm.set(false)>
                                {move || i18n.t("cancel_btn")}
                            </button>
                            <button class="btn-delete" on:click=on_restart>
                                {move || i18n.t("restart_confirm_btn")}
                            </button>
                        </div>
                    </div>
                </div>
            }.into_any()
        }}
    }
}
