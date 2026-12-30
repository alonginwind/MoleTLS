use crate::i18n::I18n;
use leptos::prelude::*;
use std::sync::Arc;

/// Shared delete confirmation dialog.
///
/// `target` returns `Some(display name)` while a deletion awaits confirmation;
/// `on_confirm` and `on_cancel` are invoked by the dialog buttons (the caller
/// is responsible for clearing its pending state).
#[component]
pub fn ConfirmDeleteDialog(
    target: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    on_confirm: Arc<dyn Fn() + Send + Sync>,
    on_cancel: Arc<dyn Fn() + Send + Sync>,
) -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");
    view! {
        {move || {
            let Some(name) = target() else {
                return view! {}.into_any();
            };
            let overlay_cancel = on_cancel.clone();
            let button_cancel = on_cancel.clone();
            let button_confirm = on_confirm.clone();
            view! {
                <div class="log-modal-overlay" on:click=move |_| overlay_cancel()>
                    <div class="confirm-modal" on:click=|ev| ev.stop_propagation()>
                        <div class="confirm-title">{move || i18n.t("confirm_delete_title")}</div>
                        <div class="confirm-message">{move || i18n.t("confirm_delete_message")}</div>
                        <div class="confirm-target">{name}</div>
                        <div class="confirm-actions">
                            <button class="btn-secondary" on:click=move |_| button_cancel()>
                                {move || i18n.t("cancel_btn")}
                            </button>
                            <button class="btn-delete" on:click=move |_| button_confirm()>
                                {move || i18n.t("confirm_delete_btn")}
                            </button>
                        </div>
                    </div>
                </div>
            }.into_any()
        }}
    }
}
