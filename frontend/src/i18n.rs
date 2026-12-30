use crate::lang;
use leptos::prelude::*;

const LOCALE_STORAGE_KEY: &str = "mole_tls_locale";

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Locale {
    Zh,
    En,
}

impl Locale {
    pub fn name(self) -> &'static str {
        match self {
            Locale::Zh => "中文",
            Locale::En => "English",
        }
    }

    pub fn all() -> &'static [Locale] {
        &[Locale::Zh, Locale::En]
    }

    pub fn code(self) -> &'static str {
        match self {
            Locale::Zh => "zh",
            Locale::En => "en",
        }
    }

    fn load() -> Option<Locale> {
        let storage = web_sys::window()?.local_storage().ok().flatten()?;
        let code = storage.get_item(LOCALE_STORAGE_KEY).ok()??;
        Self::all().iter().copied().find(|l| l.code() == code)
    }

    fn save(self) {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(LOCALE_STORAGE_KEY, self.code());
        }
    }
}

pub fn t(key: &str, locale: Locale) -> &'static str {
    match locale {
        Locale::Zh => lang::zh::t(key),
        Locale::En => lang::en::t(key),
    }
}

#[derive(Clone, Copy)]
pub struct I18n {
    pub locale: RwSignal<Locale>,
}

impl I18n {
    pub fn new(default: Locale) -> Self {
        Self {
            locale: RwSignal::new(Locale::load().unwrap_or(default)),
        }
    }

    pub fn set(&self, locale: Locale) {
        locale.save();
        self.locale.set(locale);
    }

    pub fn t(&self, key: &str) -> &'static str {
        t(key, self.locale.get())
    }
}
