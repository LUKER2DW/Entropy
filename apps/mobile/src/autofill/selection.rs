//! One Android autofill selection. The keyboard sees a generic offer for
//! protected items. Matching labels belong only in the authenticated picker.
//! Recheck the caller, vault, revision, item type and exclusions on the read.
//! A vault unlock never substitutes for a PIN-encrypted item's own key.

use std::path::Path;

use vault_core::{GuardCheck, ItemData, ItemId, ItemKind, Vault};
use zeroize::Zeroizing;

use super::{FormField, Recipient, behind_lock, certificate_hex, open_locked, time_key};
use crate::{bio, guard_attempts};

pub use crate::guard_attempts::Refused;

#[derive(Clone, Copy, Debug)]
pub enum Field {
    Login,
    Code,
    Personal(FormField),
    /// A website explicitly selected for a signed native app. Never an
    /// automatic match or a way to choose a login for an arbitrary web page.
    #[cfg(not(target_arch = "wasm32"))]
    Website {
        remember: bool,
    },
}

/// Android confirms presence for every request. An encrypted item also
/// requires the item key released by its own Keystore prompt, or a typed check.
pub enum Proof {
    Presence,
    Device(Zeroizing<Vec<u8>>),
    Typed(Zeroizing<Vec<u8>>),
}

impl std::fmt::Debug for Proof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Proof(<redacted>)")
    }
}

/// Only the selected value is returned across JNI. A login also needs a username.
pub struct Answer {
    pub title: String,
    pub values: Zeroizing<Vec<String>>,
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Answer(<redacted>)")
    }
}

fn method(vault: &Vault, item: &ItemData) -> &'static str {
    if !behind_lock(vault, item) {
        return "plain";
    }
    match vault.item_guard().check {
        GuardCheck::Master => "phone",
        GuardCheck::Pin => "pin",
        GuardCheck::Password => "password",
    }
}

pub(super) fn item_key(vault: &Vault, id: &ItemId, item: &ItemData) -> Option<String> {
    Some(format!(
        "{}:{}:{}:{}",
        method(vault, item),
        vault.id_hex(),
        id.to_hex(),
        certificate_hex(&vault.item_stamp(id)?)
    ))
}

/// Only the encrypted bytes go to the Android system. The file name is
/// constructed from a validated id, never an arbitrary path from a suggestion.
pub fn hardware(home: &Path, vault_id: &str) -> Option<Vec<u8>> {
    if vault_id.len() != 32 || !vault_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(bio::read_item_lock(home, vault_id)?.hardware)
}

impl Field {
    /// A selection is a locator, never an authorization. Bind it to the
    /// field and the recipient even if a login belongs to multiple apps
    /// or sites. The Android activity also rechecks the exact AutofillIds.
    pub(super) fn scope(self, to: &Recipient) -> Option<String> {
        let recipient = match &to.0 {
            super::To::Site(domain) => format!("https://{domain}"),
            super::To::App(app) => app.address(),
            super::To::Linked(app, domain) => format!("{}@https://{domain}", app.address()),
        };
        Some(match self {
            Self::Login => format!("login:{recipient}"),
            Self::Code => format!("code:{recipient}"),
            Self::Personal(field) => {
                format!("field:{}:{recipient}", serde_json::to_string(&field).ok()?)
            }
            #[cfg(not(target_arch = "wasm32"))]
            Self::Website { .. } => format!("website:{recipient}"),
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn remember(self) -> bool {
        matches!(self, Self::Website { remember: true })
    }

    fn matches(self, vault: &Vault, item: &ItemData, to: &Recipient) -> bool {
        if !vault.reaches_browser(item, None) {
            return false;
        }
        match self {
            Self::Personal(field) => item.kind == field.kind(),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Website { .. } => {
                item.kind == ItemKind::Login
                    && to
                        .0
                        .app()
                        .is_some_and(|app| super::manual_choice_title(item, app).is_some())
            }
            Self::Login | Self::Code => item.kind == ItemKind::Login && to.0.fits(item),
        }
    }

    fn available(self, item: &ItemData) -> bool {
        match self {
            #[cfg(not(target_arch = "wasm32"))]
            Self::Website { .. } => {
                !item.password.is_empty() || item.sealed.as_ref().is_some_and(|s| s.has_password)
            }
            Self::Login => {
                !item.username.is_empty()
                    || !item.password.is_empty()
                    || item
                        .sealed
                        .as_ref()
                        .is_some_and(|sealed| sealed.has_password)
            }
            Self::Code => item
                .sealed
                .as_ref()
                .map_or_else(|| time_key(item).is_some(), |sealed| sealed.has_totp),
            Self::Personal(field) => {
                field.value(item).is_some()
                    || (item.is_locked()
                        && matches!(field, FormField::Personal(_) | FormField::CardNumber))
            }
        }
    }

    /// Triples of selection, title and username. The public list contains at
    /// most one anonymous protected row, never a protected account's labels.
    pub fn choices(self, vault: &Vault, to: &Recipient, private: bool) -> Vec<String> {
        let Some(scope) = self.scope(to) else {
            return Vec::new();
        };
        let mut rows = Vec::new();
        let mut protected = None;
        for id in vault.item_ids() {
            let Ok(item) = vault.get_item(&id) else {
                continue;
            };
            if !self.matches(vault, &item, to) || !self.available(&item) {
                continue;
            }
            #[cfg(not(target_arch = "wasm32"))]
            if matches!(self, Self::Website { .. }) {
                if private
                    && let Some(app) = to.0.app()
                    && let Some(origin) = super::manual_choice_title(&item, app)
                    && let Some(choice) = item_key(vault, &id, &item)
                {
                    let user = if vault.guards_details(&item) {
                        String::new()
                    } else {
                        item.username.clone()
                    };
                    rows.push([format!("{choice}:{scope}"), origin, user]);
                }
                continue;
            }
            if !private && behind_lock(vault, &item) {
                protected = Some(method(vault, &item));
                continue;
            }
            if let Some(choice) = item_key(vault, &id, &item) {
                let user = if vault.guards_details(&item) || matches!(self, Self::Personal(_)) {
                    String::new()
                } else {
                    item.username.clone()
                };
                rows.push([format!("{choice}:{scope}"), item.title.clone(), user]);
            }
        }
        rows.sort_by_key(|row| row[1].to_lowercase());
        if let Some(check) = protected {
            rows.push([
                format!("protected:{check}:{}", vault.id_hex()),
                String::new(),
                String::new(),
            ]);
        }
        rows.into_iter().flatten().collect()
    }

    pub fn quick_choices(
        self,
        home: &Path,
        secret: &[u8],
        to: &Recipient,
        now: i64,
    ) -> Option<Vec<String>> {
        Some(self.choices(&open_locked(home, secret, now)?, to, true))
    }

    fn read(self, item: &ItemData, now: i64) -> Option<Answer> {
        if item.is_locked() {
            return None;
        }
        let values = match self {
            Self::Login if self.available(item) => {
                vec![item.username.clone(), item.password.clone()]
            }
            Self::Login => return None,
            #[cfg(not(target_arch = "wasm32"))]
            Self::Website { .. } => {
                if item.password.is_empty() {
                    return None;
                }
                vec![item.username.clone(), item.password.clone()]
            }
            Self::Code => vec![
                time_key(item)?
                    .code_at(u64::try_from(now).ok()?)
                    .to_string(),
            ],
            Self::Personal(field) => vec![field.value(item)?.to_string()],
        };
        Some(Answer {
            title: item.title.clone(),
            values: Zeroizing::new(values),
        })
    }
}

/// The recipient is reconstructed from Android's signed caller on every JNI call.
pub struct Request {
    pub to: Recipient,
    pub field: Field,
    pub choice: String,
    pub proof: Proof,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Request(<redacted>)")
    }
}

impl Request {
    pub fn quick(self, home: &Path, secret: &[u8], now: i64) -> Result<Answer, Refused> {
        #[cfg(not(target_arch = "wasm32"))]
        if self.field.remember() {
            return Err(Refused::Unavailable);
        }
        let mut vault = open_locked(home, secret, now).ok_or(Refused::Unavailable)?;
        self.answer(&mut vault, home, (now, crate::platform::uptime_seconds()))
    }

    pub(crate) fn answer(
        self,
        vault: &mut Vault,
        home: &Path,
        clock: (i64, Option<i64>),
    ) -> Result<Answer, Refused> {
        let Self {
            field,
            choice,
            proof,
            to,
        } = self;
        let missing = Refused::Unavailable;
        let id = ItemId::from_hex(choice.split(':').nth(2).ok_or(missing)?).ok_or(missing)?;
        let item = vault.get_item(&id).map_err(|_| missing)?;
        if !field.matches(vault, &item, &to) || !field.available(&item) {
            return Err(missing);
        }
        let guarded = behind_lock(vault, &item);
        let key = item_key(vault, &id, &item).ok_or(missing)?;
        let scope = field.scope(&to).ok_or(missing)?;
        if choice != format!("{key}:{scope}") {
            return Err(missing);
        }
        let read = |vault: &mut Vault| {
            let item = vault.get_item(&id).map_err(|_| missing)?;
            if !field.matches(vault, &item, &to) {
                return Err(missing);
            }
            let answer = field.read(&item, clock.0).ok_or(missing)?;
            #[cfg(not(target_arch = "wasm32"))]
            if field.remember() {
                let app = to.0.app().ok_or(missing)?;
                if !item.urls.iter().any(|url| app.matches(url)) {
                    let mut updated = item;
                    updated.urls.push(app.address());
                    vault.update_item(&id, &updated).map_err(|_| missing)?;
                }
            }
            Ok(answer)
        };
        if !guarded || vault.item_guard().check == GuardCheck::Master {
            return read(vault);
        }
        // Even a desktop-style grace period or an open detail view is never a
        // grant to autofill. Check again, without disturbing the open view.
        let was_open = vault.secrets_open();
        let vault_id = vault.id_hex();
        let opened = match proof {
            Proof::Presence => return Err(missing),
            Proof::Device(secret) => {
                let lock = bio::read_item_lock(home, &vault_id).ok_or(missing)?;
                if vault
                    .unlock_secrets_with_device(&secret, &lock.sealed_guard)
                    .unwrap_or(false)
                {
                    guard_attempts::forget(home, &vault_id);
                    Ok(())
                } else {
                    Err(missing)
                }
            }
            Proof::Typed(bytes) => {
                let text = std::str::from_utf8(&bytes)
                    .ok()
                    .filter(|s| !s.is_empty() && s.len() <= 1024)
                    .ok_or(missing)?;
                guard_attempts::check(home, &vault_id, clock, || {
                    if was_open {
                        vault.verify_guard(text)
                    } else {
                        vault.unlock_secrets(text)
                    }
                    .unwrap_or(false)
                })
            }
        };
        let result = opened.and_then(|()| read(vault));
        if !was_open {
            vault.lock_secrets();
        }
        result
    }
}
