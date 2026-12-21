//! The TPM PIN asked for the Linux TPM's user authorization: on the secure screen where the
//! compositor can show it (`vault_platform::secure_desktop`, as the master password is), else
//! in the app's own dialog. The worker receives a wiped buffer through a one-shot channel,
//! never a Slint string.

#[cfg(target_os = "linux")]
use super::Screen;
use super::{Controller, DeviceVerifier, SecretBuffer, field, quick_unlock};
#[cfg(target_os = "linux")]
use std::time::Duration;
use std::{
    cell::RefCell,
    sync::{Arc, mpsc},
};

#[derive(Default)]
pub(super) struct Pending {
    reply: RefCell<Option<mpsc::SyncSender<Asked>>>,
    timer: slint::Timer,
}

/// What the UI thread answers the TPM's request for a PIN (only Linux's TPM asks).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) enum Asked {
    /// Typed in the app's own dialog.
    Typed(SecretBuffer),
    /// To be typed on the secure screen, in these words (the person's language).
    #[cfg(target_os = "linux")]
    Screen(Box<PinWords>),
}

/// The secure screen's words for the TPM PIN (`Messages.secure-pin`).
#[cfg(target_os = "linux")]
pub(super) struct PinWords {
    title: String,
    lead: String,
    keys: String,
    caps: String,
    again_title: String,
    again_lead: String,
    invalid: String,
    mismatch: String,
}

impl Controller {
    pub fn desktop_verifier() -> Option<Arc<dyn DeviceVerifier>> {
        #[cfg(target_os = "linux")]
        {
            use quick_unlock::account::{Account, Either};
            let account = quick_unlock::account::installed().then(|| Arc::new(Account::new()));
            let pin = quick_unlock::linux::verifier(ask_pin);
            if account.is_none() && pin.is_none() {
                return None;
            }
            Some(Arc::new(Either { account, pin }))
        }
        #[cfg(not(target_os = "linux"))]
        quick_unlock::system_verifier()
    }

    /// The vault's quick unlock is independent of the item lock, even on the same device.
    #[cfg(target_os = "linux")]
    pub(super) fn check_method_changed(&self) {
        self.show_vault_method();
        let id = self
            .state
            .borrow()
            .session
            .as_ref()
            .map(|s| s.vault.id_hex());
        if let Some(id) = id
            && quick_unlock::is_enrolled(&id)
        {
            self.turn_off_quick_unlock(&id);
            self.notify_long(super::notice::CHECK_METHOD_CHANGED, "");
        }
    }

    /// A second vault on this computer may have enrolled the other provider.
    /// Only trust the records restored with this vault's key in this run.
    #[cfg(target_os = "linux")]
    pub(super) fn restore_vault_method(&self, id: &str) {
        let mut state = self.state.borrow_mut();
        if state.quick_kept.contains_key(id)
            && let Some(verifier) = &state.verifier
        {
            state.settings.linux_tpm_pin = !verifier.uses_account(id);
            self.app().set_linux_tpm_pin(state.settings.linux_tpm_pin);
            self.show_vault_method();
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn show_vault_method(&self) {
        use slint::ComponentHandle;
        let app = self.app();
        let account = app.get_account_available();
        let pin = app.get_pin_available();
        app.set_check_choice(account && pin);
        app.global::<crate::ui::DesktopPlatform>()
            .set_account_check(account && !(pin && app.get_linux_tpm_pin()));
    }

    #[cfg(target_os = "linux")]
    pub fn wayland_window(&self) -> bool {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        use slint::ComponentHandle;
        self.app()
            .window()
            .window_handle()
            .window_handle()
            .is_ok_and(|handle| matches!(handle.as_raw(), RawWindowHandle::Wayland(_)))
    }

    #[cfg(target_os = "linux")]
    fn limit_prompt(&self) {
        let weak = self.weak();
        self.device_prompt.timer.start(
            slint::TimerMode::SingleShot,
            Duration::from_secs(120),
            move || {
                if let Some(c) = weak.upgrade() {
                    c.cancel_device_prompt();
                }
            },
        );
    }

    pub(super) fn finish_pin(&self, accept: bool) {
        let app = self.app();
        if !app.get_pin_open() {
            return;
        }
        let pin = if accept {
            let mut state = self.state.borrow_mut();
            let pin = &state.secrets[field::DEVICE_PIN];
            if vault_core::ItemGuard::check_secret(vault_core::GuardCheck::Pin, pin.as_str())
                .is_err()
                || (app.get_pin_enrolling() && !pin.matches(&state.secrets[field::DEVICE_REPEAT]))
            {
                app.set_pin_invalid(true);
                return;
            }
            Some(std::mem::take(&mut state.secrets[field::DEVICE_PIN]))
        } else {
            None
        };
        self.device_prompt.timer.stop();
        app.set_pin_open(false);
        app.set_pin_invalid(false);
        self.clear_secret(field::DEVICE_PIN);
        self.clear_secret(field::DEVICE_REPEAT);
        let reply = self.device_prompt.reply.borrow_mut().take();
        if let (Some(reply), Some(pin)) = (reply, pin) {
            let _ = reply.try_send(Asked::Typed(pin));
        }
    }

    pub(super) fn cancel_device_prompt(&self) {
        self.finish_pin(false);
    }
}

/// The TPM's request for a PIN (on its worker thread): on the secure screen where there is
/// one, falling back to the app's dialog when the screen can't be shown.
#[cfg(target_os = "linux")]
fn ask_pin(id: &str, enrolling: bool) -> Option<SecretBuffer> {
    match ask_pin_where(id, enrolling, true)? {
        Asked::Typed(pin) => Some(pin),
        Asked::Screen(words) => match pin_on_screen(&words, enrolling) {
            Ok(pin) => pin,
            Err(_) => match ask_pin_where(id, enrolling, false)? {
                Asked::Typed(pin) => Some(pin),
                Asked::Screen(_) => None,
            },
        },
    }
}

/// Asks the UI thread whether a PIN may be asked now (the same vault, the screen expecting
/// it), and either opens the app's dialog and waits for it or, with `screen` and a secure
/// screen on this computer, answers with that screen's words.
#[cfg(target_os = "linux")]
fn ask_pin_where(id: &str, enrolling: bool, screen: bool) -> Option<Asked> {
    let items = id.ends_with("-items");
    let vault = id.strip_suffix("-items").unwrap_or(id).to_owned();
    let (reply, result) = mpsc::sync_channel(1);
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    slint::invoke_from_event_loop(move || {
        let Some(c) = super::CURRENT.with(|c| c.borrow().upgrade()) else {
            return;
        };
        let app = c.app();
        if std::time::Instant::now() >= deadline
            || app.get_vault_id() != vault.as_str()
            || !c.wayland_window()
            || app.get_pin_open()
            || (app.get_screen() != Screen::Vault
                && (enrolling
                    || items
                    || app.get_screen() != Screen::Unlock
                    || !app.get_quick_waiting()))
        {
            return;
        }
        use slint::ComponentHandle;
        c.hide_shown_secrets();
        if screen
            && app
                .global::<crate::ui::DesktopPlatform>()
                .get_secure_screen()
        {
            let messages = app.global::<crate::ui::Messages>();
            let word = |part| {
                messages
                    .invoke_secure_pin(part, enrolling, items)
                    .to_string()
            };
            let words = PinWords {
                title: word(0),
                lead: word(1),
                keys: word(2),
                caps: messages.invoke_secure_prompt(3).to_string(),
                again_title: word(3),
                again_lead: word(4),
                invalid: word(5),
                mismatch: word(6),
            };
            let _ = reply.try_send(Asked::Screen(Box::new(words)));
            return;
        }
        // A vault operation may currently hold the session off-thread. Show
        // the window without rebuilding item details from an absent session.
        if app.show().is_err() {
            return;
        }
        c.bring_to_front();
        c.clear_secret(field::DEVICE_PIN);
        c.clear_secret(field::DEVICE_REPEAT);
        *c.device_prompt.reply.borrow_mut() = Some(reply);
        app.set_pin_enrolling(enrolling);
        app.set_pin_items(items);
        app.set_pin_invalid(false);
        app.set_pin_open(true);
        c.limit_prompt();
    })
    .ok()?;
    result
        .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
        .ok()
}

/// The PIN typed on the secure screen: 4 to 12 digits, and while creating it the same
/// digits a second time; three tries, then nothing. Esc, the time limit or the keyboard
/// leaving give nothing; a screen that can't be shown is an error (the dialog asks then).
#[cfg(target_os = "linux")]
fn pin_on_screen(words: &PinWords, enrolling: bool) -> anyhow::Result<Option<SecretBuffer>> {
    use vault_platform::secure_desktop::{self, PromptWords, Prompted};
    let ask = |title: &str, lead: &str| -> anyhow::Result<Option<SecretBuffer>> {
        let prompt = PromptWords {
            title: title.to_owned(),
            lead: lead.to_owned(),
            keys: words.keys.clone(),
            caps: words.caps.clone(),
            ..PromptWords::default()
        };
        Ok(match secure_desktop::ask(&prompt)? {
            Prompted::Typed(pin) => Some(pin),
            Prompted::Cancelled | Prompted::SwitchedAway => None,
        })
    };
    let mut lead = words.lead.clone();
    for _ in 0..3 {
        let Some(pin) = ask(&words.title, &lead)? else {
            return Ok(None);
        };
        if vault_core::ItemGuard::check_secret(vault_core::GuardCheck::Pin, pin.as_str()).is_err() {
            lead.clone_from(&words.invalid);
            continue;
        }
        if !enrolling {
            return Ok(Some(pin));
        }
        let Some(again) = ask(&words.again_title, &words.again_lead)? else {
            return Ok(None);
        };
        if pin.matches(&again) {
            return Ok(Some(pin));
        }
        lead.clone_from(&words.mismatch);
    }
    Ok(None)
}
