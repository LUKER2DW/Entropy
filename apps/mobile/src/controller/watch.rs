//! The leak watch on the phone (Settings â†’ Security, off until turned on): once a day while the
//! vault is open, every login's password is checked against the breach service's newest data
//! (k-anonymous: 5 hex characters of its SHA-1 leave the phone, `vault_platform::leak_check`),
//! and the person is told as soon as one turns up in more breaches than before. What was found
//! is kept sealed with a vault subkey (`leak-watch-<vault id>.bin`); leaked logins are marked
//! in the list. Not in the browser preview, which uses no network.

#[cfg(target_arch = "wasm32")]
impl super::Controller {
    pub(super) fn watch_leaks(&self) {}
    pub(super) fn check_leaks_now(&self) {}
    pub(super) fn run_leak_check(&self, _unlocked: bool) {}
    pub(super) fn refresh_closed_watch(&self) {}
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::super::{Controller, each_use::Use, notice};
    use crate::view;
    use slint::ComponentHandle;
    use vault_platform::closed_watch::ClosedWatch;
    use vault_platform::leak_check::{Answers, Watch};
    use web_time::Instant;
    use zeroize::Zeroizing;

    const LOOK_EVERY: std::time::Duration = std::time::Duration::from_secs(60 * 60);

    /// After a save, the closed-app leak watch is written again at most this often while the
    /// vault stays open (and always when it locks).
    const CLOSED_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

    /// A closed-app leak watch made off the UI thread: its vault, how many passwords, its bytes.
    pub(in crate::controller) struct Made {
        vault_id: String,
        request: std::sync::Arc<()>,
        watched: usize,
        bytes: Zeroizing<Vec<u8>>,
    }

    impl Controller {
        pub(in crate::controller) fn restore_leaks(&self) {
            let folder = self.folder();
            let mut state = self.state.borrow_mut();
            state.leak_cache = state
                .vault
                .as_ref()
                .map(|v| Watch::load(v, &folder.join(format!("leak-watch-{}.bin", v.id_hex()))))
                .unwrap_or_default();
        }

        pub(in crate::controller) fn show_cached_leaks(&self) {
            let offset = self.system().utc_offset_minutes();
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            state.leak_cache.retain_current(vault);
            state.leak_counts = state.leak_cache.counts().collect();
            self.app().set_leaks_cached(state.leak_counts.len() as i32);
            self.app().set_leaks_date(
                state
                    .leak_cache
                    .last_update()
                    .map(|at| view::date_time(at, offset))
                    .unwrap_or_default()
                    .into(),
            );
        }

        pub(in crate::controller) fn watch_leaks(&self) {
            self.state.borrow_mut().watch_looked = Some(Instant::now());
            if self.state.borrow().prefs.leak_watch {
                self.scan_leaks(false, false);
            }
        }

        /// Writes the open vault's closed-app leak watch (Settings â†’ Notifications): its strong
        /// passwords' 52-bit hashes with the open watch's counts, sealed by the phone
        /// (`System::keep_closed_watch`). At unlock (a fresh 14 days, nothing told yet), when
        /// the switch is turned on, and after changes (a save, the open watch's findings) at
        /// most every [`CLOSED_EVERY`] and at lock. The strength estimates run off the UI
        /// thread.
        pub(in crate::controller) fn refresh_closed_watch(&self) {
            if !self.system().notifies() || !self.state.borrow().prefs.leaks_notified() {
                return;
            }
            let (vault_id, logins, checked_at) = {
                let state = self.state.borrow();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                let vault_id = vault.id_hex();
                let known = &state.leak_cache;
                let logins = ClosedWatch::logins(vault, known);
                (vault_id, logins, known.last_update().unwrap_or_default())
            };
            let request = std::sync::Arc::new(());
            {
                let mut state = self.state.borrow_mut();
                state
                    .pending_watches
                    .insert(vault_id.clone(), request.clone());
                state.closed_dirty = false;
                state.closed_written = Some(Instant::now());
            }
            let now = view::now_unix();
            let boot = crate::platform::uptime_seconds();
            self.run_quietly(
                move || {
                    let watch = ClosedWatch::from_logins(logins, checked_at, now, boot);
                    Made {
                        vault_id,
                        request,
                        watched: watch.len(),
                        bytes: watch.to_bytes(),
                    }
                },
                |c, made| c.closed_watch_made(made),
            );
        }

        fn closed_watch_made(&self, made: Made) {
            {
                let mut state = self.state.borrow_mut();
                if !state.prefs.leaks_notified()
                    || state
                        .pending_watches
                        .get(&made.vault_id)
                        .is_none_or(|latest| !std::sync::Arc::ptr_eq(latest, &made.request))
                {
                    return;
                }
                state.pending_watches.remove(&made.vault_id);
            }
            let kept = self
                .system()
                .keep_closed_watch(&made.vault_id, Some(&made.bytes));
            if self
                .state
                .borrow()
                .vault
                .as_ref()
                .is_none_or(|v| v.id_hex() != made.vault_id)
            {
                return;
            }
            // -2: this phone can't keep it sealed as it should, so it keeps nothing.
            self.app().set_closed_watched(if kept {
                i32::try_from(made.watched).unwrap_or(i32::MAX)
            } else {
                -2
            });
        }

        /// The vault is about to lock: what changed since the last write goes in now.
        pub(in crate::controller) fn closed_watch_on_lock(&self) {
            if self.state.borrow().closed_dirty {
                self.refresh_closed_watch();
            }
        }

        pub(in crate::controller) fn check_leaks_now(&self) {
            if self.app().get_health_checking() {
                return;
            }
            let (closed, open_before) = {
                let state = self.state.borrow();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                let open = vault.secrets_open() || state.master_checked;
                let closed = vault.item_ids().any(|id| {
                    vault.get_item(&id).is_ok_and(|item| {
                        item.kind == vault_core::ItemKind::Login
                            && item.is_active()
                            && (item.is_locked() || (!open && vault.guards(&item)))
                    })
                });
                (closed, vault.secrets_open())
            };
            if !closed {
                return self.run_leak_check(false);
            }
            self.state.borrow_mut().leak_relock = !open_before;
            self.ask_item_lock_first(Use::CheckLeaks, self.lock_check());
        }

        pub(in crate::controller) fn run_leak_check(&self, unlocked: bool) {
            self.scan_leaks(true, unlocked);
        }

        fn scan_leaks(&self, manual: bool, unlocked: bool) {
            let app = self.app();
            let (scan, session, batch, inline) = {
                let mut state = self.state.borrow_mut();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                if !manual && (app.get_health_checking() || state.leak_relock) {
                    return;
                }
                let scan = state.leak_cache.scan(
                    vault,
                    unlocked || vault.secrets_open() || state.master_checked,
                    manual,
                    view::now_unix(),
                );
                if manual
                    && std::mem::take(&mut state.leak_relock)
                    && let Some(vault) = state.vault.as_mut()
                {
                    vault.lock_secrets();
                }
                (scan, state.session, state.leak_batch, state.inline)
            };
            if app.get_health_checking() {
                return;
            }
            if scan.is_empty() {
                if manual {
                    if scan.skipped > 0 {
                        self.notify(notice::LEAKS_SKIPPED_LOCKED, &scan.skipped.to_string());
                    } else {
                        self.notify(notice::LEAKS_NONE, "");
                    }
                }
                return;
            }
            app.set_health_checking(true);
            app.set_health_done(0);
            app.set_health_total(scan.len() as i32);
            let window = (!inline).then(|| app.as_weak());
            self.run_quietly(
                move || {
                    let answers = scan.run(batch, |done| {
                        if let Some(window) = &window {
                            let _ = window.upgrade_in_event_loop(move |app| {
                                if super::super::CURRENT
                                    .with(|c| c.borrow().upgrade())
                                    .is_some_and(|c| c.state.borrow().session == session)
                                {
                                    app.set_health_done(done as i32);
                                }
                            });
                        }
                    });
                    (session, manual, answers)
                },
                |c, (session, manual, answers)| {
                    if c.state.borrow().session == session {
                        c.leaks_finished(manual, answers)
                    }
                },
            );
        }

        fn leaks_finished(&self, manual: bool, answers: Answers) {
            let app = self.app();
            app.set_health_checking(false);
            app.set_health_total(0);
            let folder = self.folder();
            let (newly, saved) = {
                let mut state = self.state.borrow_mut();
                let state = &mut *state;
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                let newly = state.leak_cache.record(vault, &answers, view::now_unix());
                let saved = state
                    .leak_cache
                    .save(
                        vault,
                        &folder.join(format!("leak-watch-{}.bin", vault.id_hex())),
                    )
                    .is_ok();
                state.closed_dirty = true;
                (newly, saved)
            };
            self.show_cached_leaks();
            self.refresh_list();
            self.show_health();
            if !saved {
                self.notify(notice::LEAK_CHECK_FAILED, "");
            } else if let Some(detail) = answers.error {
                if manual {
                    self.notify(notice::LEAK_CHECK_FAILED, &detail);
                }
            } else if manual {
                let found = answers.positive();
                match (found, answers.skipped) {
                    (0, 0) => self.notify(notice::LEAKS_NONE, ""),
                    (0, skipped) => self.notify(notice::LEAKS_SKIPPED_LOCKED, &skipped.to_string()),
                    (found, 0) => self.notify(notice::LEAKS_FOUND, &found.to_string()),
                    (found, _) => self.notify(notice::LEAKS_FOUND_SOME_LOCKED, &found.to_string()),
                }
            } else if newly > 0 {
                self.notify(notice::LEAKS_NEW, &newly.to_string());
            }
        }

        /// The hourly look, from the once-a-second tick.
        pub(in crate::controller) fn watch_tick(&self) {
            let due = {
                let state = self.state.borrow();
                state.prefs.leak_watch
                    && state.vault.is_some()
                    && state
                        .watch_looked
                        .is_none_or(|at| at.elapsed() >= LOOK_EVERY)
            };
            if due {
                self.watch_leaks();
            }
            let closed_due = {
                let state = self.state.borrow();
                state.closed_dirty
                    && state.prefs.leaks_notified()
                    && state.vault.is_some()
                    && state
                        .closed_written
                        .is_none_or(|at| at.elapsed() >= CLOSED_EVERY)
            };
            if closed_due {
                self.refresh_closed_watch();
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
impl super::Controller {
    pub(super) fn watch_tick(&self) {}
    pub(super) fn restore_leaks(&self) {}
    pub(super) fn show_cached_leaks(&self) {}
    pub(super) fn closed_watch_on_lock(&self) {}
}
