//! The leak watch on the phone (Settings → Security, off until turned on): once a day while the
//! vault is open, every login's password is checked against the breach service's newest data
//! (k-anonymous: 5 hex characters of its SHA-1 leave the phone, `vault_platform::leak_check`),
//! and the person is told as soon as one turns up in more breaches than before. What was found
//! is kept sealed with a vault subkey (`leak-watch-<vault id>.bin`); leaked logins are marked
//! in the list. Not in the browser preview, which uses no network.

#[cfg(target_arch = "wasm32")]
impl super::Controller {
    pub(super) fn watch_leaks(&self) {}
    pub(super) fn check_leaks_now(&self) {}
    pub(super) fn refresh_closed_watch(&self) {}
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::collections::HashSet;

    use vault_core::{ItemId, ItemKind, health::BreachQuery};
    use vault_platform::{closed_watch::ClosedWatch, leak_check::Watch};
    use web_time::Instant;
    use zeroize::Zeroizing;

    use super::super::{Controller, notice};
    use crate::{platform::files, view};

    /// While the watch is on, how often the phone looks whether a day has passed.
    const LOOK_EVERY: std::time::Duration = std::time::Duration::from_secs(60 * 60);

    /// After a save, the closed-app leak watch is written again at most this often while the
    /// vault stays open (and always when it locks).
    const CLOSED_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

    /// A closed-app leak watch made off the UI thread: its vault, how many passwords, its bytes.
    pub(in crate::controller) struct Made {
        vault_id: String,
        watched: usize,
        bytes: Zeroizing<Vec<u8>>,
    }

    /// What a check hands back: the vault it was for, each login's key and id, and the counts.
    pub(in crate::controller) struct Checked {
        vault_id: String,
        keys: Vec<(String, ItemId)>,
        found: Result<Vec<(usize, u64)>, String>,
    }

    impl Controller {
        fn watch_file(&self, vault_id: &str) -> std::path::PathBuf {
            self.folder().join(format!("leak-watch-{vault_id}.bin"))
        }

        /// Marks the logins whose password the last check found in a breach.
        fn mark_leaked(&self, watch: &Watch) {
            let leaked: HashSet<ItemId> = watch
                .counts
                .iter()
                .filter(|(_, count)| **count > 0)
                .filter_map(|(key, _)| ItemId::from_hex(key.split(':').next()?))
                .collect();
            let changed = self.state.borrow().leaked != leaked;
            self.state.borrow_mut().leaked = leaked;
            if changed {
                self.refresh_list();
            }
        }

        /// Checks when the watch is on and a day has passed since the last check; otherwise
        /// only marks what the last check found. Called at unlock and every hour while open.
        pub(in crate::controller) fn watch_leaks(&self) {
            let on = self.state.borrow().prefs.leak_watch;
            self.state.borrow_mut().watch_looked = Some(Instant::now());
            let folder = self.folder();
            let (watch, vault_id, queries) = {
                let state = self.state.borrow();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                if !on {
                    drop(state);
                    self.state.borrow_mut().leaked.clear();
                    return self.refresh_list();
                }
                let vault_id = vault.id_hex();
                let watch = files::read_any(&folder.join(format!("leak-watch-{vault_id}.bin")))
                    .map(|sealed| Watch::open(vault, &sealed))
                    .unwrap_or_default();
                let queries: Vec<(ItemId, BreachQuery)> = vault
                    .item_ids()
                    .filter_map(|id| {
                        let item = vault.get_item(&id).ok()?;
                        (item.kind == ItemKind::Login && !item.password.is_empty())
                            .then(|| (id, BreachQuery::new(&item.password)))
                    })
                    .collect();
                (watch, vault_id, queries)
            };
            self.mark_leaked(&watch);
            if !watch.due(view::now_unix()) || queries.is_empty() {
                return;
            }
            let keys: Vec<(String, ItemId)> = queries
                .iter()
                .map(|(id, query)| (Watch::key(&id.to_hex(), query), *id))
                .collect();
            let indexed: Vec<(usize, BreachQuery)> = queries
                .into_iter()
                .enumerate()
                .map(|(i, (_, query))| (i, query))
                .collect();
            let lookup = self.state.borrow().leak_batch;
            self.run_quietly(
                move || Checked {
                    vault_id,
                    keys,
                    found: lookup(&indexed),
                },
                |c, checked| c.leaks_watched(checked),
            );
        }

        fn leaks_watched(&self, checked: Checked) {
            let Ok(found) = checked.found else {
                return; // no network now: the next hour's look tries again
            };
            let mut watch = {
                let state = self.state.borrow();
                let Some(vault) = state
                    .vault
                    .as_ref()
                    .filter(|v| v.id_hex() == checked.vault_id)
                else {
                    return;
                };
                files::read_any(&self.watch_file(&checked.vault_id))
                    .map(|sealed| Watch::open(vault, &sealed))
                    .unwrap_or_default()
            };
            let counts: Vec<(String, u64)> = found
                .iter()
                .filter_map(|(i, count)| Some((checked.keys.get(*i)?.0.clone(), *count)))
                .collect();
            let newly = watch.record(&counts, view::now_unix());
            let sealed = {
                let state = self.state.borrow();
                state.vault.as_ref().and_then(|vault| watch.seal(vault))
            };
            if let Some(sealed) = sealed {
                let _ = files::write_atomic(&self.watch_file(&checked.vault_id), &sealed);
            }
            self.mark_leaked(&watch);
            // The closed-app watch starts from these counts, so it doesn't tell them again.
            self.state.borrow_mut().closed_dirty = true;
            if !newly.is_empty() {
                self.notify(notice::LEAKS_NEW, &newly.len().to_string());
            }
        }

        /// Writes the open vault's closed-app leak watch (Settings → Notifications): its strong
        /// passwords' 52-bit hashes with the open watch's counts, sealed by the phone
        /// (`System::keep_closed_watch`). At unlock (a fresh 14 days, nothing told yet), when
        /// the switch is turned on, and after changes (a save, the open watch's findings) at
        /// most every [`CLOSED_EVERY`] and at lock. The strength estimates run off the UI
        /// thread.
        pub(in crate::controller) fn refresh_closed_watch(&self) {
            if !self.system().notifies() || !self.state.borrow().prefs.leaks_notified() {
                return;
            }
            let folder = self.folder();
            let (vault_id, logins, checked_at) = {
                let state = self.state.borrow();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                let vault_id = vault.id_hex();
                let known = files::read_any(&folder.join(format!("leak-watch-{vault_id}.bin")))
                    .map(|sealed| Watch::open(vault, &sealed))
                    .unwrap_or_default();
                let logins = ClosedWatch::logins(vault, &known);
                (vault_id, logins, known.checked_at)
            };
            {
                let mut state = self.state.borrow_mut();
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
                        watched: watch.len(),
                        bytes: watch.to_bytes(),
                    }
                },
                |c, made| c.closed_watch_made(made),
            );
        }

        fn closed_watch_made(&self, made: Made) {
            // Turned off meanwhile: nothing is kept.
            if !self.state.borrow().prefs.leaks_notified() {
                return;
            }
            let kept = self
                .system()
                .keep_closed_watch(&made.vault_id, Some(&made.bytes));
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

        /// Password health's "Check": every saved login's password now, whether or not the
        /// watch is on or due. What it finds is kept and marked as the watch's own findings are,
        /// and the person hears how it went.
        pub(in crate::controller) fn check_leaks_now(&self) {
            if self.app().get_health_checking() {
                return;
            }
            let (vault_id, queries) = {
                let state = self.state.borrow();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                let queries: Vec<(ItemId, BreachQuery)> = vault
                    .item_ids()
                    .filter_map(|id| {
                        let item = vault.get_item(&id).ok()?;
                        (item.kind == ItemKind::Login && !item.password.is_empty())
                            .then(|| (id, BreachQuery::new(&item.password)))
                    })
                    .collect();
                (vault.id_hex(), queries)
            };
            if queries.is_empty() {
                return self.notify(notice::LEAKS_NONE, "");
            }
            let keys: Vec<(String, ItemId)> = queries
                .iter()
                .map(|(id, query)| (Watch::key(&id.to_hex(), query), *id))
                .collect();
            let indexed: Vec<(usize, BreachQuery)> = queries
                .into_iter()
                .enumerate()
                .map(|(i, (_, query))| (i, query))
                .collect();
            let lookup = self.state.borrow().leak_batch;
            self.app().set_health_checking(true);
            self.run_quietly(
                move || Checked {
                    vault_id,
                    keys,
                    found: lookup(&indexed),
                },
                |c, checked| c.leaks_checked_now(checked),
            );
        }

        fn leaks_checked_now(&self, checked: Checked) {
            self.app().set_health_checking(false);
            if let Err(detail) = &checked.found {
                return self.notify(notice::LEAK_CHECK_FAILED, detail);
            }
            let notices = self.app().get_notice_code();
            self.leaks_watched(checked);
            let leaked = self.state.borrow().leaked.len();
            // Newly leaked ones were told already (`leaks_watched`).
            if self.app().get_notice_code() == notices || notices == notice::LEAKS_NEW {
                if leaked == 0 {
                    self.notify(notice::LEAKS_NONE, "");
                } else {
                    self.notify(notice::LEAKS_FOUND, &leaked.to_string());
                }
            }
            self.refresh_health();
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
    pub(super) fn closed_watch_on_lock(&self) {}
}
