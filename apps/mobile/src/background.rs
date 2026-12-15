//! The phone's checks while the app is closed (docs/MOBILE.md, "Notifications"): Android runs a
//! job about once an hour, with a network and the battery not low (`Background.java`), and it
//! asks these functions through the native library (`apps/mobile-android/src/background.rs`).
//! They answer with codes and numbers only; the job posts the notifications in the phone's
//! language, with no item, name or site in them.
//!
//! Two checks, each off until turned on in Settings → Notifications:
//!
//! - a new version of the app, from the project's releases on GitHub (a release counts only
//!   with its manifest signed, as in the app; installing stays in the app, where the person
//!   confirms). Updates from the vault's servers need the vault's sync key, which the job
//!   doesn't touch, so they are looked for only while the app is open;
//! - new leaks of strong saved passwords (`vault_platform::closed_watch`), from the sealed file
//!   the app writes while the vault is open. The job never opens the vault, never syncs and
//!   never installs anything.

use std::path::Path;

use serde::{Deserialize, Serialize};
use vault_platform::closed_watch::{CHECK_EVERY, ClosedWatch, PREFIXES_PER_RUN};

use crate::{platform::files, prefs::Prefs};

/// How often GitHub is asked for a new version while the app is closed.
pub const UPDATE_EVERY: i64 = 12 * 60 * 60;

/// The job's own notes, next to the phone's settings: when GitHub was last asked and which
/// version was told. Nothing secret.
const STATE_FILE: &str = "background.json";

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct State {
    update_asked_at: i64,
    update_told: String,
}

impl State {
    fn load(home: &Path) -> Self {
        files::read_any(&home.join(STATE_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn save(&self, home: &Path) {
        if let Ok(bytes) = serde_json::to_vec(self) {
            let _ = files::write_atomic(&home.join(STATE_FILE), &bytes);
        }
    }
}

/// What the person turned on in Settings → Notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wanted {
    /// A new version from GitHub.
    pub updates: bool,
    /// New leaks of saved passwords (the leak watch is on too).
    pub leaks: bool,
    /// Seconds between two passes over the watched passwords.
    pub leak_every: i64,
}

impl Wanted {
    pub fn of(prefs: &Prefs) -> Self {
        Self {
            updates: prefs.updates_notified(),
            leaks: prefs.leaks_notified(),
            leak_every: CHECK_EVERY[usize::from(prefs.leak_every.min(2))],
        }
    }

    /// From the phone's settings in `home`.
    pub fn read(home: &Path) -> Self {
        Self::of(&Prefs::load(&home.join("settings.json")))
    }

    /// Whether the job has anything to do.
    pub fn any(&self) -> bool {
        self.updates || self.leaks
    }
}

/// The update check: the version to tell, the first time one newer than `installed` is found
/// (`None`: not due yet, nothing newer, told already, or GitHub didn't answer). `latest` gives
/// the newest release's version, its manifest checked (`vault_platform::updates::latest`).
pub fn check_update(
    home: &Path,
    installed: &str,
    now: i64,
    latest: impl FnOnce() -> Result<String, String>,
) -> Option<String> {
    let mut state = State::load(home);
    // A clock set back counts as due.
    if state.update_asked_at != 0
        && now >= state.update_asked_at
        && now - state.update_asked_at < UPDATE_EVERY
    {
        return None;
    }
    let version = latest().ok()?;
    state.update_asked_at = now;
    let tell = vault_sync_wire::is_newer(&version, installed) && version != state.update_told;
    if tell {
        state.update_told.clone_from(&version);
    }
    state.save(home);
    tell.then_some(version)
}

/// What a leak run asks of the job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeakRun {
    /// Delete the file and its key: expired (14 days without the app), or not a watch of this
    /// version.
    Delete,
    /// Nothing done: keep the file as it is.
    Unchanged,
    /// The bytes given were rewritten: seal and keep them. With a number, notify that many
    /// passwords found in new leaks since the app was opened.
    Changed(Option<u32>),
}

/// One run of the leak watch over a vault's file (`plain`: its bytes, unsealed by the job),
/// rewritten in place. `lookup` asks the breach service for a prefix; `now` and `boot` are the
/// wall clock and the phone's boot clock.
pub fn check_leaks(
    plain: &mut [u8],
    every: i64,
    now: i64,
    boot: Option<i64>,
    lookup: impl FnMut(&str) -> Result<String, String>,
) -> LeakRun {
    let Ok(mut watch) = ClosedWatch::from_bytes(plain) else {
        return LeakRun::Delete;
    };
    if watch.expired(now, boot) {
        return LeakRun::Delete;
    }
    if !watch.due(now, every) {
        return LeakRun::Unchanged;
    }
    let ran = watch.run(now, PREFIXES_PER_RUN, lookup);
    if !watch.write_over(plain) {
        return LeakRun::Delete;
    }
    LeakRun::Changed((ran.newly > 0).then_some(watch.alerted()))
}

#[cfg(test)]
mod tests {
    use vault_core::{ItemData, ItemKind, KdfParams, SecretKey, Vault, health::BreachQuery};
    use vault_platform::leak_check::Watch;

    use super::*;

    const STRONG: &str = "q7#Vb!2xLp9$Rt4@Wm8&Zk3^";
    const DAY: i64 = 24 * 60 * 60;

    fn folder() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn what_is_wanted_follows_the_settings() {
        let mut prefs = Prefs::default();
        assert!(!Wanted::of(&prefs).any(), "everything off until turned on");
        prefs.notify_updates = true;
        assert!(Wanted::of(&prefs).updates);
        prefs.update_source = crate::prefs::UPDATES_FROM_SERVER;
        assert!(!Wanted::of(&prefs).updates, "the servers need the vault");
        prefs.notify_leaks = true;
        assert!(!Wanted::of(&prefs).leaks, "only with the leak watch on");
        prefs.leak_watch = true;
        let wanted = Wanted::of(&prefs);
        assert!(wanted.leaks);
        assert_eq!(wanted.leak_every, DAY);
        prefs.leak_every = 2;
        assert_eq!(Wanted::of(&prefs).leak_every, 7 * DAY);
        prefs.leak_every = 200;
        assert_eq!(Wanted::of(&prefs).leak_every, 7 * DAY);
    }

    #[test]
    fn a_new_version_is_told_once() {
        let home = folder();
        let home = home.path();
        let asked = std::cell::Cell::new(0);
        let github = |version: &'static str| {
            let asked = &asked;
            move || {
                asked.set(asked.get() + 1);
                Ok::<_, String>(version.to_owned())
            }
        };
        assert_eq!(check_update(home, "0.6.1", 1_000, github("0.6.1")), None);
        assert_eq!(asked.get(), 1);
        assert_eq!(
            check_update(home, "0.6.1", 1_000 + 3_600, github("0.7.0")),
            None,
            "asked again only after 12 hours"
        );
        assert_eq!(asked.get(), 1);
        assert_eq!(
            check_update(home, "0.6.1", 1_000 + UPDATE_EVERY, github("0.7.0")),
            Some("0.7.0".to_owned())
        );
        assert_eq!(
            check_update(home, "0.6.1", 1_000 + 2 * UPDATE_EVERY, github("0.7.0")),
            None,
            "told once"
        );
        assert_eq!(
            check_update(home, "0.6.1", 1_000 + 3 * UPDATE_EVERY, || Err(
                "offline".into()
            )),
            None
        );
        assert_eq!(
            check_update(home, "0.6.1", 1_000 + 3 * UPDATE_EVERY, github("0.7.1")),
            Some("0.7.1".to_owned()),
            "a failed look doesn't count as asked"
        );
        assert_eq!(
            check_update(home, "0.6.1", 5, github("0.7.2")),
            Some("0.7.2".to_owned()),
            "a clock set back counts as due"
        );
    }

    fn sealed_watch(now: i64) -> Vec<u8> {
        let mut vault = Vault::create(
            "test master password",
            &SecretKey::generate().unwrap(),
            None,
            KdfParams::minimum().unwrap(),
        )
        .unwrap();
        let mut item = ItemData::new(ItemKind::Login, "bank");
        item.password = STRONG.into();
        vault.add_item(&item).unwrap();
        ClosedWatch::from_vault(&vault, &Watch::default(), now, Some(100))
            .to_bytes()
            .to_vec()
    }

    #[test]
    fn a_leak_run_tells_rewrites_and_expires() {
        let mut plain = sealed_watch(1_000);
        let length = plain.len();
        let query = BreachQuery::new(STRONG);
        // The service's line for the password: its short suffix, then the rest of the 35.
        let full_suffix = format!("{}{}", query.short_suffix(), "0".repeat(27));
        let leaked = |_: &str| Ok::<_, String>(format!("{full_suffix}:12\r\n"));
        assert_eq!(
            check_leaks(&mut plain, DAY, 2_000, Some(200), leaked),
            LeakRun::Changed(Some(1))
        );
        assert_eq!(plain.len(), length);
        assert_eq!(
            check_leaks(&mut plain, DAY, 3_000, Some(300), leaked),
            LeakRun::Unchanged,
            "not due again for a day"
        );
        assert_eq!(
            check_leaks(&mut plain, DAY, 2_000 + DAY, Some(200 + DAY), leaked),
            LeakRun::Changed(None),
            "the same leak again says nothing"
        );
        assert_eq!(
            check_leaks(&mut plain, DAY, 1_000 + 14 * DAY, None, leaked),
            LeakRun::Delete,
            "14 days without the app"
        );
        let mut damaged = sealed_watch(1_000);
        damaged[0] ^= 0xFF;
        assert_eq!(
            check_leaks(&mut damaged, DAY, 2_000, None, leaked),
            LeakRun::Delete
        );
    }
}
