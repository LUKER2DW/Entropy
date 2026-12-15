//! The phone's leak watch while the app is closed (docs/MOBILE.md, "Notifications"): what a
//! background job needs to notice that a saved password turned up in a new data breach without
//! the vault, and nothing more.
//!
//! For each **strong** login password ([`MIN_GUESSES_LOG10`]) it keeps 52 bits of its SHA-1 (the
//! 5 hex characters the range request sends, and the next 8, `BreachQuery::short_suffix`) and how
//! often the breach service last listed it. No item id, title, site or folder: the file can't
//! say which login a password belongs to, and two logins sharing a password are kept once. A
//! weak or guessable password stays out, so a dictionary run against the file finds nothing; it
//! is checked while the app is open, as before (`leak_check::Watch`).
//!
//! This module makes and reads the plain bytes ([`ClosedWatch::to_bytes`]). On the phone they
//! are sealed with a key of Android's Keystore that works only while the phone is unlocked
//! (`Background.java`), written by the app only while the vault is open, and deleted with that
//! key when the switch is turned off, the vault is removed, or after [`EXPIRES_AFTER`] without
//! the app being opened.

use std::collections::BTreeMap;

use vault_core::{
    ItemKind, Vault,
    health::{self, BreachQuery, SHORT_SUFFIX_LEN},
};
use zeroize::{Zeroize, Zeroizing};

use crate::leak_check::Watch;

/// The layout of [`ClosedWatch::to_bytes`]: anything else fails closed.
pub const VERSION: u8 = 1;

/// The fewest guesses (log10 of zxcvbn's estimate) a password needs to be watched while the app
/// is closed: 10^18, about 2^60. A brute force over that many SHA-1s is months of one graphics
/// card, and leaves some 2^8 candidates for each 52 bits kept, so the file alone doesn't give a
/// password back. The app's generated passwords (20 characters) are well above it.
pub const MIN_GUESSES_LOG10: f64 = 18.0;

/// Fourteen days without the app being opened: the background job deletes the file and its key
/// and stops looking, until the next unlock writes a fresh one.
pub const EXPIRES_AFTER: i64 = 14 * 24 * 60 * 60;

/// How often a whole pass over the watched passwords is made: twice a day, daily (the
/// default), weekly (Settings → Notifications).
pub const CHECK_EVERY: [i64; 3] = [12 * 60 * 60, 24 * 60 * 60, 7 * 24 * 60 * 60];

/// The most distinct prefixes asked in one run of the background job: a large vault is
/// checked over a few runs, each well inside the time Android gives a job.
pub const PREFIXES_PER_RUN: usize = 40;

/// The most passwords one file keeps.
const MAX_ENTRIES: usize = 100_000;

/// The hex characters kept of each SHA-1: the prefix and the short suffix.
const TAG_LEN: usize = 5 + SHORT_SUFFIX_LEN;

/// Version, opened at, boot clock then, last whole pass, where the pass stands, how many found
/// since the app was opened, how many passwords.
const HEADER_LEN: usize = 1 + 8 + 8 + 8 + 4 + 4 + 4;
const ENTRY_LEN: usize = TAG_LEN + 4;

/// The file's bytes are not a closed watch of this version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Damaged;

impl std::fmt::Display for Damaged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the closed-app leak watch is damaged or of another version")
    }
}

impl std::error::Error for Damaged {}

#[derive(Clone, PartialEq, Eq)]
struct Entry {
    /// Upper-case hex: 5 of the prefix, then the short suffix.
    tag: [u8; TAG_LEN],
    /// How often the service listed it last (0: not found).
    count: u32,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.tag.zeroize();
    }
}

/// What the background job needs to notice new leaks: see the module's documentation.
#[derive(Clone, PartialEq, Eq)]
pub struct ClosedWatch {
    /// When the app wrote it (Unix seconds), and the phone's boot clock then (-1 unknown).
    opened_at: i64,
    opened_boot: i64,
    /// When the last whole pass ended (Unix seconds, 0 never), and the entry the pass under way
    /// goes on from (0: none under way).
    checked_at: i64,
    cursor: u32,
    /// How many passwords were found in new leaks since the app wrote it: the notification's
    /// number.
    alerted: u32,
    entries: Vec<Entry>,
}

/// One login's password, read from the open vault for [`ClosedWatch::from_logins`] (quick, on
/// the app's thread); the slow strength estimate is made there, off it.
pub struct Login {
    password: Zeroizing<String>,
    context: Vec<String>,
    count: u32,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login").finish_non_exhaustive()
    }
}

/// What one run of the background job did ([`ClosedWatch::run`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ran {
    /// Prefixes asked.
    pub asked: usize,
    /// Passwords found in more breaches than before.
    pub newly: usize,
    /// A request failed: the pass goes on from the same place next time.
    pub failed: bool,
}

impl std::fmt::Debug for ClosedWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClosedWatch")
            .field("opened_at", &self.opened_at)
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl ClosedWatch {
    /// The strong login passwords of the open `vault`, with the counts the open watch (`known`)
    /// last found for them (0 where it has none), in a random order. `now` and `boot` (the
    /// phone's boot clock) start the [`EXPIRES_AFTER`] count. A login whose secrets wait for the
    /// item lock is left out: its password isn't read.
    pub fn from_vault(vault: &Vault, known: &Watch, now: i64, boot: Option<i64>) -> Self {
        Self::from_logins(
            Self::logins(vault, known),
            known.last_update().unwrap_or_default(),
            now,
            boot,
        )
    }

    /// Every login's password of the open `vault` with the count `known` has for it: the quick
    /// half of [`ClosedWatch::from_vault`].
    pub fn logins(vault: &Vault, known: &Watch) -> Vec<Login> {
        let mut logins = Vec::new();
        for id in vault.item_ids() {
            let Ok(item) = vault.get_item(&id) else {
                continue;
            };
            if item.kind != ItemKind::Login
                || !item.is_active()
                || item.is_locked()
                || vault.guards(&item)
                || item.password.is_empty()
            {
                continue;
            }
            let count = known
                .current_count(vault, &id)
                .map_or(0, |count| u32::try_from(count).unwrap_or(u32::MAX));
            logins.push(Login {
                password: Zeroizing::new(item.password.to_string()),
                context: health::context_words(&item)
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                count,
            });
        }
        logins
    }

    /// The slow half of [`ClosedWatch::from_vault`]: keeps the strong ones. `checked_at` is when
    /// the open watch last checked them all (the next pass is counted from it).
    pub fn from_logins(logins: Vec<Login>, checked_at: i64, now: i64, boot: Option<i64>) -> Self {
        let mut tags: BTreeMap<[u8; TAG_LEN], u32> = BTreeMap::new();
        for login in logins {
            let context: Vec<&str> = login.context.iter().map(String::as_str).collect();
            if health::strength(&login.password, &context).guesses_log10() < MIN_GUESSES_LOG10 {
                continue;
            }
            let tag = tag_of(&BreachQuery::new(&login.password));
            let kept = tags.entry(tag).or_insert(0);
            *kept = (*kept).max(login.count);
        }
        let mut entries: Vec<Entry> = std::mem::take(&mut tags)
            .into_iter()
            .map(|(tag, count)| Entry { tag, count })
            .collect();
        shuffle(&mut entries);
        Self {
            opened_at: now,
            opened_boot: boot.unwrap_or(-1),
            checked_at,
            cursor: 0,
            alerted: 0,
            entries,
        }
    }

    /// How many passwords it watches.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// When the app wrote it (Unix seconds).
    pub fn opened_at(&self) -> i64 {
        self.opened_at
    }

    /// How many passwords were found in new leaks since the app wrote it.
    pub fn alerted(&self) -> u32 {
        self.alerted
    }

    /// Whether a run has something to do: a pass is under way, or `every` seconds have passed
    /// since the last one ended (a clock set back counts as due, so a wrong date never stops
    /// the watch).
    pub fn due(&self, now: i64, every: i64) -> bool {
        !self.entries.is_empty()
            && (self.cursor != 0
                || self.checked_at == 0
                || now < self.checked_at
                || now.saturating_sub(self.checked_at) >= every)
    }

    /// One run of the background job: at most `max` prefixes of the pass under way, each asked
    /// through `lookup` (the breach service's range request), the counts folded in. A failed
    /// request ends the run; the pass goes on from the same place next time.
    pub fn run(
        &mut self,
        now: i64,
        max: usize,
        mut lookup: impl FnMut(&str) -> Result<String, String>,
    ) -> Ran {
        let cursor = usize::try_from(self.cursor).unwrap_or(0);
        let (prefixes, next) = self.batch(cursor, max);
        let mut ran = Ran {
            asked: 0,
            newly: 0,
            failed: false,
        };
        for prefix in &prefixes {
            match lookup(prefix) {
                Ok(response) => {
                    ran.asked += 1;
                    ran.newly += self.record(prefix, &response);
                }
                Err(_) => {
                    ran.failed = true;
                    break;
                }
            }
        }
        self.alerted = self
            .alerted
            .saturating_add(u32::try_from(ran.newly).unwrap_or(u32::MAX));
        if !ran.failed {
            self.cursor = u32::try_from(next).unwrap_or(0);
            if next == 0 {
                self.checked_at = now;
            }
        }
        ran
    }

    /// Its bytes, sized exactly: version, when it was written, then each password's 13 hex
    /// characters and count.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.byte_len()));
        out.push(VERSION);
        out.extend_from_slice(&self.opened_at.to_le_bytes());
        out.extend_from_slice(&self.opened_boot.to_le_bytes());
        out.extend_from_slice(&self.checked_at.to_le_bytes());
        out.extend_from_slice(&self.cursor.to_le_bytes());
        out.extend_from_slice(&self.alerted.to_le_bytes());
        let count = u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&count.to_le_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.tag);
            out.extend_from_slice(&entry.count.to_le_bytes());
        }
        out
    }

    /// The length of [`ClosedWatch::to_bytes`]: it never changes with the counts, so the
    /// background job writes its update over the bytes it was given.
    pub fn byte_len(&self) -> usize {
        HEADER_LEN + self.entries.len() * ENTRY_LEN
    }

    /// Reads [`ClosedWatch::to_bytes`]; another version, another length or a character that
    /// isn't upper-case hex is [`Damaged`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Damaged> {
        if bytes.len() < HEADER_LEN || bytes[0] != VERSION {
            return Err(Damaged);
        }
        let number = |at: usize| -> i64 {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[at..at + 8]);
            i64::from_le_bytes(raw)
        };
        let small = |at: usize| -> u32 {
            let mut raw = [0u8; 4];
            raw.copy_from_slice(&bytes[at..at + 4]);
            u32::from_le_bytes(raw)
        };
        let opened_at = number(1);
        let opened_boot = number(9);
        let checked_at = number(17);
        let cursor = small(25);
        let alerted = small(29);
        let count = usize::try_from(small(33)).map_err(|_| Damaged)?;
        if count > MAX_ENTRIES || bytes.len() != HEADER_LEN + count * ENTRY_LEN {
            return Err(Damaged);
        }
        let mut entries = Vec::with_capacity(count);
        for at in (HEADER_LEN..bytes.len()).step_by(ENTRY_LEN) {
            let mut tag = [0u8; TAG_LEN];
            tag.copy_from_slice(&bytes[at..at + TAG_LEN]);
            if !tag
                .iter()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(b))
            {
                return Err(Damaged);
            }
            entries.push(Entry {
                tag,
                count: small(at + TAG_LEN),
            });
        }
        if usize::try_from(cursor).map_or(true, |cursor| cursor > count) {
            return Err(Damaged);
        }
        Ok(Self {
            opened_at,
            opened_boot,
            checked_at,
            cursor,
            alerted,
            entries,
        })
    }

    /// Whether [`EXPIRES_AFTER`] has passed since the app wrote it, by the wall clock or by the
    /// boot clock (when the phone hasn't restarted since): either one is enough, so a clock set
    /// back doesn't keep the file alive while the boot clock runs.
    pub fn expired(&self, now: i64, boot: Option<i64>) -> bool {
        let wall = now.saturating_sub(self.opened_at).max(0);
        let since_boot = match boot {
            Some(boot) if self.opened_boot >= 0 && boot >= self.opened_boot => {
                boot - self.opened_boot
            }
            _ => 0,
        };
        wall.max(since_boot) >= EXPIRES_AFTER
    }

    /// The prefixes to ask next, starting at entry `cursor`: at most `max` distinct ones, in a
    /// random order, and where the next run starts (0 once the pass is over).
    fn batch(&self, cursor: usize, max: usize) -> (Vec<String>, usize) {
        let mut prefixes: Vec<String> = Vec::new();
        let mut at = cursor.min(self.entries.len());
        while at < self.entries.len() {
            let prefix = prefix_of(&self.entries[at]);
            if !prefixes.contains(&prefix) {
                if prefixes.len() == max {
                    break;
                }
                prefixes.push(prefix);
            }
            at += 1;
        }
        shuffle(&mut prefixes);
        let next = if at >= self.entries.len() { 0 } else { at };
        (prefixes, next)
    }

    /// Folds in the service's answer for `prefix` (`SUFFIX:COUNT` lines, padding with a count of
    /// 0 ignored): returns how many watched passwords it lists more often than before (every
    /// one it lists at all, the first time). A password the service lists less often now keeps
    /// the new count and says nothing.
    pub fn record(&mut self, prefix: &str, response: &str) -> usize {
        let mut newly = 0;
        for entry in &mut self.entries {
            if !entry.tag[..5].eq_ignore_ascii_case(prefix.as_bytes()) {
                continue;
            }
            let short = &entry.tag[5..];
            let found = response
                .lines()
                .filter_map(|line| line.trim().split_once(':'))
                .filter(|(suffix, _)| {
                    suffix.len() >= SHORT_SUFFIX_LEN
                        && suffix.as_bytes()[..SHORT_SUFFIX_LEN].eq_ignore_ascii_case(short)
                })
                .filter_map(|(_, count)| count.trim().parse::<u64>().ok())
                .max()
                .map_or(0, |count| u32::try_from(count).unwrap_or(u32::MAX));
            if found > entry.count {
                newly += 1;
            }
            entry.count = found;
        }
        newly
    }

    /// Writes [`ClosedWatch::to_bytes`] over `out`, which holds the bytes it was read from
    /// (same length); `false` when it doesn't fit.
    pub fn write_over(&self, out: &mut [u8]) -> bool {
        let bytes = self.to_bytes();
        if bytes.len() != out.len() {
            return false;
        }
        out.copy_from_slice(&bytes);
        true
    }
}

fn tag_of(query: &BreachQuery) -> [u8; TAG_LEN] {
    let mut tag = [0u8; TAG_LEN];
    tag[..5].copy_from_slice(query.prefix().as_bytes());
    tag[5..].copy_from_slice(query.short_suffix().as_bytes());
    tag.make_ascii_uppercase();
    tag
}

fn prefix_of(entry: &Entry) -> String {
    String::from_utf8_lossy(&entry.tag[..5]).into_owned()
}

/// Fisher–Yates with the system's randomness (left as it is if that fails: the order then
/// only follows the tags, which say nothing of the items either).
fn shuffle<T>(items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let mut raw = [0u8; 8];
        if getrandom::fill(&mut raw).is_err() {
            return;
        }
        let j = usize::try_from(u64::from_le_bytes(raw) % (i as u64 + 1)).unwrap_or(0);
        items.swap(i, j);
    }
}

#[cfg(test)]
mod tests {
    use vault_core::{ItemData, KdfParams, SecretKey};

    use super::*;

    const STRONG: &str = "q7#Vb!2xLp9$Rt4@Wm8&Zk3^";
    const ALSO_STRONG: &str = "Hn5*Jd8!Ys2#Qf6%Lw9@Pc4&";

    fn vault_with(passwords: &[(&str, &str)]) -> Vault {
        let mut vault = Vault::create(
            "test master password",
            &SecretKey::generate().unwrap(),
            None,
            KdfParams::minimum().unwrap(),
        )
        .unwrap();
        for (title, password) in passwords {
            let mut item = ItemData::new(ItemKind::Login, title);
            item.username = "someone@example.com".into();
            item.password = (*password).into();
            item.urls = vec![format!("https://{title}.example")];
            vault.add_item(&item).unwrap();
        }
        vault
    }

    fn answer_for(password: &str, count: u64) -> String {
        let query = BreachQuery::new(password);
        // The service lists the 35 characters after the prefix; only the first 8 are kept.
        let full = sha1_suffix(password);
        assert!(full.starts_with(query.short_suffix()));
        format!(
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{full}:{count}\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n"
        )
    }

    fn sha1_suffix(password: &str) -> String {
        sha1_hex(password)[5..].to_owned()
    }

    fn sha1_hex(text: &str) -> String {
        use sha1::{Digest, Sha1};
        Sha1::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect()
    }

    #[test]
    fn a_trashed_login_is_removed_from_background_checks() {
        let mut vault = vault_with(&[("bank", STRONG)]);
        let id = vault.item_ids().next().unwrap();
        let known = Watch::default();
        assert_eq!(ClosedWatch::logins(&vault, &known).len(), 1);
        vault.trash_item(&id).unwrap();
        assert!(ClosedWatch::logins(&vault, &known).is_empty());
    }

    #[test]
    fn only_strong_passwords_are_kept_once_and_nothing_of_the_items() {
        let vault = vault_with(&[
            ("bank", STRONG),
            ("mail", STRONG),
            ("shop", ALSO_STRONG),
            ("forum", "password1"),
            ("game", "Summer2024!"),
            ("news", "correcthorse"),
        ]);
        let watch = ClosedWatch::from_vault(&vault, &Watch::default(), 1_000, Some(50));
        assert_eq!(
            watch.len(),
            2,
            "the weak ones are out, the shared one is kept once"
        );
        let bytes = watch.to_bytes();
        assert_eq!(bytes.len(), watch.byte_len());
        let text = String::from_utf8_lossy(&bytes);
        for word in [
            "bank",
            "mail",
            "shop",
            "forum",
            "someone",
            "example",
            "password1",
        ] {
            assert!(!text.contains(word), "{word} is in the file");
        }
        for id in vault.item_ids() {
            assert!(!text.contains(&id.to_hex()), "an item id is in the file");
        }
        for weak in ["password1", "Summer2024!", "correcthorse"] {
            let query = BreachQuery::new(weak);
            let tag = format!("{}{}", query.prefix(), query.short_suffix());
            assert!(
                !text.contains(&tag),
                "a weak password's hash is in the file"
            );
        }
        assert!(!format!("{watch:?}").contains(BreachQuery::new(STRONG).prefix()));
    }

    #[test]
    fn the_bytes_round_trip_and_anything_else_fails_closed() {
        let vault = vault_with(&[("bank", STRONG), ("shop", ALSO_STRONG)]);
        let watch = ClosedWatch::from_vault(&vault, &Watch::default(), 1_000, Some(50));
        let bytes = watch.to_bytes();
        assert_eq!(ClosedWatch::from_bytes(&bytes).unwrap(), watch);

        let mut other_version = bytes.to_vec();
        other_version[0] = VERSION + 1;
        assert_eq!(ClosedWatch::from_bytes(&other_version), Err(Damaged));
        assert_eq!(
            ClosedWatch::from_bytes(&bytes[..bytes.len() - 1]),
            Err(Damaged)
        );
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert_eq!(ClosedWatch::from_bytes(&longer), Err(Damaged));
        let mut not_hex = bytes.to_vec();
        not_hex[HEADER_LEN] = b'z';
        assert_eq!(ClosedWatch::from_bytes(&not_hex), Err(Damaged));
        assert_eq!(ClosedWatch::from_bytes(&[]), Err(Damaged));
        let mut too_many = bytes[..HEADER_LEN].to_vec();
        too_many[33..37].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(ClosedWatch::from_bytes(&too_many), Err(Damaged));
    }

    #[test]
    fn a_new_leak_is_told_once_and_the_bytes_keep_their_length() {
        let vault = vault_with(&[("bank", STRONG), ("shop", ALSO_STRONG)]);
        let mut known = Watch::default();
        // The open watch saw the shop's password in 3 breaches already.
        let scan = known.scan(&vault, false, true, 900);
        let answers = scan.run(
            Some(|queries| {
                let shop = BreachQuery::new(ALSO_STRONG);
                Ok(queries
                    .iter()
                    .map(|(i, q)| (*i, if q.prefix() == shop.prefix() { 3 } else { 0 }))
                    .collect())
            }),
            |_| {},
        );
        known.record(&vault, &answers, 900);
        let mut watch = ClosedWatch::from_vault(&vault, &known, 1_000, None);
        let mut bytes = watch.to_bytes().to_vec();

        let bank = BreachQuery::new(STRONG);
        let shop = BreachQuery::new(ALSO_STRONG);
        assert_eq!(
            watch.record(bank.prefix(), "0018A45C4D1DEF81644B54AB7F969B88D65:2\r\n"),
            0
        );
        assert_eq!(
            watch.record(shop.prefix(), &answer_for(ALSO_STRONG, 3)),
            0,
            "known already"
        );
        assert_eq!(
            watch.record(bank.prefix(), &answer_for(STRONG, 7)),
            1,
            "new"
        );
        assert_eq!(
            watch.record(bank.prefix(), &answer_for(STRONG, 7)),
            0,
            "told once"
        );
        assert_eq!(
            watch.record(shop.prefix(), &answer_for(ALSO_STRONG, 4)),
            1,
            "one more breach"
        );
        assert_eq!(
            watch.record(shop.prefix(), &answer_for(ALSO_STRONG, 2)),
            0,
            "fewer: quiet"
        );

        assert!(watch.write_over(&mut bytes));
        assert_eq!(ClosedWatch::from_bytes(&bytes).unwrap(), watch);
        assert!(!watch.write_over(&mut bytes[1..]));
    }

    #[test]
    fn no_false_alarm_over_many_random_passwords() {
        let vault = vault_with(&[("bank", STRONG), ("shop", ALSO_STRONG)]);
        let mut watch = ClosedWatch::from_vault(&vault, &Watch::default(), 1_000, None);
        // Answers full of other passwords' suffixes in the same ranges.
        for prefix in [BreachQuery::new(STRONG), BreachQuery::new(ALSO_STRONG)]
            .iter()
            .map(|query| query.prefix().to_owned())
        {
            let mut response = String::new();
            for n in 0..5_000u32 {
                let suffix = &sha1_hex(&format!("other password {n}"))[5..];
                response.push_str(&format!("{suffix}:{}\r\n", n + 1));
            }
            assert_eq!(watch.record(&prefix, &response), 0);
        }
    }

    #[test]
    fn a_pass_goes_over_every_prefix_in_batches() {
        let passwords: Vec<String> = (0..25)
            .map(|n| {
                format!(
                    "{STRONG}{n}#{}",
                    ALSO_STRONG.chars().rev().collect::<String>()
                )
            })
            .collect();
        let named: Vec<(String, &str)> = passwords
            .iter()
            .enumerate()
            .map(|(n, p)| (format!("site{n}"), p.as_str()))
            .collect();
        let pairs: Vec<(&str, &str)> = named.iter().map(|(t, p)| (t.as_str(), *p)).collect();
        let vault = vault_with(&pairs);
        let watch = ClosedWatch::from_vault(&vault, &Watch::default(), 1_000, None);
        assert_eq!(watch.len(), 25);
        let mut asked = Vec::new();
        let mut cursor = 0;
        let mut runs = 0;
        loop {
            let (prefixes, next) = watch.batch(cursor, 10);
            assert!(prefixes.len() <= 10);
            asked.extend(prefixes);
            runs += 1;
            if next == 0 {
                break;
            }
            cursor = next;
        }
        assert!(runs >= 3);
        let mut expected: Vec<String> = passwords
            .iter()
            .map(|p| BreachQuery::new(p).prefix().to_owned())
            .collect();
        expected.sort();
        expected.dedup();
        asked.sort();
        asked.dedup();
        assert_eq!(asked, expected, "every prefix is asked in a pass");
    }

    #[test]
    fn a_run_tells_new_leaks_and_a_failed_request_picks_up_where_it_stopped() {
        let vault = vault_with(&[("bank", STRONG), ("shop", ALSO_STRONG)]);
        let mut watch = ClosedWatch::from_vault(&vault, &Watch::default(), 1_000, None);
        let day = 24 * 60 * 60;
        assert!(watch.due(1_000, day), "never checked");
        let bank = BreachQuery::new(STRONG).prefix().to_owned();
        let leaked = |prefix: &str| -> Result<String, String> {
            Ok(if prefix == bank {
                answer_for(STRONG, 5)
            } else {
                "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n".to_owned()
            })
        };
        // One prefix a run, and the network down in the middle of the pass.
        let first = watch.run(2_000, 1, leaked);
        assert_eq!((first.asked, first.failed), (1, false));
        assert!(watch.due(2_000, day), "the pass is under way");
        let down = watch.run(2_100, 1, |_| Err("offline".into()));
        assert_eq!((down.asked, down.newly, down.failed), (0, 0, true));
        let second = watch.run(2_200, 1, leaked);
        assert_eq!(first.newly + second.newly, 1);
        assert_eq!(watch.alerted(), 1);
        assert!(!watch.due(2_200 + 3_600, day), "the pass is over");
        assert!(watch.due(2_200 + day, day));
        // The same answers again: nothing new.
        let again = watch.run(2_200 + day, 10, leaked);
        assert_eq!((again.asked, again.newly), (2, 0));
        assert_eq!(watch.alerted(), 1);
        let bytes = watch.to_bytes();
        assert_eq!(ClosedWatch::from_bytes(&bytes).unwrap(), watch);
        assert!(
            !ClosedWatch::default_empty().due(0, day),
            "nothing to watch"
        );
    }

    impl ClosedWatch {
        fn default_empty() -> Self {
            Self::from_logins(Vec::new(), 0, 0, None)
        }
    }

    #[test]
    fn it_expires_after_fourteen_days_by_either_clock() {
        let watch = ClosedWatch::from_vault(
            &vault_with(&[("bank", STRONG)]),
            &Watch::default(),
            1_000_000,
            Some(500),
        );
        let day = 24 * 60 * 60;
        assert!(!watch.expired(1_000_000 + 13 * day, Some(500 + 13 * day)));
        assert!(
            watch.expired(1_000_000 + 14 * day, Some(500 + 13 * day)),
            "by the wall clock"
        );
        assert!(
            watch.expired(1_000_000 - 30 * day, Some(500 + 14 * day)),
            "a clock set back doesn't keep it alive while the boot clock runs"
        );
        assert!(
            !watch.expired(1_000_000 + day, Some(10)),
            "after a restart the boot clock says nothing"
        );
        assert!(watch.expired(1_000_000 + 15 * day, Some(10)));
        assert!(!watch.expired(1_000_000 + day, None));
    }
}
