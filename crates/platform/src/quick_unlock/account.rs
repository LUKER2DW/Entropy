//! The Linux account's password as the presence check (Settings → Security on Linux), as
//! Windows Hello is on Windows: polkit asks for it in the desktop's own authentication dialog
//! and the password is checked by PAM in polkit's helper, outside this process.
//!
//! What it protects is the same as Windows Hello's in this app (module docs of
//! `quick_unlock`): the device secret it releases is random, kept in a file sealed with the
//! vault key, read into memory only after the master password opened the vault in this run.
//! The wrapped vault key it opens is sealed the same way. A program that reads the files or
//! even the device secret opens nothing without the app's memory, which other programs of the
//! user may not read (the process is not dumpable). Each use asks: the action is `auth_self`,
//! never kept, and a system whose polkit rules would answer yes without asking is refused.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, ensure};
use vault_core::{FormerKey, Vault, memory::KeptSecret};
use zbus::{blocking::Connection, zvariant::Value};
use zeroize::Zeroizing;

use super::{DeviceVerifier, QuickUnlockError as Error, item_lock_key_id, write_alone};

/// The action the Debian package installs (`org.entropy.vault.policy`).
pub const ACTION: &str = "org.entropy.vault.confirm-user";
const POLICY: &str = "/usr/share/polkit-1/actions/org.entropy.vault.policy";
const MAX_RECORD: usize = 4096;
const MAGIC: &[u8] = b"VAD1";

fn purpose(id: &str) -> &'static str {
    if id.ends_with("-items") {
        "linux-account-items"
    } else {
        "linux-account-unlock"
    }
}

fn path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("device-account-{id}.bin"))
}

/// A file name part this may write: the vault's id in hex, with its `-items` suffix.
fn plain_id(id: &str) -> bool {
    let hex = id.strip_suffix("-items").unwrap_or(id);
    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn renewed(vault: &Vault, former: &FormerKey) {
    if let Ok(dir) = crate::install_mode::this_pc_dir() {
        let id = vault.id_hex();
        let item = item_lock_key_id(&id);
        crate::files::reseal(&path(&dir, &item), vault, former, purpose(&item));
        let _ = std::fs::remove_file(path(&dir, &id));
    }
}

/// What polkit answered.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Yes,
    /// The person closed the dialog.
    Dismissed,
    /// No, or no agent to ask with.
    No,
}

/// This process as polkit names it: its id, its start time (so a reused id is another
/// process) and its user.
fn subject() -> Result<(&'static str, HashMap<&'static str, Value<'static>>)> {
    let stat = std::fs::read_to_string("/proc/self/stat")?;
    // The program's name is in parentheses and may hold spaces: count after its end.
    let after = stat.rsplit_once(')').context("odd /proc/self/stat")?.1;
    let start: u64 = after
        .split_whitespace()
        .nth(19)
        .context("odd /proc/self/stat")?
        .parse()?;
    let uid = i32::try_from(crate::local_socket::uid())?;
    let mut details = HashMap::new();
    details.insert("pid", Value::from(std::process::id()));
    details.insert("start-time", Value::from(start));
    details.insert("uid", Value::from(uid));
    Ok(("unix-process", details))
}

/// Asks polkit about `action` for this process; `ask`: whether it may show its dialog.
fn check(action: &str, ask: bool) -> Result<(bool, bool, bool)> {
    let bus = Connection::system()?;
    let reply = bus.call_method(
        Some("org.freedesktop.PolicyKit1"),
        "/org/freedesktop/PolicyKit1/Authority",
        Some("org.freedesktop.PolicyKit1.Authority"),
        "CheckAuthorization",
        &(
            subject()?,
            action,
            HashMap::<&str, &str>::new(),
            u32::from(ask),
            "",
        ),
    )?;
    let (authorized, challenge, details): (bool, bool, HashMap<String, String>) =
        reply.body().deserialize()?;
    let dismissed = details.get("polkit.dismissed").is_some_and(|v| v == "true");
    Ok((authorized, challenge, dismissed))
}

/// The person types their password in polkit's dialog. Refused unless polkit would have
/// asked: a rule that says yes without a password is no presence check.
fn confirm(mut authorize: impl FnMut(bool) -> Result<(bool, bool, bool)>) -> Result<Answer> {
    ensure!(
        authorize(false)? == (false, true, false),
        "polkit did not require a fresh challenge for {ACTION}"
    );
    Ok(match authorize(true)? {
        (true, false, false) => Answer::Yes,
        (false, _, true) => Answer::Dismissed,
        _ => Answer::No,
    })
}

#[derive(Debug, Default)]
pub struct Account {
    secrets: Mutex<HashMap<String, KeptSecret>>,
    dir: Option<PathBuf>,
}

impl Account {
    pub fn new() -> Self {
        Self {
            secrets: Mutex::default(),
            dir: crate::install_mode::this_pc_dir().ok(),
        }
    }

    /// Whether `id` has a device secret here (set up, and read since the vault opened).
    pub fn holds(&self, id: &str) -> bool {
        self.secrets.lock().is_ok_and(|map| map.contains_key(id))
    }

    fn read(&self, vault: &Vault, id: &str) -> Option<KeptSecret> {
        let bytes = crate::files::read_limited(&path(self.dir.as_ref()?, id), MAX_RECORD).ok()?;
        let plain = vault.open_local(purpose(id), &bytes).ok()?;
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(plain.strip_prefix(MAGIC).filter(|rest| rest.len() == 32)?);
        Some(KeptSecret::new(secret))
    }

    fn asked(&self) -> Result<(), Error> {
        match confirm(|ask| check(ACTION, ask)) {
            Ok(Answer::Yes) => Ok(()),
            Ok(Answer::Dismissed) => Err(Error::Cancelled),
            Ok(Answer::No) => Err(Error::Failed("polkit".into())),
            Err(err) => Err(Error::Failed(format!("polkit: {err:#}"))),
        }
    }
}

/// The package installed the action. The system bus is checked at each use.
pub fn installed() -> bool {
    Path::new(POLICY).is_file()
}

impl DeviceVerifier for Account {
    fn name(&self) -> &'static str {
        "Linux password"
    }

    fn is_available(&self) -> bool {
        installed() && self.dir.is_some()
    }

    fn enroll(&self, _: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        // Only for an open vault, which seals the record.
        Err(Error::Unavailable)
    }

    fn enroll_for(&self, vault: &Vault, items: bool) -> Result<Zeroizing<Vec<u8>>, Error> {
        let id = if items {
            item_lock_key_id(&vault.id_hex())
        } else {
            vault.id_hex()
        };
        let dir = self.dir.clone().ok_or(Error::Unavailable)?;
        self.asked()?;
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(secret.as_mut_slice()).map_err(|_| Error::Failed("random".into()))?;
        let store = || -> Result<()> {
            let mut record = Zeroizing::new(MAGIC.to_vec());
            record.extend_from_slice(secret.as_slice());
            write_alone(&path(&dir, &id), &vault.seal_local(purpose(&id), &record)?)?;
            ensure!(
                self.read(vault, &id)
                    .is_some_and(|read| *read.open() == *secret)
            );
            Ok(())
        };
        store().map_err(|err| Error::Failed(format!("{err:#}")))?;
        self.secrets
            .lock()
            .map_err(|_| Error::Unavailable)?
            .insert(id, KeptSecret::new(secret.clone()));
        Ok(Zeroizing::new(secret.to_vec()))
    }

    fn restore(&self, vault: &Vault) {
        for id in [vault.id_hex(), item_lock_key_id(&vault.id_hex())] {
            let secret = self.read(vault, &id);
            if let Ok(mut map) = self.secrets.lock() {
                map.remove(&id);
                if let Some(secret) = secret {
                    map.insert(id, secret);
                }
            }
        }
    }

    fn secret(&self, id: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        if !self.holds(id) {
            return Err(Error::NotEnrolled);
        }
        self.asked()?;
        // Taken after the dialog: turned off meanwhile means nothing comes back.
        let map = self.secrets.lock().map_err(|_| Error::Unavailable)?;
        let secret = map.get(id).ok_or(Error::NotEnrolled)?;
        Ok(Zeroizing::new(secret.open().to_vec()))
    }

    fn verify(&self, id: &str) -> Result<(), Error> {
        if !self.holds(id) {
            return Err(Error::NotEnrolled);
        }
        self.asked()
    }

    fn remove(&self, id: &str) {
        if let Ok(mut map) = self.secrets.lock() {
            map.remove(id);
        }
        if let Some(dir) = &self.dir
            && plain_id(id)
        {
            let file = path(dir, id);
            let _ = std::fs::remove_file(vault_core::storage::backup_path(&file));
            let _ = std::fs::remove_file(file);
        }
    }
}

/// Each vault and its item lock use independent credentials. Only an explicit enrollment
/// selects a new method, and it replaces the other method for that credential alone.
#[derive(Debug)]
pub struct Either {
    pub account: Option<Arc<Account>>,
    pub pin: Option<Arc<dyn DeviceVerifier>>,
}

impl Either {
    /// The one `id` was set up with.
    fn for_id(&self, id: &str) -> Option<&dyn DeviceVerifier> {
        match &self.account {
            Some(account) if account.holds(id) => Some(account.as_ref() as &dyn DeviceVerifier),
            _ => self.pin.as_deref(),
        }
    }
}

impl DeviceVerifier for Either {
    fn name(&self) -> &'static str {
        "Linux"
    }

    fn is_available(&self) -> bool {
        let (account, pin) = self.linux_methods();
        account || pin
    }

    fn linux_methods(&self) -> (bool, bool) {
        (
            self.account.as_ref().is_some_and(|a| a.is_available()),
            self.pin.as_ref().is_some_and(|p| p.is_available()),
        )
    }

    fn uses_account(&self, id: &str) -> bool {
        self.account.as_ref().is_some_and(|a| a.holds(id))
    }

    fn enroll(&self, _: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        Err(Error::Unavailable)
    }

    fn enroll_for(&self, vault: &Vault, items: bool) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.enroll_with(vault, items, self.account.is_none())
    }

    fn enroll_with(
        &self,
        vault: &Vault,
        items: bool,
        tpm_pin: bool,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let account = self.account.as_deref().map(|a| a as &dyn DeviceVerifier);
        let pin = self.pin.as_deref();
        let (chosen, other) = if tpm_pin {
            (pin, account)
        } else {
            (account, pin)
        };
        let chosen = chosen.ok_or(Error::Unavailable)?;
        let secret = chosen.enroll_for(vault, items)?;
        let id = if items {
            item_lock_key_id(&vault.id_hex())
        } else {
            vault.id_hex()
        };
        if let Some(other) = other {
            other.remove(&id);
        }
        Ok(secret)
    }

    fn restore(&self, vault: &Vault) {
        if let Some(account) = &self.account {
            account.restore(vault);
        }
        if let Some(pin) = &self.pin {
            pin.restore(vault);
        }
    }

    fn secret(&self, id: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.for_id(id).ok_or(Error::Unavailable)?.secret(id)
    }

    fn verify(&self, id: &str) -> Result<(), Error> {
        self.for_id(id).ok_or(Error::Unavailable)?.verify(id)
    }

    fn remove(&self, id: &str) {
        if let Some(account) = &self.account {
            account.remove(id);
        }
        if let Some(pin) = &self.pin {
            pin.remove(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_interactive_approval_after_a_required_challenge_confirms() {
        for reply in [
            (true, false, false),
            (false, false, false),
            (false, true, true),
        ] {
            assert!(
                confirm(|ask| {
                    assert!(!ask);
                    Ok(reply)
                })
                .is_err()
            );
        }
        for (reply, expected) in [
            ((true, false, false), Answer::Yes),
            ((false, false, true), Answer::Dismissed),
            ((false, false, false), Answer::No),
            ((true, true, false), Answer::No),
            ((true, false, true), Answer::No),
        ] {
            let mut calls = Vec::new();
            let answer = confirm(|ask| {
                calls.push(ask);
                Ok(if ask { reply } else { (false, true, false) })
            })
            .unwrap();
            assert_eq!(calls, [false, true]);
            assert_eq!(answer, expected);
        }
        assert!(confirm(|_| anyhow::bail!("system bus unavailable")).is_err());
    }

    #[test]
    fn only_vault_ids_name_files() {
        assert!(plain_id("0a1b"));
        assert!(plain_id("0a1b-items"));
        assert!(!plain_id(""));
        assert!(!plain_id("../x"));
        assert!(!plain_id("0a1b-other"));
        assert_eq!(purpose("ab-items"), "linux-account-items");
        assert_eq!(purpose("ab"), "linux-account-unlock");
    }

    #[test]
    fn this_process_is_named_with_its_start_time() {
        let (kind, details) = subject().unwrap();
        assert_eq!(kind, "unix-process");
        assert_eq!(details["pid"], Value::from(std::process::id()));
        assert!(matches!(details["start-time"], Value::U64(start) if start > 0));
    }

    /// Run by hand in a desktop session: polkit takes the request as this app makes it
    /// (a system action every session has, never shown: no dialog).
    #[test]
    #[ignore = "needs the system bus and polkit"]
    fn polkit_answers_this_process() {
        let (authorized, _, dismissed) = check("org.freedesktop.login1.power-off", false).unwrap();
        assert!(!dismissed);
        let _ = authorized;
    }
}
