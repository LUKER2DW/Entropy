//! Item PIN and password attempts on this phone. The UI and the Android service
//! can run independently, including before the vault app has started. Serialize
//! checks and keep only the counter and two clocks beside this vault.

use std::{path::Path, sync::Mutex};

use vault_core::{ItemGuard, attempts::UnlockAttempts};

use crate::platform::files;

static CHECKING: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Wrong,
    Wait(i64),
    Lock,
    Unavailable,
}

fn path(folder: &Path, vault_id: &str) -> std::path::PathBuf {
    folder.join(format!("item-attempts-{vault_id}.json"))
}

/// Forget the counter on local removal, a verified lock change or a
/// successful use of the item's own hardware key. Vault unlock alone never
/// resets this count.
pub(crate) fn forget(folder: &Path, vault_id: &str) {
    if let Ok(_checking) = CHECKING.lock() {
        let path = path(folder, vault_id);
        files::remove(&path);
        files::remove(&path.with_extension("json.bak"));
    }
}

pub(crate) fn check(
    folder: &Path,
    vault_id: &str,
    (now, uptime): (i64, Option<i64>),
    verify: impl FnOnce() -> bool,
) -> Result<(), Refused> {
    // The id always comes from the vault, never from the Android request.
    let path = path(folder, vault_id);
    let _checking = CHECKING.lock().map_err(|_| Refused::Unavailable)?;
    let mut attempts: UnlockAttempts = match files::read_any(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| Refused::Unavailable)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => UnlockAttempts::default(),
        Err(_) => return Err(Refused::Unavailable),
    };
    let save = |value: &UnlockAttempts| {
        let bytes = serde_json::to_vec(value).map_err(|_| Refused::Unavailable)?;
        files::write_atomic(&path, &bytes).map_err(|_| Refused::Unavailable)
    };
    if attempts.settle_clock(now) {
        save(&attempts)?;
    }
    let wait = attempts.item_wait_left(now, uptime);
    if wait > 0 {
        return Err(Refused::Wait(wait));
    }
    if verify() {
        if !attempts.is_clear() {
            save(&UnlockAttempts::default())?;
        }
        return Ok(());
    }
    attempts.record_failure(now, uptime);
    save(&attempts)?;
    if attempts.failed >= ItemGuard::MAX_ATTEMPTS {
        Err(Refused::Lock)
    } else {
        Err(Refused::Wrong)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_checks_persist_per_vault_and_do_not_run_while_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let attempt = |now| check(dir.path(), "first", (now, None), || false);
        for time in [100, 100, 130, 190] {
            assert_eq!(attempt(time), Err(Refused::Wrong));
        }
        assert_eq!(check(dir.path(), "other", (190, None), || true), Ok(()));
        assert_eq!(
            check(dir.path(), "first", (200, None), || panic!("must wait")),
            Err(Refused::Wait(110))
        );
        assert_eq!(attempt(310), Err(Refused::Lock));
        assert_eq!(attempt(311), Err(Refused::Wait(239)));
        forget(dir.path(), "first");
        assert!(!path(dir.path(), "first").exists());
        assert_eq!(attempt(311), Err(Refused::Wrong));
        assert_eq!(check(dir.path(), "first", (311, None), || true), Ok(()));
        assert_eq!(attempt(311), Err(Refused::Wrong));
        assert_eq!(attempt(311), Err(Refused::Wrong));
    }

    #[test]
    fn a_broken_counter_never_grants_a_free_try() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(path(dir.path(), "vault"), b"invalid").unwrap();
        assert_eq!(
            check(dir.path(), "vault", (10, None), || panic!("not tried")),
            Err(Refused::Unavailable)
        );
    }
}
