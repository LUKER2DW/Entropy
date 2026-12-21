//! Keys in memory: the keys a vault keeps while it is open kept encrypted between uses, and
//! the stack cleared where key work ran.
//!
//! The vault key, the item guard key, and the Secret Key and keyfile the vault was opened
//! with stay in memory for as long as it is open (the app needs the last two again to check
//! the master password, rewrite a key slot or show the kit). A program can hand the core a
//! [`KeyShield`] once, at start ([`install_key_shield`]): from then on each of them (and a
//! Recovery Key of an older kit while it is used) is kept encrypted by it, from the moment it
//! is made or read, and opened into a copy that is wiped when dropped only for the moment it
//! is used. On Windows the desktop app and the CLI install one that
//! encrypts with a key the system holds for this process (`CryptProtectMemory`), so a dump of
//! the process's memory, the pagefile or a crash report holds only the encrypted form.
//! Linux can instead provide a locked per-process key for authenticated sealing with
//! the existing vault AEAD. Without a shield (the phone, the browser build, most tests) the keys are kept as they are, and
//! wiped when dropped as before.
//!
//! The core holds no OS code: the shield is the program's. Nothing here changes what is
//! written to disk.

use std::{fmt, sync::OnceLock};

use zeroize::{Zeroize, Zeroizing};

use crate::aead;

/// Encrypts a key in place and decrypts it back, with a key the program keeps out of the
/// process's ordinary memory (on Windows, one the system holds for this process).
///
/// Keys are a whole number of 16-byte blocks: 16 bytes (the Secret Key) or 32 (the others).
/// The encrypted form may be copied and decrypted anywhere in the same process: it must not
/// depend on the address it is at. Both are called from any thread.
pub trait KeyShield: Send + Sync {
    /// Encrypts `key` in place. `false` if it couldn't: the key must then be left as it was.
    fn shield(&self, key: &mut [u8]) -> bool;
    /// Decrypts in place what [`shield`](Self::shield) encrypted. `false` if it couldn't.
    fn unshield(&self, key: &mut [u8]) -> bool;
}

enum Shield {
    InPlace(&'static dyn KeyShield),
    Sealed(&'static [u8; 32]),
}

static SHIELD: OnceLock<Shield> = OnceLock::new();
const MEMORY_AAD: &[u8] = b"vault-v0/memory/key";

/// Install a fresh key kept in locked, non-dumpable memory by the platform.
/// Test both operations before enabling it. Never store this key on disk.
pub fn install_sealing_key(key: &'static [u8; 32]) -> bool {
    let probe = [0u8; 32];
    let Ok(sealed) = aead::seal(key, &probe, MEMORY_AAD) else {
        return false;
    };
    aead::open(key, &sealed, MEMORY_AAD).is_ok_and(|opened| opened.as_slice() == probe)
        && SHIELD.set(Shield::Sealed(key)).is_ok()
}

/// Hands the core the program's [`KeyShield`], once, before a vault is opened or created (a
/// key made before stays unshielded until it is dropped). Answers whether it was taken:
/// `false` when one was installed already.
pub fn install_key_shield(shield: &'static dyn KeyShield) -> bool {
    SHIELD.set(Shield::InPlace(shield)).is_ok()
}

/// Whether a [`KeyShield`] was installed.
pub fn key_shield_installed() -> bool {
    SHIELD.get().is_some()
}

/// How much of the stack [`clear_stack`] writes over. The key work of opening, unlocking,
/// reading and saving a vault reaches a few kilobytes below the frame that started it (the
/// password hash's own blocks live on the heap); this leaves a wide margin.
const CLEARED_STACK: usize = 64 * 1024;

/// Writes zeros over the part of the calling thread's stack just below the caller: where
/// key work started from about the same place (a UI callback, say) left copies behind that
/// nothing wipes, a key moved by value or a hash's state. The apps call it when the vault
/// locks, on the thread that used it.
#[inline(never)]
pub fn clear_stack() {
    let mut area = [0u8; CLEARED_STACK];
    // Volatile writes: they can't be left out as useless.
    area.zeroize();
    std::hint::black_box(&mut area);
}

/// An `N`-byte key kept encrypted by the installed [`KeyShield`], if there is one. `N` is a
/// whole number of 16-byte blocks (checked when the type is used).
#[derive(Clone)]
pub(crate) enum Shielded<const N: usize> {
    InPlace(Zeroizing<[u8; N]>, Option<&'static dyn KeyShield>),
    Sealed(Zeroizing<Vec<u8>>, &'static [u8; 32]),
}

/// A 32-byte key: the vault key, the guard key, a keyfile's digest.
pub(crate) type ShieldedKey = Shielded<{ aead::KEY_LEN }>;

impl<const N: usize> Shielded<N> {
    const WHOLE_BLOCKS: () = assert!(
        N > 0 && N.is_multiple_of(16),
        "the shield takes 16-byte blocks"
    );

    /// Takes `key` in and encrypts it there (the caller's own copy is wiped with it).
    pub(crate) fn new(mut key: Zeroizing<[u8; N]>) -> Self {
        let () = Self::WHOLE_BLOCKS;
        match SHIELD.get() {
            Some(Shield::Sealed(wrapping)) => {
                let sealed = aead::seal(wrapping, key.as_slice(), MEMORY_AAD)
                    .expect("could not protect a key in memory");
                Self::Sealed(Zeroizing::new(sealed), wrapping)
            }
            Some(Shield::InPlace(shield)) => {
                let protected = shield.shield(key.as_mut_slice());
                Self::InPlace(key, protected.then_some(*shield))
            }
            None => Self::InPlace(key, None),
        }
    }

    /// Open into a short-lived, wiped copy. Never use a wrong key to reseal the vault.
    pub(crate) fn open(&self) -> Zeroizing<[u8; N]> {
        match self {
            Self::Sealed(bytes, wrapping) => {
                let opened = aead::open(wrapping, bytes, MEMORY_AAD)
                    .expect("the key shield could not authenticate a key");
                let mut key = Zeroizing::new([0; N]);
                key.copy_from_slice(&opened);
                key
            }
            Self::InPlace(bytes, shield) => {
                let mut key = bytes.clone();
                if let Some(shield) = shield {
                    assert!(
                        shield.unshield(key.as_mut_slice()),
                        "the key shield could not decrypt a key"
                    );
                }
                key
            }
        }
    }
}

/// A 32-byte secret an app keeps in memory between uses (a device secret that a presence
/// check releases), kept encrypted by the installed shield as the vault's own keys are.
#[derive(Clone)]
pub struct KeptSecret(ShieldedKey);

impl KeptSecret {
    /// Takes `secret` in (the caller's copy is wiped with it).
    pub fn new(secret: Zeroizing<[u8; aead::KEY_LEN]>) -> Self {
        Self(Shielded::new(secret))
    }

    /// Opens into a short-lived copy, wiped when dropped.
    pub fn open(&self) -> Zeroizing<[u8; aead::KEY_LEN]> {
        self.0.open()
    }
}

impl fmt::Debug for KeptSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeptSecret(<redacted>)")
    }
}

impl<const N: usize> fmt::Debug for Shielded<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Shielded(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kept_secret_opens_to_what_was_kept_and_hides_in_debug() {
        let kept = KeptSecret::new(Zeroizing::new([0x5a; aead::KEY_LEN]));
        assert_eq!(*kept.open(), [0x5a; aead::KEY_LEN]);
        assert_eq!(*kept.clone().open(), [0x5a; aead::KEY_LEN]);
        assert_eq!(format!("{kept:?}"), "KeptSecret(<redacted>)");
    }

    #[test]
    fn sealed_key_authenticates_every_copy() {
        static WRAPPING: [u8; 32] = [0x61; 32];
        let original = [0x52; 32];
        let sealed = aead::seal(&WRAPPING, &original, MEMORY_AAD).unwrap();
        assert!(!sealed.windows(original.len()).any(|w| w == original));
        let protected = ShieldedKey::Sealed(Zeroizing::new(sealed), &WRAPPING);
        assert!(protected.clone().open().as_slice() == original);
        let Shielded::Sealed(mut bytes, key) = protected else {
            unreachable!()
        };
        bytes[8] ^= 1;
        assert!(aead::open(key, &bytes, MEMORY_AAD).is_err());
    }

    /// No shield in this test binary: the key is kept as it is and opens as it was.
    #[test]
    fn without_a_shield_the_key_is_kept_as_it_is() {
        let key = ShieldedKey::new(Zeroizing::new([5u8; 32]));
        assert!(matches!(key, Shielded::InPlace(_, None)) && !key_shield_installed());
        assert_eq!(*key.open(), [5u8; 32]);
        assert_eq!(*key.clone().open(), [5u8; 32]);
        assert_eq!(format!("{key:?}"), "Shielded(<redacted>)");
        let short = Shielded::<16>::new(Zeroizing::new([7u8; 16]));
        assert_eq!(*short.open(), [7u8; 16]);
        clear_stack();
    }
}
