//! TPM 2.0 device unlock. A salted HMAC session protects the PIN and the
//! returned device secret. Only a credential authenticated by the open vault
//! can answer a presence check. The PIN is never written to the keyring.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tss_esapi::{
    Context, TctiNameConf,
    attributes::{ObjectAttributesBuilder, SessionAttributesBuilder},
    constants::{PropertyTag, SessionType},
    handles::KeyHandle,
    interface_types::{
        algorithm::{HashingAlgorithm, PublicAlgorithm},
        key_bits::RsaKeyBits,
        resource_handles::Hierarchy,
    },
    structures::{
        Auth, Data, HashScheme, Private, Public, PublicBuilder, PublicKeyRsa,
        PublicRsaParametersBuilder, RsaDecryptionScheme, RsaExponent, RsaScheme,
        SymmetricDefinition, SymmetricDefinitionObject,
    },
    traits::{Marshall, UnMarshall},
    utils::create_restricted_decryption_rsa_public,
};
use vault_core::{FormerKey, Vault};
use zeroize::Zeroizing;

use super::{DeviceVerifier, QuickUnlockError as Error, item_lock_key_id, write_alone};
use crate::SecretBuffer;

const LABEL: &[u8] = b"vault-v0/linux-device\0";
const PRESENCE: &[u8] = b"vault-v0/linux-presence\0";
const MAX_RECORD: usize = 8192;

/// The app collects the PIN into a locked, wiped field. The second argument
/// distinguishes creation (a repeated PIN) from authorizing a single use.
pub type Prompt = fn(&str, bool) -> Option<SecretBuffer>;

#[derive(Debug)]
struct Verifier {
    device: TctiNameConf,
    ask: Prompt,
    keys: Mutex<HashMap<String, Arc<Credential>>>,
    dir: PathBuf,
}

/// Only the kernel resource manager. A test simulator cannot be selected by
/// environment variables or by a vault file.
pub fn verifier(ask: Prompt) -> Option<Arc<dyn DeviceVerifier>> {
    if !std::path::Path::new("/dev/tpmrm0").exists() {
        return None;
    }
    Some(Arc::new(Verifier {
        device: "device:/dev/tpmrm0".parse().ok()?,
        ask,
        keys: Mutex::default(),
        dir: crate::install_mode::this_pc_dir().ok()?,
    }))
}

/// Public data and ciphertext only, also sealed under the vault key on disk.
#[derive(Serialize, Deserialize)]
struct Credential {
    public: Vec<u8>,
    private: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credential(<redacted>)")
    }
}

fn purpose(id: &str) -> &'static str {
    if id.ends_with("-items") {
        "linux-tpm-items"
    } else {
        "linux-tpm-unlock"
    }
}

fn path(dir: &std::path::Path, id: &str) -> PathBuf {
    dir.join(format!("device-pin-{id}.bin"))
}

pub(super) fn renewed(vault: &Vault, former: &FormerKey) {
    if let Ok(dir) = crate::install_mode::this_pc_dir() {
        let id = vault.id_hex();
        let item = item_lock_key_id(&id);
        crate::files::reseal(&path(&dir, &item), vault, former, purpose(&item));
        let _ = std::fs::remove_file(path(&dir, &id));
    }
}

struct Chip {
    ctx: Context,
    parent: KeyHandle,
}

fn random() -> Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
    Ok(bytes)
}

fn scheme() -> RsaDecryptionScheme {
    RsaDecryptionScheme::Oaep(HashScheme::new(HashingAlgorithm::Sha256))
}

/// Only OAEP with SHA-256, only decryption, and dictionary-attack protection
/// always on. Recreate this template when validating a stored public key.
fn template(unique: PublicKeyRsa) -> Result<Public> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(false)
        .with_decrypt(true)
        .with_sign_encrypt(false)
        .build()?;
    let parameters = PublicRsaParametersBuilder::new()
        .with_scheme(RsaScheme::Oaep(HashScheme::new(HashingAlgorithm::Sha256)))
        .with_key_bits(RsaKeyBits::Rsa2048)
        .with_is_decryption_key(true)
        .with_is_signing_key(false)
        .build()?;
    Ok(PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Rsa)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_rsa_parameters(parameters)
        .with_rsa_unique_identifier(unique)
        .build()?)
}

impl Chip {
    fn open(device: TctiNameConf) -> Result<Self> {
        let mut ctx = Context::new(device)?;
        // Refuse chips with no effective dictionary-attack protection. Never
        // change these global parameters or clear the user's lockout counter.
        ensure!(matches!(
            ctx.get_tpm_property(PropertyTag::MaxAuthFail)?,
            Some(1..=64)
        ));
        ensure!(matches!(
            ctx.get_tpm_property(PropertyTag::LockoutInterval)?,
            Some(1..)
        ));
        let template = create_restricted_decryption_rsa_public(
            SymmetricDefinitionObject::AES_128_CFB,
            RsaKeyBits::Rsa2048,
            RsaExponent::ZERO_EXPONENT,
        )?;
        let parent = ctx
            .execute_with_nullauth_session(|ctx| {
                ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
            })?
            .key_handle;
        let session = ctx
            .start_auth_session(
                Some(parent),
                None,
                None,
                SessionType::Hmac,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )?
            .ok_or_else(|| anyhow::anyhow!("no salted TPM session"))?;
        let (attributes, mask) = SessionAttributesBuilder::new()
            .with_decrypt(true)
            .with_encrypt(true)
            .build();
        ctx.tr_sess_set_attributes(session, attributes, mask)?;
        ctx.set_sessions((Some(session), None, None));
        Ok(Self { ctx, parent })
    }

    fn create(&mut self, pin: &SecretBuffer) -> Result<(Credential, Zeroizing<Vec<u8>>)> {
        let template = template(PublicKeyRsa::default())?;
        let child = self
            .ctx
            .create(self.parent, template, Some(auth(pin)?), None, None, None)?;
        let mut record = Credential {
            public: child.out_public.marshall()?,
            private: child.out_private.value().to_vec(),
            ciphertext: Vec::new(),
        };
        let key = self
            .ctx
            .load(self.parent, child.out_private, child.out_public)?;
        let secret = random()?;
        record.ciphertext = self.encrypt(key, &secret, LABEL)?;
        let read = self.decrypt(key, pin, &record.ciphertext, LABEL)?;
        ensure!(bool::from(read.ct_eq(secret.as_slice())));
        Ok((record, read))
    }

    fn load(&mut self, record: &Credential) -> Result<KeyHandle> {
        ensure!(record.ciphertext.len() == 256 && !record.private.is_empty());
        let public = Public::unmarshall(&record.public)?;
        ensure!(public.marshall()? == record.public);
        let Public::Rsa { unique, .. } = &public else {
            anyhow::bail!("invalid TPM credential")
        };
        ensure!(unique.len() == 256 && public == template(unique.clone())?);
        Ok(self.ctx.load(
            self.parent,
            Private::try_from(record.private.as_slice())?,
            public,
        )?)
    }

    fn encrypt(&mut self, key: KeyHandle, bytes: &[u8; 32], label: &[u8]) -> Result<Vec<u8>> {
        let out = self.ctx.rsa_encrypt(
            key,
            PublicKeyRsa::try_from(bytes.as_slice())?,
            scheme(),
            Data::try_from(label)?,
        )?;
        ensure!(out.len() == 256);
        Ok(out.value().to_vec())
    }

    fn decrypt(
        &mut self,
        key: KeyHandle,
        pin: &SecretBuffer,
        bytes: &[u8],
        label: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.ctx.tr_set_auth(key.into(), auth(pin)?)?;
        let out = self.ctx.rsa_decrypt(
            key,
            PublicKeyRsa::try_from(bytes)?,
            scheme(),
            Data::try_from(label)?,
        )?;
        ensure!(out.len() == 32);
        Ok(Zeroizing::new(out.value().to_vec()))
    }
}

fn valid_pin(pin: &SecretBuffer) -> bool {
    vault_core::ItemGuard::check_secret(vault_core::GuardCheck::Pin, pin.as_str()).is_ok()
}

fn auth(pin: &SecretBuffer) -> Result<Auth> {
    ensure!(valid_pin(pin));
    Ok(Auth::try_from(pin.as_str().as_bytes())?)
}

fn failed(_: anyhow::Error) -> Error {
    Error::Failed("TPM".into())
}

impl Verifier {
    fn read(&self, vault: &Vault, id: &str) -> Option<Credential> {
        let bytes = crate::files::read_limited(&path(&self.dir, id), MAX_RECORD).ok()?;
        let plain = vault.open_local(purpose(id), &bytes).ok()?;
        let (record, rest) = postcard::take_from_bytes(plain.strip_prefix(b"VPD1")?).ok()?;
        rest.is_empty().then_some(record)
    }

    fn use_key<T>(
        &self,
        id: &str,
        use_it: impl FnOnce(&mut Chip, KeyHandle, &SecretBuffer, &Credential) -> Result<T>,
    ) -> Result<T, Error> {
        let record = self
            .keys
            .lock()
            .map_err(|_| Error::Unavailable)?
            .get(id)
            .cloned()
            .ok_or(Error::NotEnrolled)?;
        let pin = (self.ask)(id, false).ok_or(Error::Cancelled)?;
        if !self
            .keys
            .lock()
            .map_err(|_| Error::Unavailable)?
            .get(id)
            .is_some_and(|r| Arc::ptr_eq(r, &record))
        {
            return Err(Error::NotEnrolled);
        }
        let mut chip = Chip::open(self.device.clone()).map_err(failed)?;
        let key = chip.load(&record).map_err(failed)?;
        let answer = use_it(&mut chip, key, &pin, &record).map_err(failed)?;
        if !self
            .keys
            .lock()
            .map_err(|_| Error::Unavailable)?
            .get(id)
            .is_some_and(|r| Arc::ptr_eq(r, &record))
        {
            return Err(Error::NotEnrolled);
        }
        Ok(answer)
    }
}

impl DeviceVerifier for Verifier {
    fn name(&self) -> &'static str {
        "TPM"
    }
    fn is_available(&self) -> bool {
        Chip::open(self.device.clone()).is_ok()
    }
    fn enroll(&self, _: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        // Enrollment must always have an authenticated vault.
        Err(Error::Unavailable)
    }
    fn enroll_for(&self, vault: &Vault, items: bool) -> Result<Zeroizing<Vec<u8>>, Error> {
        let id = if items {
            item_lock_key_id(&vault.id_hex())
        } else {
            vault.id_hex()
        };
        let pin = (self.ask)(&id, true).ok_or(Error::Cancelled)?;
        let (record, secret) = Chip::open(self.device.clone())
            .and_then(|mut chip| chip.create(&pin))
            .map_err(failed)?;
        drop(pin);
        let store = || -> Result<()> {
            let mut bytes = b"VPD1".to_vec();
            bytes.extend(postcard::to_stdvec(&record)?);
            let sealed = vault.seal_local(purpose(&id), &bytes)?;
            write_alone(&path(&self.dir, &id), &sealed)?;
            ensure!(
                self.read(vault, &id)
                    .is_some_and(|read| read.public == record.public
                        && read.private == record.private
                        && read.ciphertext == record.ciphertext)
            );
            Ok(())
        };
        store().map_err(failed)?;
        self.keys
            .lock()
            .map_err(|_| Error::Unavailable)?
            .insert(id, Arc::new(record));
        Ok(secret)
    }
    fn restore(&self, vault: &Vault) {
        for id in [vault.id_hex(), item_lock_key_id(&vault.id_hex())] {
            let record = self.read(vault, &id);
            if let Ok(mut keys) = self.keys.lock() {
                keys.remove(&id);
                if let Some(record) = record {
                    keys.insert(id, Arc::new(record));
                }
            }
        }
    }
    fn secret(&self, id: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.use_key(id, |chip, key, pin, record| {
            chip.decrypt(key, pin, &record.ciphertext, LABEL)
        })
    }
    fn verify(&self, id: &str) -> Result<(), Error> {
        self.use_key(id, |chip, key, pin, _| {
            let nonce = random()?;
            let encrypted = chip.encrypt(key, &nonce, PRESENCE)?;
            let opened = chip.decrypt(key, pin, &encrypted, PRESENCE)?;
            ensure!(bool::from(opened.ct_eq(nonce.as_slice())));
            Ok(())
        })
    }
    fn remove(&self, id: &str) {
        if let Ok(mut keys) = self.keys.lock() {
            keys.remove(id);
        }
        if id
            .strip_suffix("-items")
            .unwrap_or(id)
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
        {
            let file = path(&self.dir, id);
            let _ = std::fs::remove_file(vault_core::storage::backup_path(&file));
            let _ = std::fs::remove_file(file);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU8, Ordering};
    use vault_core::{KdfParams, SecretKey};
    static ANSWER: AtomicU8 = AtomicU8::new(0);
    fn test_prompt(_: &str, _: bool) -> Option<SecretBuffer> {
        let mut pin = SecretBuffer::new();
        pin.set(match ANSWER.load(Ordering::SeqCst) {
            0 => "12345678",
            1 => "87654321",
            _ => return None,
        });
        Some(pin)
    }

    #[test]
    fn device_pins_have_an_unambiguous_length_and_encoding() {
        let mut pin = SecretBuffer::new();
        for (text, valid) in [
            ("", false),
            ("123", false),
            ("0123", true),
            ("12345678", true),
            ("123456789012", true),
            ("1234567890123", false),
            ("1234567a", false),
            ("１２３４５６７８", false),
        ] {
            pin.set(text);
            assert_eq!(valid_pin(&pin), valid);
        }
    }

    #[test]
    #[ignore = "disposable local swtpm only"]
    fn simulated_chip_pin_unlock_and_fresh_verification() {
        let temp = tempfile::tempdir().unwrap();
        let verifier = Verifier {
            device: "swtpm:host=127.0.0.1,port=2321".parse().unwrap(),
            dir: temp.path().to_owned(),
            keys: Mutex::default(),
            ask: test_prompt,
        };
        let mut vault = Vault::create(
            "disposable test vault",
            &SecretKey::generate().unwrap(),
            None,
            KdfParams::minimum().unwrap(),
        )
        .unwrap();
        let id = vault.id_hex();
        let secret = verifier.enroll_for(&vault, false).unwrap();
        let wrapped = vault.seal_for_device(&secret).unwrap();
        let file = vault.to_bytes().unwrap();
        assert!(verifier.verify(&id).is_ok());
        let counter = || {
            Context::new(verifier.device.clone())
                .unwrap()
                .get_tpm_property(PropertyTag::LockoutCounter)
                .unwrap()
                .unwrap()
        };
        let before = counter();
        ANSWER.store(1, Ordering::SeqCst);
        assert!(verifier.secret(&id).is_err());
        assert!(counter() > before, "the chip counted an incorrect PIN");
        ANSWER.store(2, Ordering::SeqCst);
        assert_eq!(verifier.verify(&id), Err(Error::Cancelled));
        ANSWER.store(0, Ordering::SeqCst);
        verifier.keys.lock().unwrap().clear();
        assert_eq!(verifier.verify(&id), Err(Error::NotEnrolled));
        verifier.restore(&vault);
        let again = verifier.secret(&id).unwrap();
        assert!(Vault::open_with_device(&file, &again, &wrapped).is_ok());
        let item = verifier.enroll_for(&vault, true).unwrap();
        assert!(!bool::from(item.ct_eq(&secret)));
        let key = path(&verifier.dir, &id);
        std::fs::copy(path(&verifier.dir, &item_lock_key_id(&id)), &key).unwrap();
        verifier.restore(&vault);
        assert_eq!(verifier.verify(&id), Err(Error::NotEnrolled));
        verifier.remove(&id);
        assert!(!key.exists());
    }
}
