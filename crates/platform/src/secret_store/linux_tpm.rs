//! Linux TPM 2.0. Secret Service holds the public key and the TPM-encrypted
//! private blob. The owner hierarchy's storage key and the child private key
//! stay inside the chip. No persistent handles, provisioning or hierarchy changes.

use super::{
    Arc, BASE64, ChipError, KeyWrapper, Zeroizing, damaged, forget_text, load_text, store_text,
};
use base64::Engine as _;
use tss_esapi::{
    abstraction::transient::{KeyMaterial, KeyParams, TransientKeyContext},
    constants::Tss2ResponseCodeKind,
    interface_types::{algorithm::HashingAlgorithm, key_bits::RsaKeyBits},
    structures::{
        Data, HashScheme, PublicKeyRsa, RsaExponent, RsaScheme, SymmetricDefinitionObject,
    },
    tcti_ldr::TctiNameConf,
};
use vault_core::kept_key::{KEK_LEN, WRAPPED_LEN};

#[derive(Debug)]
struct Chip(TctiNameConf);

pub(super) fn system() -> Option<Arc<dyn KeyWrapper>> {
    // Never use environment-driven TCTI selection. Only the kernel resource
    // manager may service real vaults. Lack of access is not a missing chip.
    if matches!(std::fs::metadata("/dev/tpmrm0"), Err(err) if err.kind() == std::io::ErrorKind::NotFound)
    {
        return None;
    }
    Some(Arc::new(Chip("device:/dev/tpmrm0".parse().ok()?)))
}

fn failed(error: impl Into<anyhow::Error>) -> ChipError {
    ChipError::Failed(error.into())
}

fn operation_error(err: tss_esapi::Error) -> ChipError {
    // The parent can no longer load this blob after the owner seed changes.
    if let tss_esapi::Error::Tss2Error(rc) = err
        && rc.kind() == Some(Tss2ResponseCodeKind::Integrity)
    {
        return ChipError::Lost;
    }
    failed(err)
}

fn params() -> KeyParams {
    KeyParams::Rsa {
        size: RsaKeyBits::Rsa2048,
        scheme: RsaScheme::Oaep(HashScheme::new(HashingAlgorithm::Sha256)),
        pub_exponent: RsaExponent::ZERO_EXPONENT,
    }
}

impl Chip {
    fn context(&self) -> Result<TransientKeyContext, ChipError> {
        TransientKeyContext::builder()
            .with_tcti(self.0.clone())
            .with_default_context_cipher(SymmetricDefinitionObject::AES_128_CFB)
            .build()
            .map_err(failed)
    }

    fn material(&self, name: &str) -> Result<KeyMaterial, ChipError> {
        let text = load_text(name).map_err(failed)?.ok_or(ChipError::Lost)?;
        if text.len() > 8192 {
            return Err(damaged());
        }
        let bytes = BASE64.decode(text.as_bytes()).map_err(|_| damaged())?;
        let (material, trailing) = postcard::take_from_bytes::<KeyMaterial>(
            bytes.strip_prefix(b"VTP1").ok_or_else(damaged)?,
        )
        .map_err(|_| damaged())?;
        // An empty private blob asks the library to load an external public key.
        if !trailing.is_empty() || material.private().is_empty() {
            return Err(damaged());
        }
        Ok(material)
    }
}

impl KeyWrapper for Chip {
    fn allows_system_fallback(&self) -> bool {
        false
    }

    fn create(&self, name: &str) -> Result<(), ChipError> {
        let (material, _) = self.context()?.create_key(params(), 0).map_err(failed)?;
        let mut bytes = b"VTP1".to_vec();
        bytes.extend(postcard::to_stdvec(&material).map_err(failed)?);
        store_text(name, &BASE64.encode(bytes)).map_err(failed)
    }

    fn wrap(&self, name: &str, label: &[u8], data: &[u8]) -> Result<Vec<u8>, ChipError> {
        if data.len() != KEK_LEN {
            return Err(damaged());
        }
        let key = self.material(name)?;
        let encrypted = self
            .context()?
            .rsa_encrypt(
                key,
                params(),
                None,
                PublicKeyRsa::try_from(data).map_err(failed)?,
                Some(Data::try_from(label).map_err(failed)?),
            )
            .map_err(operation_error)?;
        Ok(encrypted.value().to_vec())
    }

    fn unwrap(
        &self,
        name: &str,
        label: &[u8],
        wrapped: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ChipError> {
        if wrapped.len() != WRAPPED_LEN {
            return Err(damaged());
        }
        let key = self.material(name)?;
        let plain = self
            .context()?
            .rsa_decrypt(
                key,
                params(),
                None,
                PublicKeyRsa::try_from(wrapped).map_err(failed)?,
                Some(Data::try_from(label).map_err(failed)?),
            )
            .map_err(operation_error)?;
        if plain.len() != KEK_LEN {
            return Err(damaged());
        }
        Ok(Zeroizing::new(plain.value().to_vec()))
    }

    fn delete(&self, name: &str) -> Result<bool, ChipError> {
        forget_text(name).map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_store::{Keeper, Kept, Loaded, SystemEntries};
    use vault_core::SecretKey;

    #[test]
    #[ignore = "requires a disposable local swtpm and VAULT_TEST_CREDENTIALS"]
    fn simulated_chip_round_trip() {
        assert!(super::super::test_folder().is_some());
        let chip = Chip("swtpm:host=127.0.0.1,port=2321".parse().unwrap());
        let keeper = Keeper {
            entries: &SystemEntries,
            chip: Some(&chip),
            id: "0123456789abcdef0123456789abcdef",
        };
        let key = SecretKey::generate().unwrap();
        assert_eq!(keeper.store(&key).unwrap(), Kept::Chip);
        assert!(keeper.plain().unwrap().is_none());
        assert!(matches!(keeper.load().unwrap(), Loaded::Key(read) if read == key));
        let name = keeper.key_name();
        let wrapped = chip.wrap(&name, b"test\0", &[1; KEK_LEN]).unwrap();
        assert!(chip.unwrap(&name, b"other\0", &wrapped).is_err());
        // A corrupt key record is not a reason to replace the chip binding.
        let saved = load_text(&name).unwrap().unwrap();
        let mut malformed = BASE64.decode(saved.as_bytes()).unwrap();
        malformed.push(0);
        store_text(&name, &BASE64.encode(malformed)).unwrap();
        assert!(keeper.load().is_err());
        assert!(keeper.store(&key).is_err());
        assert!(keeper.plain().unwrap().is_none());
        store_text(&name, &saved).unwrap();
        assert!(matches!(keeper.load().unwrap(), Loaded::Key(read) if read == key));
        assert!(chip.delete(&name).unwrap());
        assert!(matches!(keeper.load().unwrap(), Loaded::ChipLost));
        assert_eq!(keeper.settle(&key).unwrap(), Kept::Chip);
        assert!(keeper.forget().unwrap());
        assert!(matches!(keeper.load().unwrap(), Loaded::Missing));
    }
}
