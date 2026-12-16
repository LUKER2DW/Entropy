//! A separate binary so the process-wide shield cannot affect unrelated tests.
#![cfg(target_os = "linux")]

use vault_core::{KdfParams, SecretKey, Unlock, Vault};
use vault_platform::{SecretBuffer, process, secure_memory};

#[test]
fn locked_process_key_survives_vault_operations_across_threads() {
    assert!(process::protect_memory());
    assert!(!nix::sys::prctl::get_dumpable().unwrap());
    assert!(secure_memory::install_key_shield());
    assert!(secure_memory::install_key_shield());
    assert!(vault_core::memory::key_shield_installed());
    assert!(SecretBuffer::new().is_locked());
    let password = "temporary shield test password";
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(password, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let bytes = vault.to_bytes().unwrap();
    let id = vault.id_hex();
    drop(vault);
    std::thread::spawn(move || {
        let vault = Vault::open(
            &bytes,
            Unlock::Password {
                password,
                secret_key: &key,
            },
        )
        .unwrap();
        assert_eq!(vault.id_hex(), id);
    })
    .join()
    .unwrap();
}
