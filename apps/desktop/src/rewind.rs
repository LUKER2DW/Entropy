//! Entropy Rewind on its own: the portable program, one file (`Entropy-Rewind-<version>.exe`
//! on Windows, `Entropy-Rewind-<version>-linux-x64` on Linux) that backs up and restores a
//! computer with or without Entropy installed. The release builds it with the `rewind-engine`
//! feature: it carries the pinned backup engine and writes it into this user's app folder
//! (`<app dir>/rewind`), where every run checks it first. Built without the feature it looks
//! for the engine beside itself, as `vault-desktop --backup` does.
//!
//! A `.rewind` file given as the argument ("Open with", dropped on the program) opens in
//! Restore. A `--backup` before it is skipped: the administrator copy is started with it.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

#[cfg(feature = "rewind-engine")]
static CARRIED: Option<&[u8]> = Some(include_bytes!(env!("VAULT_REWIND_ENGINE_FILE")));
#[cfg(not(feature = "rewind-engine"))]
static CARRIED: Option<&[u8]> = None;

fn main() -> anyhow::Result<()> {
    // As the app does first (src/main.rs): private files, DLLs from System32 only, the
    // process closed to other programs of this user, the key shield.
    vault_platform::process::private_new_files();
    vault_platform::process::restrict_dll_search();
    #[cfg(target_os = "linux")]
    if !vault_platform::process::protect_memory() {
        anyhow::bail!("Linux process memory protection failed");
    }
    #[cfg(not(target_os = "linux"))]
    if !cfg!(debug_assertions) {
        vault_platform::process::protect_memory();
    }
    vault_platform::process::apply_mitigations();
    let shield = vault_platform::secure_memory::install_key_shield();
    if cfg!(target_os = "linux") && !shield {
        anyhow::bail!("Linux could not protect the vault keys. Check the locked memory limit.");
    }
    let mut args = std::env::args_os().skip(1).peekable();
    // The administrator copy (Open as administrator) comes with it.
    let _ = args.next_if(|arg| arg == "--backup");
    let file = args.next().map(PathBuf::from);
    match CARRIED {
        Some(engine) => vault_desktop::controller::backup::run_portable(file, engine),
        None => vault_desktop::controller::backup::run(file),
    }
}

#[cfg(test)]
mod tests {
    /// What a release ships carries the pinned engine and nothing else (release.yml runs this
    /// test with the `rewind-engine` feature).
    #[test]
    fn the_carried_engine_is_the_pinned_one() {
        assert_eq!(
            super::CARRIED.map(vault_backup::is_pinned),
            cfg!(feature = "rewind-engine").then_some(true)
        );
    }
}
