//! `vault-updater`: the update service of an installed Entropy (Windows), installed by
//! `Entropy-Setup-<version>.exe` as the service `VaultUpdater`, running as LocalSystem
//! (docs/ARCHITECTURE.md, "Three ways to run it"; THREAT_MODEL.md §2.2).
//!
//! Every hour (unless the computer's choice says only when asked) it reads GitHub's newest
//! release of the project, takes it only with its manifest signed by one of
//! `releases::RELEASE_KEYS` and only when it is newer than itself, downloads that release's
//! installer into `%ProgramData%\Entropy\updates` (SYSTEM and Administrators only) at the size
//! and SHA-256 the manifest lists, and runs it silently once no copy of Entropy runs (by itself,
//! or after Install now). The app talks to it over `\\.\pipe\vault-updater` with a few fixed
//! words (`vault_platform::update_service`); it never takes a path, link or argument.
//!
//! `vault-updater service` is what the service control manager starts; nothing else is done
//! from the command line but `--version`.
//!
//! On Linux the same engine runs as the systemd unit `vault-updater.service` (root) of a
//! `.deb` installation and installs the release's own Debian package with `apt-get`; the
//! network is used only by the service's unprivileged children (`fetch-release`,
//! `fetch-file`, as `nobody`), see `linux.rs`.

#![cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]

mod engine;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod service;

/// Every block of Rust's heap is wiped before it is freed (`vault_platform::wiping_alloc`).
#[global_allocator]
static ALLOCATOR: vault_platform::wiping_alloc::WipingAllocator =
    vault_platform::wiping_alloc::WipingAllocator;

fn main() -> std::process::ExitCode {
    // Before anything loads a DLL by name: System32 only, never next to the program.
    vault_platform::process::restrict_dll_search();
    vault_platform::process::apply_mitigations();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--version"] => {
            println!("vault-updater {}", env!("CARGO_PKG_VERSION"));
            std::process::ExitCode::SUCCESS
        }
        #[cfg(windows)]
        ["service"] => service::run(),
        #[cfg(target_os = "linux")]
        ["service"] => linux::run(),
        #[cfg(target_os = "linux")]
        ["fetch-release"] => linux::fetch_release(),
        #[cfg(target_os = "linux")]
        ["fetch-file", url, size, sha256] => linux::fetch_file(url, size, sha256),
        _ => {
            eprintln!(
                "vault-updater is Entropy's update service: Windows or systemd starts it \
                 (`vault-updater service`). Nothing else is done from here."
            );
            std::process::ExitCode::from(2)
        }
    }
}
