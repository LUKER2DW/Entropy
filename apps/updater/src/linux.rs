//! The service on Linux: the systemd unit `vault-updater.service` (root) of a `.deb`
//! installation, its control socket's thread, and the computer behind [`Machine`]. The
//! system calls are in `vault_platform::linux_updates`.
//!
//! Root never talks to the network: the release list and each package come from a child of
//! the service running as `nobody` with no supplementary groups and a cleared environment
//! (`fetch-release`, `fetch-file`). What it hands back is untrusted: the release's manifest
//! signature, the version, and the package's size and SHA-256 are checked here, the package's
//! control fields too, before `apt-get` installs it from root's own folder.

use std::{
    io::Read,
    os::{
        fd::AsFd,
        unix::{fs::OpenOptionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use vault_platform::{
    linux_updates::{self, ControlSocket},
    self_update::{self, Step, UpdateError},
    update_service::{self, Phase},
};
use vault_sync_wire::releases::{self, Asset, ManifestError, Package, Release, Verified};

use crate::engine::{self, Engine, Fetched, Machine, Shared};

/// How long the loop sleeps between turns.
const TURN: Duration = Duration::from_secs(20);
/// `nobody` and `nogroup` on Debian and Ubuntu.
const NOBODY: u32 = 65534;
/// The most the release fetcher may say (a release's list and its manifest: a few KiB).
const MAX_RELEASE_ANSWER: u64 = 256 * 1024;
const PACKAGE_PREFIX: &str = "vault-desktop-preview_";
const APT_GET: &str = "/usr/bin/apt-get";
const DPKG_DEB: &str = "/usr/bin/dpkg-deb";
const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// `vault-updater service`: what systemd starts.
pub fn run() -> ExitCode {
    if !linux_updates::is_root() {
        eprintln!("vault-updater service runs as root, started by systemd");
        return ExitCode::from(2);
    }
    if !vault_platform::process::protect_memory() {
        eprintln!("vault-updater: process protection failed");
        return ExitCode::from(1);
    }
    let Some(integrations) = linux_updates::integrations_installed() else {
        eprintln!("vault-updater: the installed package's variant can't be read");
        return ExitCode::from(1);
    };
    let machine = Arc::new(Mutex::new(System::new(integrations)));
    let shared = Arc::new(Mutex::new(Shared::default()));
    let mut engine = Engine::new(
        machine.clone(),
        shared.clone(),
        &releases::RELEASE_KEYS,
        env!("CARGO_PKG_VERSION"),
    );
    if let Ok(folder) = linux_updates::prepare_folder() {
        lock(&machine).clean(&folder, None);
    }
    let socket = match ControlSocket::bind() {
        Ok(socket) => Arc::new(socket),
        Err(err) => {
            eprintln!("vault-updater: the control socket: {err}");
            return ExitCode::from(1);
        }
    };
    {
        let shared = shared.clone();
        let socket = socket.clone();
        std::thread::spawn(move || serve(&socket, &shared));
    }
    let started = Instant::now();
    loop {
        // The package installed itself over this program: systemd starts the new one.
        if lock(&machine).installed() {
            eprintln!("vault-updater: the update is installed; restarting");
            return ExitCode::SUCCESS;
        }
        let phase = engine::lock(&shared).status.phase;
        if phase != Phase::Installing && linux_updates::replaced() {
            eprintln!("vault-updater: replaced by another installation; restarting");
            return ExitCode::SUCCESS;
        }
        engine.tick(started.elapsed().as_secs());
        std::thread::sleep(TURN);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The control socket's thread: one caller at a time. Anyone may ask the status, a look or
/// the install of a release already verified; only root changes the machine-wide choices.
fn serve(socket: &ControlSocket, shared: &Mutex<Shared>) {
    let mut write = |value: &str, on: bool| {
        update_service::write_choice(value, on).map_err(|err| err.to_string())
    };
    loop {
        let served = socket.serve_one(|command, root| {
            let command = command.filter(|c| root || !linux_updates::changes_choice(*c));
            engine::answer(shared, &mut write, command)
        });
        if served.is_err() {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// The computer, as the engine sees it.
#[derive(Debug)]
struct System {
    integrations: bool,
    installer: Option<Child>,
}

impl System {
    fn new(integrations: bool) -> Self {
        Self {
            integrations,
            installer: None,
        }
    }

    /// Whether the package the service started was installed (`apt-get` ended well).
    fn installed(&mut self) -> bool {
        self.installer
            .as_mut()
            .and_then(|child| child.try_wait().ok().flatten())
            .is_some_and(|status| status.success())
    }
}

/// This program, started again as `nobody` to do `what` on the network.
fn as_nobody(what: &[&str]) -> std::io::Result<Child> {
    let exe = std::env::current_exe()?;
    Command::new(exe)
        .args(what)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .current_dir("/")
        // std also drops every supplementary group when root changes the user.
        .uid(NOBODY)
        .gid(NOBODY)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
}

fn checked_url(url: &str) -> bool {
    url.starts_with("https://github.com/") && url.len() <= 512 && !url.contains(char::is_whitespace)
}

/// Reads what `fetch-release` printed: nothing in it is trusted (the engine checks the
/// manifest's signature against the release keys); its shape is.
fn parse_release(text: &[u8]) -> Result<Fetched, String> {
    let value: Value = serde_json::from_slice(text).map_err(|err| err.to_string())?;
    let field = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
    let (Some(version), Some(page), Some(manifest), Some(signature)) = (
        field("version"),
        field("page"),
        field("manifest"),
        field("signature"),
    ) else {
        return Err("the fetcher's answer is incomplete".into());
    };
    if version.len() > 32
        || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || !checked_url(&page)
        || manifest.len() > releases::MAX_MANIFEST_BYTES
        || signature.len() > releases::MAX_SIGNATURE_BYTES
    {
        return Err("the fetcher's answer is malformed".into());
    }
    let assets = value
        .get("assets")
        .and_then(Value::as_array)
        .filter(|assets| assets.len() <= 200)
        .ok_or("the fetcher's assets are malformed")?
        .iter()
        .map(|asset| {
            let name = asset.get("name")?.as_str()?.to_owned();
            let url = asset.get("url")?.as_str()?.to_owned();
            let size = asset.get("size")?.as_u64()?;
            let sha256 = match asset.get("sha256")? {
                Value::Null => None,
                Value::String(hex) if hex.len() == 64 => Some(hex.clone()),
                _ => return None,
            };
            (name.len() <= 128 && checked_url(&url)).then_some(Asset {
                name,
                size,
                sha256,
                url,
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or("an asset is malformed")?;
    Ok(Fetched {
        release: Release {
            version,
            page,
            assets,
        },
        manifest: manifest.into_bytes(),
        signature: signature.into_bytes(),
    })
}

/// The version a package file of ours is for, from its name (`vault-desktop-preview_1.2.3_…`).
fn version_of(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let rest = name.strip_prefix(PACKAGE_PREFIX)?;
    Some(rest.split_once('_')?.0.to_owned())
}

impl Machine for System {
    type Held = std::fs::File;

    fn latest(&mut self) -> Result<Fetched, String> {
        let mut child = as_nobody(&["fetch-release"]).map_err(|err| err.to_string())?;
        let mut out = Vec::new();
        let read = child
            .stdout
            .take()
            .ok_or("no output")?
            .take(MAX_RELEASE_ANSWER + 1)
            .read_to_end(&mut out);
        let status = child.wait().map_err(|err| err.to_string())?;
        read.map_err(|err| err.to_string())?;
        if !status.success() || out.len() as u64 > MAX_RELEASE_ANSWER {
            return Err("the release couldn't be read".into());
        }
        parse_release(&out)
    }

    fn prepare_folder(&mut self) -> Result<PathBuf, String> {
        linux_updates::prepare_folder().map_err(|err| format!("{err:#}"))
    }

    fn download(
        &mut self,
        package: &Package,
        to: &Path,
        progress: &mut dyn FnMut(Step),
    ) -> Result<(), UpdateError> {
        if !checked_url(&package.url) {
            return Err(UpdateError::Refused("not a github.com download".into()));
        }
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(to)
            .map_err(|err| UpdateError::Install(err.to_string()))?;
        let size = package.size.to_string();
        let mut child = as_nobody(&["fetch-file", &package.url, &size, &package.sha256])
            .map_err(|err| UpdateError::Network(err.to_string()))?;
        let Some(body) = child.stdout.take() else {
            let _ = child.kill();
            return Err(UpdateError::Network("no output".into()));
        };
        let written = self_update::write_checked(body, package, file, progress);
        if written.is_err() {
            let _ = child.kill();
        }
        let status = child.wait();
        written?;
        if !status.is_ok_and(|status| status.success()) {
            return Err(UpdateError::Network("the download didn't finish".into()));
        }
        progress(Step::Check);
        let held =
            linux_updates::open_held(to, 0).map_err(|err| UpdateError::Install(err.to_string()))?;
        self_update::check_reader(held, package)
    }

    fn hold(&mut self, path: &Path) -> std::io::Result<Self::Held> {
        linux_updates::open_held(path, 0)
    }

    fn run_installer(&mut self, path: &Path) -> Result<(), String> {
        let version = version_of(path).ok_or("not one of the release's packages")?;
        let fields = Command::new(DPKG_DEB)
            .arg("--field")
            .arg(path)
            .args(["Package", "Version", "Architecture"])
            .env_clear()
            .env("PATH", SAFE_PATH)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|err| err.to_string())?;
        let fields = String::from_utf8(fields.stdout).map_err(|_| "unreadable fields")?;
        if !linux_updates::control_matches(&fields, &version, linux_updates::architecture()) {
            return Err("the package isn't this release's".into());
        }
        let folder = path.parent().ok_or("no folder")?;
        let log = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(folder.join("install.log"))
            .map_err(|err| err.to_string())?;
        let log_err = log
            .as_fd()
            .try_clone_to_owned()
            .map_err(|err| err.to_string())?;
        // Fixed arguments and environment: the dependencies come from the system's own
        // repositories, configuration files the person changed are kept, the dpkg lock is
        // waited for (another installation may run).
        let child = Command::new(APT_GET)
            .args([
                "install",
                "--yes",
                "--quiet",
                "--no-install-recommends",
                "-o",
                "DPkg::Lock::Timeout=600",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
            ])
            .arg(path)
            .env_clear()
            .env("PATH", SAFE_PATH)
            .env("DEBIAN_FRONTEND", "noninteractive")
            .env("LC_ALL", "C.UTF-8")
            .current_dir(folder)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(log_err)
            .spawn()
            .map_err(|err| err.to_string())?;
        self.installer = Some(child);
        Ok(())
    }

    fn installer_running(&mut self) -> bool {
        match self.installer.as_mut().map(Child::try_wait) {
            Some(Ok(None)) => true,
            Some(Ok(Some(_)) | Err(_)) => {
                self.installer = None;
                false
            }
            None => false,
        }
    }

    fn copies_running(&mut self) -> bool {
        linux_updates::copies_running()
    }

    fn choice(&mut self, value: &str) -> bool {
        update_service::read_choice(value)
    }

    // A root service doesn't start programs in someone's desktop session: after Close and
    // install the person opens the app again.
    fn mark_reopen(&mut self) {}

    fn clear_reopen(&mut self) {}

    fn reopen(&mut self) {}

    fn clean(&mut self, folder: &Path, keep: Option<&Path>) {
        let Ok(entries) = std::fs::read_dir(folder) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let ours = name.starts_with(PACKAGE_PREFIX) && name.ends_with(".deb");
            if ours
                && Some(entry.path().as_path()) != keep
                && entry.file_type().is_ok_and(|kind| kind.is_file())
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    fn pick(&self, release: &Verified) -> Result<Package, ManifestError> {
        release.deb_package(linux_updates::architecture(), self.integrations)
    }
}

/// `vault-updater fetch-release`: as `nobody`, GitHub's newest release, its manifest and its
/// signature, printed for the service (which trusts none of it).
pub fn fetch_release() -> ExitCode {
    if !unprivileged() {
        return ExitCode::from(2);
    }
    let fetched = vault_platform::updates::latest_unchecked().and_then(|release| {
        let (manifest, signature) = vault_platform::updates::manifest_files(&release)?;
        Ok((release, manifest, signature))
    });
    let Ok((release, manifest, signature)) = fetched else {
        return ExitCode::from(1);
    };
    let (Ok(manifest), Ok(signature)) = (String::from_utf8(manifest), String::from_utf8(signature))
    else {
        return ExitCode::from(1);
    };
    let assets: Vec<Value> = release
        .assets
        .iter()
        .map(|asset| {
            json!({"name": asset.name, "size": asset.size, "sha256": asset.sha256, "url": asset.url})
        })
        .collect();
    let answer = json!({
        "version": release.version,
        "page": release.page,
        "assets": assets,
        "manifest": manifest,
        "signature": signature,
    });
    println!("{answer}");
    ExitCode::SUCCESS
}

/// `vault-updater fetch-file <url> <size> <sha256>`: as `nobody`, one package written to
/// standard output (the service checks it again as it reads).
pub fn fetch_file(url: &str, size: &str, sha256: &str) -> ExitCode {
    if !unprivileged() {
        return ExitCode::from(2);
    }
    let (Ok(size), true) = (size.parse::<u64>(), checked_url(url)) else {
        return ExitCode::from(2);
    };
    let package = Package {
        name: "package".into(),
        size,
        sha256: sha256.to_owned(),
        url: url.to_owned(),
    };
    let Ok(out) = std::io::stdout().as_fd().try_clone_to_owned() else {
        return ExitCode::from(1);
    };
    match self_update::fetch_into(&package, std::fs::File::from(out), &mut |_| {}) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("vault-updater fetch: {err}");
            ExitCode::from(1)
        }
    }
}

/// The fetchers never run as root, and keep their memory to themselves.
fn unprivileged() -> bool {
    if linux_updates::is_root() || !vault_platform::process::protect_memory() {
        eprintln!("vault-updater: the fetchers run as an unprivileged user only");
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fetchers_answer_is_read_strictly() {
        let good = json!({
            "version": "1.2.3",
            "page": "https://github.com/o/r/releases/tag/v1.2.3",
            "assets": [{"name": "manifest.json", "size": 10, "sha256": null,
                        "url": "https://github.com/o/r/releases/download/v1.2.3/manifest.json"}],
            "manifest": "{}",
            "signature": "sig",
        });
        let fetched = parse_release(good.to_string().as_bytes()).unwrap();
        assert_eq!(fetched.release.version, "1.2.3");
        assert_eq!(fetched.release.assets.len(), 1);
        for (key, value) in [
            ("version", json!("1.2.3; rm")),
            ("page", json!("https://evil.example/")),
            (
                "assets",
                json!([{"name": "x", "size": 1, "sha256": null,
                               "url": "file:///etc/shadow"}]),
            ),
            (
                "assets",
                json!([{"name": "x", "size": 1, "sha256": "short",
                               "url": "https://github.com/x"}]),
            ),
            (
                "manifest",
                json!("x".repeat(releases::MAX_MANIFEST_BYTES + 1)),
            ),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(parse_release(bad.to_string().as_bytes()).is_err(), "{key}");
        }
        assert!(parse_release(b"not json").is_err());
    }

    #[test]
    fn package_versions_come_from_our_names_only() {
        assert_eq!(
            version_of(Path::new(
                "/var/cache/vault-updater/vault-desktop-preview_1.2.3_amd64-mcp.deb"
            ))
            .as_deref(),
            Some("1.2.3")
        );
        assert_eq!(version_of(Path::new("/tmp/other_1.2.3_amd64.deb")), None);
        assert!(checked_url(
            "https://github.com/o/r/releases/download/v1/x.deb"
        ));
        assert!(!checked_url("http://github.com/o/r"));
        assert!(!checked_url("https://github.com.evil.example/"));
    }

    #[test]
    fn only_our_packages_are_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "vault-desktop-preview_1.0.0_amd64.deb",
            "install.log",
            "other.deb",
        ] {
            std::fs::write(dir.path().join(name), b"x").unwrap();
        }
        System::new(false).clean(dir.path(), None);
        let mut left: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["install.log", "other.deb"]);
    }
}
