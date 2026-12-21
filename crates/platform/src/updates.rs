//! The project's releases on GitHub, as the apps ask for them: the desktop's updates (Settings
//! → About) and the phone's when they come from GitHub (the phone's default; Settings → About
//! and updates). Asked on the button, and every hour while the app runs unless the person turns
//! that off (AGENTS.md §4.1, rule 5): anonymous HTTPS requests to GitHub, nothing about the
//! vault or this device in them. The answer is read and checked by `vault_sync_wire::releases`.
//! A request the network failed (a name that didn't resolve, a connection that didn't open) is
//! made again after a moment: a phone's DNS often fails for a second, for every app on it.
//!
//! A release counts only with its manifest signed offline by one of
//! `releases::RELEASE_KEYS` (CRYPTO.md §9): [`latest`] downloads `manifest.json` and its
//! `manifest.json.minisig` with the release list and hands back the release only once they
//! check out, so no newer version is ever told or offered without them. A file is then taken
//! only as that manifest lists it (its size and SHA-256, which GitHub's own digest, when it
//! gives one, must agree with): the phone's package, and the browser extension's zip. Android
//! installs the package only when it is this app, newer, and signed with the same certificate
//! as the app already installed (the phone checks that before Android's installer gets it, and
//! Android checks it again). The desktop app's program is taken the same way and replaces the
//! running one (`self_update`).

use std::{io::Read, time::Duration};

use sha2::{Digest, Sha256};
use vault_sync_wire::{
    MAX_APP_BYTES,
    releases::{self, ManifestError, Package, Release, Verified},
};

pub(crate) const USER_AGENT: &str = "entropy-password-manager";

/// How long to wait before each further try of a request the network failed.
pub(crate) const RETRY_WAITS: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(5)];

/// The newest release of the project, with its manifest checked against
/// `releases::RELEASE_KEYS`. Blocks: call it off the UI thread.
pub fn latest() -> Result<Verified, String> {
    let release = latest_unchecked()?;
    let version = release.version.clone();
    checked(release).map_err(|err| format!("release {version}: {err}"))
}

/// `release` with its manifest and signature downloaded and checked.
fn checked(release: Release) -> Result<Verified, String> {
    let (manifest, signature) = manifest_files(&release)?;
    release
        .verify(&manifest, &signature, &releases::RELEASE_KEYS)
        .map_err(|err| err.to_string())
}

/// The manifest of `release` and its signature, downloaded (each at most its size limit) but
/// not checked: the update service checks them itself ([`Release::verify`]).
pub fn manifest_files(release: &Release) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (manifest, signature) = release.manifest_assets().map_err(|err| err.to_string())?;
    let manifest = fetch(&manifest.url, manifest.size, releases::MAX_MANIFEST_BYTES)?;
    let signature = fetch(
        &signature.url,
        signature.size,
        releases::MAX_SIGNATURE_BYTES,
    )?;
    Ok((manifest, signature))
}

/// GitHub's answer for the newest release, not checked yet: nothing is taken from it before
/// [`Release::verify`].
pub fn latest_unchecked() -> Result<Release, String> {
    // Redirects are followed by hand, and only within GitHub's API ([`api_redirect`]).
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(20)))
        .user_agent(USER_AGENT)
        .build()
        .into();
    let body = with_retries(&RETRY_WAITS, || {
        api_get(&agent, &releases::latest_url(releases::REPOSITORY))
    })?;
    Release::parse(&body).ok_or_else(|| "GitHub's answer isn't a release".to_owned())
}

/// Where GitHub's API answers.
const API: &str = "https://api.github.com/";

/// How many redirects within GitHub's API one request follows.
const API_REDIRECTS: usize = 3;

/// GitHub's API's answer for `url`. A renamed repository's address answers with a redirect to
/// the same request by the repository's number (`https://api.github.com/repositories/<id>/…`):
/// that is followed, and only that, a redirect anywhere else is an error. The apps before 0.8.0
/// followed none, so the repository's rename stopped their updates.
fn api_get(agent: &ureq::Agent, url: &str) -> Result<Vec<u8>, ureq::Error> {
    let mut url = url.to_owned();
    for _ in 0..=API_REDIRECTS {
        let mut answer = agent
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .call()?;
        if !answer.status().is_redirection() {
            return answer
                .body_mut()
                .with_config()
                .limit(1024 * 1024)
                .read_to_vec();
        }
        url = answer
            .headers()
            .get("location")
            .and_then(|location| location.to_str().ok())
            .and_then(api_redirect)
            .ok_or(ureq::Error::RedirectFailed)?;
    }
    Err(ureq::Error::TooManyRedirects)
}

/// `location`, a redirect's target, when it is within GitHub's API: an absolute HTTPS address
/// on api.github.com, nothing in it that isn't a URL's.
fn api_redirect(location: &str) -> Option<String> {
    let path = location.strip_prefix(API)?;
    (location.len() <= 2048
        && path
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'@' | b'#')))
    .then(|| location.to_owned())
}

/// The phone app's package of `release`, downloaded and checked against what its manifest
/// lists for it (size and SHA-256). Blocks: call it off the UI thread.
pub fn phone_package(release: &Verified) -> Result<Vec<u8>, String> {
    phone_package_with_progress(release, &mut |_, _| {})
}

/// Report actual bytes received against the size in the signed manifest.
/// A completed transfer still needs to pass the digest and Android checks.
pub fn phone_package_with_progress(
    release: &Verified,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<Vec<u8>, String> {
    let package = release
        .phone_package()
        .map_err(|err| format!("release {}: {err}", release.version()))?;
    let bytes = fetch_with_progress(&package.url, package.size, MAX_APP_BYTES, progress)?;
    check_package(&bytes, package.size, &package.sha256)?;
    Ok(bytes)
}

/// Why the extension's zip of a release wasn't had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageError {
    /// The release has none: nothing to take.
    None,
    /// What came isn't what the manifest lists (size or SHA-256), the manifest doesn't list it,
    /// or GitHub refused: said.
    Refused(String),
    /// The network failed: tried again at the next look.
    Network(String),
}

/// The browser extension's zip of `release` (`Entropy-extension-<version>.zip`), downloaded and
/// checked against what its manifest lists for it (size and SHA-256), like the phone's package.
/// Blocks: call it off the UI thread.
pub fn extension_package(release: &Verified) -> Result<Vec<u8>, PackageError> {
    let package = match release.extension_package() {
        Ok(package) => package,
        Err(ManifestError::NoFile(_)) => return Err(PackageError::None),
        Err(err) => return Err(PackageError::Refused(err.to_string())),
    };
    download(&package, releases::MAX_EXTENSION_BYTES).map_err(|err| {
        if err.starts_with(NETWORK) {
            PackageError::Network(err)
        } else {
            PackageError::Refused(err)
        }
    })
}

/// How a failure of the network starts, in [`fetch`]'s errors.
pub(crate) const NETWORK: &str = "the network failed: ";

/// `package`, downloaded (at most `max` bytes) and checked against what the manifest lists for
/// it.
fn download(package: &Package, max: usize) -> Result<Vec<u8>, String> {
    let bytes = fetch(&package.url, package.size, max)?;
    check_package(&bytes, package.size, &package.sha256)?;
    Ok(bytes)
}

/// The file at `url` (github.com, which sends it on to its file store): `size` bytes, at most
/// `max`.
fn fetch(url: &str, size: u64, max: usize) -> Result<Vec<u8>, String> {
    fetch_with_progress(url, size, max, &mut |_, _| {})
}

fn fetch_with_progress(
    url: &str,
    size: u64,
    max: usize,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<Vec<u8>, String> {
    let capacity = usize::try_from(size).map_err(|_| "the file is too large")?;
    if capacity > max {
        return Err("the file is too large".into());
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        // github.com sends a file on to its file store.
        .max_redirects(4)
        .timeout_global(Some(Duration::from_secs(15 * 60)))
        .user_agent(USER_AGENT)
        .build()
        .into();
    let mut failed_network = false;
    let bytes = with_retries(&RETRY_WAITS, || {
        let got = agent.get(url).call().and_then(|answer| {
            read_download(answer.into_body().into_reader(), capacity, progress)
                .map_err(ureq::Error::from)
        });
        failed_network = got.as_ref().is_err_and(network_failed);
        got
    })
    .map_err(|err| {
        if failed_network {
            format!("{NETWORK}{err}")
        } else {
            err
        }
    })?;
    if u64::try_from(bytes.len()).ok() != Some(size) {
        return Err("the file downloaded isn't the size the release lists".into());
    }
    Ok(bytes)
}

/// Shared bounded reader for package downloads from either source. Keep at
/// most one extra byte so callers can distinguish excess data from exact EOF.
/// The caller bounds `expected` against its own size limit before allocation.
pub(crate) fn read_download(
    mut reader: impl Read,
    expected: usize,
    progress: &mut dyn FnMut(u64, u64),
) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(expected + 1);
    let mut chunk = [0_u8; 32 * 1024];
    progress(0, expected as u64);
    while bytes.len() <= expected {
        let limit = chunk.len().min(expected + 1 - bytes.len());
        let n = match reader.read(&mut chunk[..limit]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        bytes.extend_from_slice(&chunk[..n]);
        if bytes.len() <= expected {
            progress(bytes.len() as u64, expected as u64);
        }
    }
    Ok(bytes)
}

/// Makes `request`, and again after each of `waits` while the network fails it. What the
/// server answered (an HTTP error, a body too large) is never asked again.
pub(crate) fn with_retries<T>(
    waits: &[Duration],
    mut request: impl FnMut() -> Result<T, ureq::Error>,
) -> Result<T, String> {
    let mut waits = waits.iter();
    loop {
        match request() {
            Ok(value) => return Ok(value),
            Err(err) => match waits.next() {
                Some(wait) if network_failed(&err) => std::thread::sleep(*wait),
                _ => return Err(err.to_string()),
            },
        }
    }
}

/// The network failed the request: the name didn't resolve, the connection didn't open or
/// broke off. A timeout isn't tried again (the next would take as long).
fn network_failed(err: &ureq::Error) -> bool {
    matches!(
        err,
        ureq::Error::Io(_) | ureq::Error::HostNotFound | ureq::Error::ConnectionFailed
    )
}

/// Whether `bytes` are the package a manifest lists: `size` bytes with SHA-256 `sha256`.
fn check_package(bytes: &[u8], size: u64, sha256: &str) -> Result<(), String> {
    if u64::try_from(bytes.len()).ok() != Some(size) {
        return Err("the package downloaded isn't the size its manifest lists".into());
    }
    let got: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if got != sha256 {
        return Err(
            "the package downloaded isn't the one its manifest lists (SHA-256 differs)".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use vault_sync_wire::releases::testing::{TestKey, verified};

    use super::*;

    #[test]
    fn a_request_the_network_failed_is_made_again_an_answer_is_not() {
        let no_wait = [Duration::ZERO; 2];
        let mut tries = 0;
        let got = with_retries(&no_wait, || {
            tries += 1;
            if tries < 3 {
                Err(ureq::Error::HostNotFound)
            } else {
                Ok(tries)
            }
        });
        assert_eq!(got, Ok(3), "a name that didn't resolve, twice");

        let mut tries = 0;
        let got: Result<(), String> = with_retries(&no_wait, || {
            tries += 1;
            Err(ureq::Error::ConnectionFailed)
        });
        assert!(got.is_err());
        assert_eq!(tries, 3, "three tries, then the error");

        let mut tries = 0;
        let got: Result<(), String> = with_retries(&no_wait, || {
            tries += 1;
            Err(ureq::Error::StatusCode(404))
        });
        assert!(got.is_err());
        assert_eq!(tries, 1, "GitHub's answer isn't asked again");
    }

    /// The redirect GitHub's API answers a renamed repository's address with is followed; one
    /// that leaves the API is not.
    #[test]
    fn only_redirects_within_githubs_api_are_followed() {
        let renamed = "https://api.github.com/repositories/1468030882/releases/latest";
        assert_eq!(api_redirect(renamed).as_deref(), Some(renamed));
        for elsewhere in [
            "http://api.github.com/repositories/1/releases/latest",
            "https://api.github.com.example.com/releases/latest",
            "https://github.com/o/r/releases/latest",
            "https://example.com/https://api.github.com/",
            "/repositories/1/releases/latest",
            "https://api.github.com/a b",
            "https://api.github.com/@example.com",
            "https://api.github.com/\\example.com",
            "https://API.GITHUB.COM/repositories/1",
        ] {
            assert_eq!(api_redirect(elsewhere), None, "{elsewhere}");
        }
        assert_eq!(
            api_redirect(&format!("{API}{}", "a".repeat(4096))),
            None,
            "too long"
        );
    }

    #[test]
    fn progress_measures_the_stream_and_never_approves_an_unexpected_size() {
        let data = vec![7; 100_000];
        let mut ticks = Vec::new();
        let exact = read_download(data.as_slice(), data.len(), &mut |n, total| {
            ticks.push((n, total))
        })
        .unwrap();
        assert_eq!(exact, data);
        assert_eq!(ticks.first(), Some(&(0, 100_000)));
        assert_eq!(ticks.last(), Some(&(100_000, 100_000)));
        assert!(ticks.len() > 3 && ticks.windows(2).all(|w| w[0].0 < w[1].0));
        let extra = read_download(data.as_slice(), 4, &mut |n, total| assert!(n <= total)).unwrap();
        assert_eq!(extra.len(), 5);
        assert!(check_package(&extra, 4, "").is_err());
        let short = read_download(&data[..3], 4, &mut |_, _| {}).unwrap();
        assert!(check_package(&short, 4, "").is_err());
    }

    #[test]
    fn a_package_is_taken_only_as_the_manifest_lists_it() {
        let bytes = b"a test package";
        let sha256: String = Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(check_package(bytes, 14, &sha256).is_ok());
        assert!(check_package(bytes, 15, &sha256).is_err(), "another size");
        assert!(
            check_package(b"a test packagE", 14, &sha256).is_err(),
            "other bytes"
        );
        assert!(
            check_package(bytes, 14, &"0".repeat(64)).is_err(),
            "another digest"
        );
    }

    /// The phone's package of a signed release: what is downloaded is checked against the
    /// manifest's SHA-256, so a package swapped on GitHub's side (same name and size, other
    /// bytes, and GitHub's digest of the new bytes) is refused.
    #[test]
    fn a_package_whose_sha256_differs_from_the_manifest_is_refused() {
        let key = TestKey::new();
        let name = releases::phone_package_name("1.2.3");
        let signed: &[u8] = b"PK the package the owner signed";
        let release = verified("1.2.3", &[(&name, signed)], &key);
        let package = release.phone_package().unwrap();
        assert!(check_package(signed, package.size, &package.sha256).is_ok());
        let swapped: &[u8] = b"PK another package, same size!!";
        assert_eq!(swapped.len(), signed.len());
        assert!(check_package(swapped, package.size, &package.sha256).is_err());
        // The extension's zip, missing from the release: nothing to take, said apart from a
        // refusal.
        assert_eq!(extension_package(&release), Err(PackageError::None));
    }
}
