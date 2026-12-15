//! Linux native messaging. Only the browser protocol runs here. SO_PEERCRED
//! authenticates a user, not a program. The extension and desktop authenticate
//! requests with the existing pairing, counter and sealed envelope. In particular
//! this socket must never be used as an authenticated CLI or updater pipe.

use std::{
    fs,
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::{Path, PathBuf},
    time::Duration,
};

use super::{HOST_NAME, firefox_manifest_json, manifest_json, read_frame, same_json, write_frame};
use crate::local_socket::{Endpoint, desktop_runtime, peer_uid, uid};
use anyhow::{Context, Result, ensure};
use zeroize::Zeroizing;

fn manifests(config: &Path, home: &Path, host: &Path) -> Vec<(PathBuf, String)> {
    let name = format!("{HOST_NAME}.json");
    let mut paths: Vec<_> = [
        "google-chrome",
        "google-chrome-for-testing",
        "chromium",
        "microsoft-edge",
        "BraveSoftware/Brave-Browser",
        "vivaldi",
        "opera",
    ]
    .iter()
    .map(|root| {
        (
            config.join(root).join("NativeMessagingHosts").join(&name),
            manifest_json(host),
        )
    })
    .collect();
    paths.push((
        home.join(".mozilla/native-messaging-hosts").join(name),
        firefox_manifest_json(host),
    ));
    paths
}

fn paths(host: &Path) -> Result<Vec<(PathBuf, String)>> {
    ensure!(
        host.is_absolute() && host.to_str().is_some(),
        "invalid native host path"
    );
    let config = dirs::config_dir().context("missing user configuration directory")?;
    let home = dirs::home_dir().context("missing home directory")?;
    Ok(manifests(&config, &home, host))
}

fn publish(path: &Path, json: &str) -> Result<()> {
    let parent = path.parent().context("missing manifest directory")?;
    fs::create_dir_all(parent)?;
    let meta = fs::symlink_metadata(parent)?;
    ensure!(
        meta.is_dir() && meta.uid() == uid() && meta.mode() & 0o022 == 0,
        "unsafe native host directory"
    );
    let staged = parent.join(format!(
        ".{HOST_NAME}-{}",
        vault_core::sync::DeviceId::generate()?.to_hex()
    ));
    crate::files::write_private_new(&staged, json.as_bytes())?;
    // Rename over a link itself, never truncate its target.
    if let Err(error) = fs::rename(&staged, path) {
        let _ = fs::remove_file(staged);
        return Err(error.into());
    }
    Ok(())
}

pub fn register_host(host: &Path) -> Result<()> {
    for (path, json) in paths(host)? {
        if !same_json(&path, &json) {
            publish(&path, &json)?;
        }
    }
    Ok(())
}

pub fn registration_intact(host: &Path) -> bool {
    paths(host).is_ok_and(|files| files.iter().all(|(path, json)| same_json(path, json)))
}

pub fn unregister_host() {
    if let Ok(host) = std::env::current_exe()
        && let Ok(files) = paths(&host)
    {
        for (path, json) in files {
            if same_json(&path, &json) {
                let _ = fs::remove_file(path);
            }
        }
    }
}

pub fn pipe_name() -> Result<String> {
    desktop_runtime()?
        .join("browser.sock")
        .into_os_string()
        .into_string()
        .map_err(|_| anyhow::anyhow!("non-Unicode session directory"))
}

#[derive(Debug)]
pub struct Server {
    listener: Endpoint,
}

impl Server {
    pub fn bind(name: &str, host: &Path) -> Result<Self> {
        ensure!(
            host == std::env::current_exe()? && name == pipe_name()?,
            "unexpected browser endpoint"
        );
        Self::at(Path::new(name))
    }

    fn at(path: &Path) -> Result<Self> {
        Ok(Self {
            listener: Endpoint::bind(path)?,
        })
    }

    pub fn serve_one(&mut self, answer: impl FnOnce(&[u8]) -> Vec<u8>) -> Result<bool> {
        let stream = self.listener.accept()?;
        let timeout = Some(Duration::from_secs(3));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        let Some(message) = read_frame(&stream)? else {
            return Ok(false);
        };
        let reply = Zeroizing::new(answer(&Zeroizing::new(message)));
        write_frame(&stream, &reply)?;
        Ok(true)
    }
}

pub fn wake(name: &str) {
    let _ = UnixStream::connect(name);
}

fn exchange(path: &Path, message: &[u8]) -> Result<Vec<u8>> {
    let stream = UnixStream::connect(path)?;
    ensure!(peer_uid(&stream)? == uid(), "wrong browser socket owner");
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.set_read_timeout(Some(Duration::from_secs(125)))?;
    write_frame(&stream, message)?;
    read_frame(&stream)?.context("browser link closed")
}

pub fn request(name: &str, host: &Path, message: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        host == std::env::current_exe()? && name == pipe_name()?,
        "unexpected browser endpoint"
    );
    exchange(Path::new(name), message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_socket_is_private_bounded_and_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("vault");
        crate::local_socket::private_dir(&runtime).unwrap();
        let path = runtime.join("browser.sock");
        let mut server = Server::at(&path).unwrap();
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        assert!(Server::at(&path).is_err());
        std::thread::scope(|scope| {
            let response = scope.spawn(|| exchange(&path, b"sealed"));
            assert!(
                server
                    .serve_one(|data| {
                        assert_eq!(data, b"sealed");
                        b"reply".to_vec()
                    })
                    .unwrap()
            );
            assert_eq!(response.join().unwrap().unwrap(), b"reply");
        });
        use std::io::Write;
        let mut client = UnixStream::connect(&path).unwrap();
        client.write_all(&u32::MAX.to_le_bytes()).unwrap();
        assert!(server.serve_one(|_| panic!("oversized request")).is_err());
        drop(server);
        Server::at(&path).unwrap();
    }

    #[test]
    fn native_manifests_allow_only_the_extension_and_replace_links_safely() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let files = manifests(&root.join("config"), root, Path::new("/opt/test host"));
        let other = root.join("untouched");
        fs::write(&other, b"test").unwrap();
        for (path, json) in files {
            publish(&path, &json).unwrap();
            let data: serde_json::Value = serde_json::from_str(&json).unwrap();
            if path.starts_with(root.join(".mozilla")) {
                assert_eq!(
                    data["allowed_extensions"],
                    serde_json::json!([super::super::GECKO_ID])
                );
            } else {
                assert_eq!(
                    data["allowed_origins"],
                    serde_json::json!([super::super::extension_origin()])
                );
            }
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&other, &path).unwrap();
            assert!(!same_json(&path, &json));
            publish(&path, &json).unwrap();
            assert!(same_json(&path, &json));
            assert_eq!(fs::read(&other).unwrap(), b"test");
        }
    }
}
