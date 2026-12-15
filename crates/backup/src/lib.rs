//! Optional desktop tools. No access to an open vault, keyring or browser.
mod archive;
mod catalog;
mod engine;
pub mod installers;
mod restore;

pub use archive::{Backup, Opened, RestorePlan, Restored, Saved, Summary};
pub use catalog::{Category, Source, discover, inventory};
pub use engine::{Engine, is_pinned, take_detail};
pub use restore::{Places, Tally};
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Io,
    Invalid,
    Changed,
    Engine,
    Incomplete,
    Weak,
    Corrupt,
    Empty,
    Recursive,
    Link,
    Cancelled,
    /// The chosen drive keeps no access rights (FAT, exFAT): recovered files would be open to
    /// anyone there.
    Private,
}
pub type Result<T> = std::result::Result<T, Error>;
impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

/// `path` itself, never followed: a link or a junction (a reparse point that names another
/// place) is refused. Other reparse points are files and folders like any (OneDrive's, kept
/// on this computer or in the cloud).
fn plain(path: &Path) -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_symlink() || (!meta.is_dir() && !meta.is_file()) {
        return Err(Error::Link);
    }
    Ok(meta)
}

fn local(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::Invalid);
    }
    #[cfg(windows)]
    if !matches!(path.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
    {
        return Err(Error::Invalid);
    }
    let mut current = std::path::PathBuf::new();
    for c in path.components() {
        if matches!(c, std::path::Component::ParentDir) {
            return Err(Error::Invalid);
        }
        current.push(c);
        if matches!(c, std::path::Component::Normal(_)) {
            plain(&current)?;
        }
    }
    Ok(())
}

fn fingerprint(path: &Path) -> Result<[u8; 32]> {
    if !plain(path)?.is_file() {
        return Err(Error::Invalid);
    }
    Ok(digest_of(fs::File::open(path)?)?)
}

/// The SHA-256 of everything `reader` gives.
fn digest_of(mut reader: impl io::Read) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut chunk = Zeroizing::new(vec![0; 128 * 1024]);
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        hash.update(&chunk[..n]);
    }
    Ok(hash.finalize().into())
}

#[cfg(test)]
mod tests;
