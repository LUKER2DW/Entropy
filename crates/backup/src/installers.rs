//! Installing local packages is separate from opening or restoring an archive.
//! No script, command line or package identity is ever read from a backup.
use crate::{Error, Result, fingerprint, local, plain};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Exe,
    Msi,
    Deb,
    Rpm,
    Package,
}
fn format(name: &str, windows: bool) -> Option<Format> {
    let n = name.to_ascii_lowercase();
    if windows {
        if n.ends_with(".exe") {
            Some(Format::Exe)
        } else if n.ends_with(".msi") {
            Some(Format::Msi)
        } else {
            None
        }
    } else if n.ends_with(".deb") {
        Some(Format::Deb)
    } else if n.ends_with(".rpm") {
        Some(Format::Rpm)
    } else if n.ends_with(".pkg.tar.zst") || n.ends_with(".pkg.tar.xz") {
        Some(Format::Package)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct Package {
    original: PathBuf,
    hash: [u8; 32],
    kind: Format,
    pub bytes: u64,
}
impl Package {
    pub fn path(&self) -> &Path {
        &self.original
    }
    pub fn sha256(&self) -> String {
        self.hash.iter().map(|b| format!("{b:02x}")).collect()
    }
}

pub fn prepare(parent: &Path) -> Result<()> {
    local(parent)?;
    for os in ["Windows", "Linux"] {
        let path = parent.join(os);
        if !path.try_exists()? {
            fs::create_dir(&path)?;
        }
        if !plain(&path)?.is_dir() {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

pub fn scan(parent: &Path) -> Result<Vec<Package>> {
    scan_for(parent, cfg!(windows))
}
fn scan_for(parent: &Path, windows: bool) -> Result<Vec<Package>> {
    let folder = parent.join(if windows { "Windows" } else { "Linux" });
    local(&folder)?;
    let mut batch = Vec::new();
    for item in fs::read_dir(folder)? {
        let path = item?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::Invalid)?;
        let Some(kind) = format(name, windows) else {
            continue;
        };
        if name
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
            || name.starts_with('-')
            || name.contains(':')
        {
            return Err(Error::Invalid);
        }
        let meta = plain(&path)?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(Error::Invalid);
        }
        batch.push(Package {
            hash: fingerprint(&path)?,
            original: path,
            bytes: meta.len(),
            kind,
        });
        if batch.len() > 256 {
            return Err(Error::Invalid);
        }
    }
    batch.sort_by(|a, b| a.original.cmp(&b.original));
    if batch.is_empty() {
        return Err(Error::Empty);
    }
    Ok(batch)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Reboot,
    Failed,
    Changed,
}

pub fn install(batch: &[Package], progress: &dyn Fn(usize) -> bool) -> Vec<Outcome> {
    execute(batch, progress, launch)
}

fn execute(
    batch: &[Package],
    progress: &dyn Fn(usize) -> bool,
    mut runner: impl FnMut(Format, &Path) -> Result<Outcome>,
) -> Vec<Outcome> {
    let mut results = Vec::new();
    for (n, item) in batch.iter().enumerate() {
        if !progress(n + 1) {
            break;
        }
        // An isolated copy prevents a sibling DLL or an installer swapped on the
        // removable drive from running with the approved package's identity.
        let result = (|| {
            local(&item.original)?;
            let dir = tempfile::tempdir()?;
            let path = dir
                .path()
                .join(item.original.file_name().ok_or(Error::Invalid)?);
            fs::copy(&item.original, &path)?;
            if fingerprint(&path)? != item.hash {
                return Ok(Outcome::Changed);
            }
            runner(item.kind, &path)
        })()
        .unwrap_or(Outcome::Failed);
        results.push(result);
        if result == Outcome::Changed {
            break;
        }
    }
    results
}

fn launch(kind: Format, path: &Path) -> Result<Outcome> {
    #[cfg(windows)]
    let mut command = {
        use std::os::windows::process::CommandExt;
        let mut c = match kind {
            Format::Exe => {
                return vault_platform::desktop_backup::run_setup(path)
                    .map(|success| {
                        if success {
                            Outcome::Success
                        } else {
                            Outcome::Failed
                        }
                    })
                    .map_err(|_| Error::Io);
            }
            Format::Msi => {
                let mut c = Command::new(r"C:\Windows\System32\msiexec.exe");
                c.arg("/i").arg(path).args(["/passive", "/norestart"]);
                c
            }
            _ => return Err(Error::Invalid),
        };
        c.creation_flags(0x08000000);
        c
    };
    #[cfg(not(windows))]
    let mut command = {
        let args = match kind {
            Format::Deb => ["/usr/bin/dpkg", "--install"],
            Format::Rpm => ["/usr/bin/rpm", "-U"],
            Format::Package => ["/usr/bin/pacman", "-U"],
            _ => return Err(Error::Invalid),
        };
        let mut c = Command::new("/usr/bin/pkexec");
        c.args(args);
        if kind == Format::Package {
            c.arg("--noconfirm");
        }
        c.arg(path);
        c
    };
    let status = command
        .current_dir(path.parent().ok_or(Error::Invalid)?)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(match status.code() {
        Some(0) => Outcome::Success,
        Some(3010 | 1641) if kind == Format::Msi => Outcome::Reboot,
        _ => Outcome::Failed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separate_queues_and_check_before_launch() {
        let d = tempfile::tempdir().unwrap();
        prepare(d.path()).unwrap();
        for name in [
            "Windows/01 setup.EXE",
            "Windows/02.msi",
            "Windows/no.cmd",
            "Windows/no.deb",
            "Linux/01.deb",
            "Linux/02.rpm",
            "Linux/03.pkg.tar.zst",
            "Linux/no.exe",
            "Linux/no.sh",
        ] {
            fs::write(d.path().join(name), b"test only").unwrap();
        }
        let win = scan_for(d.path(), true).unwrap();
        let linux = scan_for(d.path(), false).unwrap();
        assert_eq!(win.len(), 2);
        assert_eq!(linux.len(), 3);
        fs::write(win[1].path(), b"tampered").unwrap();
        let results = execute(&win, &|_| true, |kind, p| {
            assert_eq!(kind, Format::Exe);
            assert_eq!(fs::read(p).unwrap(), b"test only");
            assert!(!p.starts_with(d.path()));
            Ok(Outcome::Success)
        });
        assert_eq!(results, [Outcome::Success, Outcome::Changed]);
        let mut kinds = Vec::new();
        execute(&linux, &|n| n <= 2, |k, _| {
            kinds.push(k);
            Ok(Outcome::Success)
        });
        assert_eq!(kinds, [Format::Deb, Format::Rpm]);
    }
}
