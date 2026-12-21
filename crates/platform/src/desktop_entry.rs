//! User-scoped freedesktop launchers. Never edit a profile, run a shell or
//! override a MIME default. Only replace files created by this integration.
use crate::files;
use anyhow::{Context, Result, ensure};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

const NAME: &str = "vault-desktop.desktop";
/// The `.vault` handler's own file: another name than the package's launcher, which a user
/// file of the same name would replace in the menus, and hidden from them (it only offers
/// Entropy in Open With). Older copies wrote theirs as [`NAME`], removed when it is ours.
const OPEN_NAME: &str = "vault-desktop-open.desktop";
const HEADER: &str =
    "[Desktop Entry]\nType=Application\nName=Entropy\nX-Vault-Managed=true\nTerminal=false\n";
const MIME: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="application/x-vault-desktop">
    <comment>Entropy</comment>
    <glob pattern="*.vault"/>
  </mime-type>
</mime-info>
"#;

fn entry(exe: &Path, login: bool) -> Result<String> {
    let path = exe.to_str().context("invalid launcher path")?;
    ensure!(
        exe.is_absolute() && !path.chars().any(char::is_control),
        "invalid launcher path"
    );
    // Desktop entries unescape the value before parsing the quoted argument.
    // Field codes must never come from the executable's name.
    let mut quoted = String::from("\"");
    for c in path.chars() {
        match c {
            '%' => quoted.push_str("%%"),
            '\\' => quoted.push_str(r"\\\\"),
            '"' | '$' | '\u{60}' => {
                quoted.push_str(r"\\");
                quoted.push(c);
            }
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    if login {
        Ok(format!("{HEADER}Exec={quoted} {}\n", crate::autostart::ARG))
    } else {
        Ok(format!(
            "{HEADER}Exec={quoted} %f\nMimeType=application/x-vault-desktop;\nNoDisplay=true\nIcon=vault-desktop\n"
        ))
    }
}

/// The `.vault` handler older copies wrote as [`NAME`].
fn former_open_entry(exe: &Path) -> Result<String> {
    let current = entry(exe, false)?;
    Ok(current.replace(
        "NoDisplay=true\nIcon=vault-desktop\n",
        "Categories=Utility;Security;\nIcon=dialog-password\n",
    ))
}

fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    match files::read_limited(path, 16384) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

// Match only the exact launchers or MIME definition this program used to own.
fn matches_entry(bytes: &[u8], wanted: &str) -> bool {
    bytes == wanted.as_bytes()
        || bytes
            == wanted
                .replace("Name=Entropy\n", "Name=Vault\n")
                .replace("<comment>Entropy</comment>", "<comment>Vault</comment>")
                .as_bytes()
}

fn write(path: &Path, data: &str) -> Result<bool> {
    let parent = path.parent().context("missing launcher directory")?;
    files::user_config_dir(parent)?;
    if let Some(old) = read(path)? {
        if old == data.as_bytes() {
            return Ok(false);
        }
        ensure!(
            matches_entry(&old, data)
                || (data.starts_with(HEADER) && old.starts_with(HEADER.as_bytes())),
            "unmanaged launcher"
        );
    }
    let tmp = parent.join(format!(
        ".vault-{}",
        vault_core::sync::DeviceId::generate()?.to_hex()
    ));
    files::write_private_new(&tmp, data.as_bytes())?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(tmp);
        return Err(err.into());
    }
    Ok(true)
}

fn remove(path: &Path, expected: &str) -> Result<bool> {
    if !read(path)?.is_some_and(|b| matches_entry(&b, expected)) {
        return Ok(false);
    }
    fs::remove_file(path)?;
    Ok(true)
}

pub(crate) mod autostart {
    use super::*;
    fn file() -> Result<PathBuf> {
        Ok(dirs::config_dir()
            .context("missing configuration directory")?
            .join("autostart")
            .join(NAME))
    }

    pub(crate) fn is_on(_: &str, _: &str) -> bool {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        file().and_then(|p| read(&p)).is_ok_and(|v| {
            v.is_some_and(|data| entry(&exe, true).is_ok_and(|e| matches_entry(&data, &e)))
        })
    }

    pub(crate) fn set(_: &str, _: &str, exe: &Path, on: bool) -> Result<()> {
        let path = file()?;
        let wanted = entry(exe, true)?;
        if on {
            write(&path, &wanted)?;
        } else {
            remove(&path, &wanted)?;
        }
        Ok(())
    }

    // An older copy must never redirect a different installation at startup.
    pub(crate) fn follow(_: &str, _: &Path) -> Result<Option<String>> {
        Ok(None)
    }
}

pub(crate) mod file_types {
    use super::*;

    fn home() -> Result<PathBuf> {
        dirs::data_local_dir().context("missing user data directory")
    }

    fn update(root: &Path) -> Result<()> {
        for (command, folder) in [
            ("/usr/bin/update-mime-database", "mime"),
            ("/usr/bin/update-desktop-database", "applications"),
        ] {
            ensure!(
                Command::new(command)
                    .arg(root.join(folder))
                    .status()?
                    .success(),
                "desktop database update failed"
            );
        }
        Ok(())
    }

    pub(super) fn set(root: &Path, exe: &Path, on: bool, live: bool) -> Result<bool> {
        let desktop = root.join("applications").join(OPEN_NAME);
        let mime = root.join("mime/packages/vault-desktop.xml");
        let wanted = entry(exe, false)?;
        // An older copy's handler took the package launcher's name: gone either way.
        let former = remove(
            &root.join("applications").join(NAME),
            &former_open_entry(exe)?,
        )?;
        if on {
            let changed = write(&desktop, &wanted)?;
            let added = match write(&mime, MIME) {
                Ok(added) => added,
                Err(err) => {
                    if changed {
                        let _ = remove(&desktop, &wanted);
                    }
                    return Err(err);
                }
            };
            if live {
                update(root)?;
            }
            Ok(changed || added || former)
        } else {
            if !remove(&desktop, &wanted)? && !former {
                return Ok(false);
            }
            remove(&mime, MIME)?;
            if live {
                update(root)?;
            }
            Ok(true)
        }
    }

    pub(crate) fn register(_: &str, exe: &Path, _: &str, live: bool) -> Result<bool> {
        set(&home()?, exe, true, live)
    }
    pub(crate) fn unregister(_: &str, exe: &Path) -> Result<bool> {
        set(&home()?, exe, false, true)
    }
    pub(crate) fn registered_to(_: &str, exe: &Path) -> bool {
        let check = || -> Result<bool> {
            let root = home()?;
            let wanted = entry(exe, false)?;
            Ok(read(&root.join("applications").join(OPEN_NAME))?
                .is_some_and(|b| matches_entry(&b, &wanted))
                && read(&root.join("mime/packages/vault-desktop.xml"))?
                    .is_some_and(|b| matches_entry(&b, MIME)))
        };
        check().unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn launchers_quote_field_codes_and_refuse_foreign_files_and_links() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("autostart").join(NAME);
        let exe = Path::new("/opt/test app/%f/$name/\"vault\"");
        let text = entry(exe, true).unwrap();
        assert!(text.contains("%%f"));
        assert!(text.contains(r"\\$name"));
        assert!(text.ends_with(" --at-sign-in\n"));
        assert!(entry(Path::new("/opt/app\nExec=other"), false).is_err());
        assert!(entry(Path::new("relative"), true).is_err());
        assert!(write(&path, &text).unwrap());
        assert!(!write(&path, &text).unwrap());
        assert!(!remove(&path, &entry(Path::new("/other"), true).unwrap()).unwrap());
        assert!(remove(&path, &text).unwrap());
        let other = dir.path().join("other");
        fs::write(&other, b"unrelated").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(write(&path, &text).is_err());
        assert!(write(&other, &text).is_err());
        assert_eq!(fs::read(other).unwrap(), b"unrelated");
    }

    #[test]
    fn user_mime_registration_is_reversible_and_valid() {
        let dir = tempfile::tempdir().unwrap();
        let exe = Path::new("/opt/test app/vault-desktop");
        let home = dir.path();
        assert!(file_types::set(home, exe, true, false).unwrap());
        assert!(!file_types::set(home, exe, true, false).unwrap());
        assert!(!file_types::set(home, Path::new("/other"), false, false).unwrap());
        let desktop = home.join("applications").join(OPEN_NAME);
        if Path::new("/usr/bin/desktop-file-validate").exists() {
            assert!(
                Command::new("/usr/bin/desktop-file-validate")
                    .arg(&desktop)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        if Path::new("/usr/bin/update-mime-database").exists()
            && Path::new("/usr/bin/update-desktop-database").exists()
        {
            file_types::set(home, exe, true, true).unwrap();
            assert!(
                fs::read_to_string(home.join("applications/mimeinfo.cache"))
                    .unwrap()
                    .contains("application/x-vault-desktop=vault-desktop-open.desktop")
            );
            assert!(
                fs::read_to_string(home.join("mime/globs"))
                    .unwrap()
                    .contains("application/x-vault-desktop:*.vault")
            );
        }
        assert!(file_types::set(home, exe, false, false).unwrap());
        assert!(!desktop.exists());
    }

    #[test]
    fn an_older_handler_named_as_the_launcher_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let exe = Path::new("/usr/bin/vault-desktop");
        let home = dir.path();
        let former = home.join("applications").join(NAME);
        write(&former, &former_open_entry(exe).unwrap()).unwrap();
        assert!(file_types::set(home, exe, true, false).unwrap());
        assert!(!former.exists());
        assert!(home.join("applications").join(OPEN_NAME).exists());

        // Only off: removed as well. Someone else's launcher of that name stays.
        write(&former, &former_open_entry(exe).unwrap()).unwrap();
        assert!(file_types::set(home, exe, false, false).unwrap());
        assert!(!former.exists());
        fs::write(&former, b"[Desktop Entry]\nName=Mine\n").unwrap();
        assert!(!file_types::set(home, exe, false, false).unwrap());
        assert!(former.exists());
    }
}
