//! Files out of a backup, written by Rewind itself from the engine's verified stream (`dump`):
//! never through a path the stream chose, never over a file that exists, never half written.
//! The engine's own restore would also bring back each file's Windows permissions and owner
//! (a system wallpaper's read-only ones, say), which fails as a normal user and would leave
//! the person's files with rights they didn't choose: written here, a file takes its folder's.
use crate::{Category, Error, Result, local, plain};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime},
};

/// The places of this computer a backup's known parts go back to.
#[derive(Clone, Debug, Default)]
pub struct Places {
    pub home: Option<PathBuf>,
    pub desktop: Option<PathBuf>,
    pub documents: Option<PathBuf>,
    pub pictures: Option<PathBuf>,
    pub downloads: Option<PathBuf>,
    /// `%APPDATA%` on Windows, `~/.config` on Linux.
    pub config: Option<PathBuf>,
}

impl Places {
    pub fn here() -> Self {
        Self {
            home: dirs::home_dir(),
            desktop: dirs::desktop_dir(),
            documents: dirs::document_dir(),
            pictures: dirs::picture_dir(),
            downloads: dirs::download_dir(),
            config: dirs::config_dir(),
        }
    }

    /// Where a part of a backup made on `system` (`windows`, `linux`) goes back to here: its
    /// known folder or file, or `None` for what goes into a folder the person chooses (the
    /// vault, what they added, installers, the wallpaper, the app list, icon positions).
    pub fn origin(&self, category: Category, name: &str, system: &str) -> Option<PathBuf> {
        use Category::*;
        let same = system == std::env::consts::OS;
        let path = match category {
            Desktop => self.desktop.clone()?,
            Documents => self.documents.clone()?,
            Pictures => self.pictures.clone()?,
            Downloads => self.downloads.clone()?,
            Ssh if name == ".ssh" => self.home.as_ref()?.join(".ssh"),
            Git if name == ".gitconfig" => self.home.as_ref()?.join(".gitconfig"),
            Git if name == "git" => self.config.as_ref()?.join("git"),
            Editor if matches!(name, "settings.json" | "keybindings.json" | "snippets") => {
                self.config.as_ref()?.join("Code").join("User").join(name)
            }
            Shell
                if same && cfg!(windows) && matches!(name, "PowerShell" | "WindowsPowerShell") =>
            {
                self.documents.as_ref()?.join(name)
            }
            Shell
                if same
                    && !cfg!(windows)
                    && matches!(
                        name,
                        ".bashrc" | ".profile" | ".zshrc" | ".bash_profile" | ".zprofile"
                    ) =>
            {
                self.home.as_ref()?.join(name)
            }
            Widgets if same && cfg!(windows) && name == "Rainmeter" => {
                self.config.as_ref()?.join("Rainmeter")
            }
            Skins if same && cfg!(windows) => {
                self.documents.as_ref()?.join("Rainmeter").join("Skins")
            }
            _ => return None,
        };
        path.is_absolute().then_some(path)
    }
}

/// Where one part of a backup is written.
pub(crate) enum Target {
    /// Under this new, private folder, with its own name first (`03-Desktop/Desktop/…`).
    Folder(PathBuf),
    /// In its place on this computer: the part's root goes to this path.
    Origin(PathBuf),
}

/// What one part came to.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    pub files: u64,
    pub bytes: u64,
    /// Written now.
    pub written: u64,
    /// Already there, left as it was.
    pub kept: u64,
}

/// A name a file may have on this system: no separators or stream colons, no characters
/// Windows refuses, none of its device names, no trailing dot or space there.
fn valid_name(name: &OsStr) -> bool {
    let Some(text) = name.to_str() else {
        return false;
    };
    if text.is_empty() || text.len() > 255 || text.chars().any(|c| c.is_control()) {
        return false;
    }
    if cfg!(windows) {
        if text
            .chars()
            .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\' | '/'))
            || text.ends_with(['.', ' '])
        {
            return false;
        }
        let stem = text
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        let reserved = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
        if reserved {
            return false;
        }
    }
    true
}

/// The entry's path as plain names, or an error: nothing absolute, no `..`, no odd names.
fn names(path: &Path) -> Result<Vec<&OsStr>> {
    let mut out = Vec::new();
    for part in path.components() {
        match part {
            Component::Normal(name) if valid_name(name) => out.push(name),
            Component::CurDir => {}
            _ => return Err(Error::Corrupt),
        }
    }
    if out.is_empty() {
        return Err(Error::Corrupt);
    }
    Ok(out)
}

/// Makes `dir` (and what leads to it) a real folder: none of it may be a link or a file.
fn folder(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir_all(dir)?,
        Err(e) => return Err(e.into()),
    }
    local(dir)?;
    if !plain(dir)?.is_dir() {
        return Err(Error::Link);
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn private(p: &Path, dir: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if dir { 0o700 } else { 0o600 };
    fs::set_permissions(p, fs::Permissions::from_mode(mode))?;
    if fs::metadata(p)?.permissions().mode() & 0o777 != mode {
        return Err(Error::Io);
    }
    Ok(())
}
#[cfg(not(unix))]
pub(crate) fn private(_p: &Path, _dir: bool) -> Result<()> {
    Ok(())
}

/// Writes one file next to where it goes, checks it, and only then gives it its name, which
/// it never takes from a file already there. `Ok(false)`: one was there, left as it was.
fn place(
    entry: &mut impl Read,
    size: u64,
    mtime: u64,
    target: &Path,
    secret: bool,
) -> Result<bool> {
    let parent = target.parent().ok_or(Error::Invalid)?;
    let mut temp = tempfile::Builder::new()
        .prefix(".rewind-")
        .suffix(".part")
        .tempfile_in(parent)?;
    let mut hash = Sha256::new();
    let mut written = 0u64;
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        let n = entry.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        temp.as_file_mut().write_all(&buffer[..n])?;
        written += n as u64;
    }
    if written != size {
        return Err(Error::Incomplete);
    }
    if mtime > 0 {
        let _ = temp
            .as_file()
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(mtime));
    }
    temp.as_file().sync_all()?;
    // Read back from the drive before it gets its name.
    let mut again = Sha256::new();
    let mut file = File::open(temp.path())?;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        again.update(&buffer[..n]);
    }
    if again.finalize() != hash.finalize() {
        return Err(Error::Incomplete);
    }
    drop(file);
    if secret {
        private(temp.path(), false)?;
    }
    // A second name for the checked file, which never takes one already there (and, unlike a
    // rename, handles Windows' long paths); the temporary name goes when `temp` does.
    let temp = temp.into_temp_path();
    match fs::hard_link(&temp, target) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        // A drive without hard links (FAT): named by a move, if the name is still free.
        Err(_) if fs::symlink_metadata(target).is_err() => {
            fs::rename(&temp, target)?;
            Ok(true)
        }
        Err(_) => Ok(false),
    }
}

/// Writes one part of a backup from the engine's tar stream (`dump --archive tar`), whose
/// first name must be the part's own (`root`). `secret`: files and folders made private to
/// this user on Linux (a recovery folder, SSH keys).
pub(crate) fn extract(
    stream: &mut dyn Read,
    root: &str,
    into: &Target,
    secret: bool,
) -> Result<Tally> {
    let mut tally = Tally::default();
    let mut archive = tar::Archive::new(stream);
    let base = match into {
        Target::Folder(dir) => dir.clone(),
        Target::Origin(path) => path.parent().ok_or(Error::Invalid)?.to_path_buf(),
    };
    folder(&base)?;
    // Places where something else is in the way (a file where a folder goes, a link): what
    // the backup holds under them is kept out, counted as kept, and the rest goes on.
    let mut blocked: Vec<PathBuf> = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let parts = names(&path)?;
        if parts[0] != OsStr::new(root) {
            return Err(Error::Corrupt);
        }
        let target = match into {
            Target::Folder(dir) => parts.iter().fold(dir.clone(), |p, n| p.join(n)),
            Target::Origin(path) => parts[1..].iter().fold(path.clone(), |p, n| p.join(n)),
        };
        let kind = entry.header().entry_type();
        let in_the_way = blocked.iter().any(|b| target.starts_with(b));
        if kind.is_dir() {
            if in_the_way {
                continue;
            }
            match fs::symlink_metadata(&target) {
                Ok(m) if m.is_dir() && !m.is_symlink() => {}
                // A file or a link where a folder goes: never replaced, never followed.
                Ok(_) => blocked.push(target),
                Err(_) => {
                    folder(&target)?;
                    if secret {
                        private(&target, true)?;
                    }
                }
            }
            continue;
        }
        if !kind.is_file() {
            // Links and anything else: never made.
            continue;
        }
        let size = entry.header().size()?;
        let mtime = entry.header().mtime().unwrap_or(0);
        tally.files += 1;
        tally.bytes += size;
        let parent = target.parent().ok_or(Error::Invalid)?;
        if in_the_way || folder(parent).is_err() {
            blocked.push(parent.to_path_buf());
            tally.kept += 1;
            continue;
        }
        if fs::symlink_metadata(&target).is_ok() {
            tally.kept += 1;
            continue;
        }
        if place(&mut entry, size, mtime, &target, secret)? {
            tally.written += 1;
        } else {
            tally.kept += 1;
        }
    }
    Ok(tally)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tar stream as the engine writes it, from (path, contents); `None` for a folder.
    fn stream(entries: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            match data {
                Some(bytes) => {
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(bytes.len() as u64);
                    header.set_mode(0o644);
                    header.set_mtime(1_600_000_000);
                    header.set_cksum();
                    builder.append_data(&mut header, path, *bytes).unwrap();
                }
                None => {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    header.set_mode(0o755);
                    header.set_cksum();
                    builder.append_data(&mut header, path, &[][..]).unwrap();
                }
            }
        }
        builder.into_inner().unwrap()
    }

    /// A path the tar crate's own checks would refuse to write, put in the header by hand.
    fn raw_stream(path: &[u8], data: &[u8]) -> Vec<u8> {
        let mut header = tar::Header::new_old();
        header.as_old_mut().name[..path.len()].copy_from_slice(path);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        let mut out = header.as_bytes().to_vec();
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512 + 1024, 0);
        out
    }

    #[test]
    fn a_folder_part_lands_under_its_own_name() {
        let tmp = tempfile::tempdir().unwrap();
        let data = stream(&[
            ("Docs", None),
            ("Docs/a.txt", Some(b"one")),
            ("Docs/sub", None),
            ("Docs/sub/b.txt", Some(b"two two")),
        ]);
        let into = Target::Folder(tmp.path().join("01-Documents"));
        let tally = extract(&mut &data[..], "Docs", &into, true).unwrap();
        assert_eq!(
            tally,
            Tally {
                files: 2,
                bytes: 10,
                written: 2,
                kept: 0
            }
        );
        let out = tmp.path().join("01-Documents/Docs");
        assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"one");
        assert_eq!(fs::read(out.join("sub/b.txt")).unwrap(), b"two two");
        // The time the file had, and no part file left behind.
        let modified = fs::metadata(out.join("a.txt")).unwrap().modified().unwrap();
        assert_eq!(
            modified,
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000)
        );
        assert!(
            walkdir::WalkDir::new(tmp.path()).into_iter().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".part"))
        );
    }

    #[test]
    fn in_its_place_nothing_there_is_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let documents = tmp.path().join("Documents");
        fs::create_dir(&documents).unwrap();
        fs::write(documents.join("a.txt"), b"mine, newer").unwrap();
        let data = stream(&[
            ("Documents", None),
            ("Documents/a.txt", Some(b"from the backup")),
            ("Documents/new.txt", Some(b"new")),
        ]);
        let tally = extract(
            &mut &data[..],
            "Documents",
            &Target::Origin(documents.clone()),
            false,
        )
        .unwrap();
        assert_eq!((tally.files, tally.written, tally.kept), (2, 1, 1));
        assert_eq!(fs::read(documents.join("a.txt")).unwrap(), b"mine, newer");
        assert_eq!(fs::read(documents.join("new.txt")).unwrap(), b"new");
        // Again: everything is there now, nothing is written.
        let again = extract(
            &mut &data[..],
            "Documents",
            &Target::Origin(documents.clone()),
            false,
        )
        .unwrap();
        assert_eq!((again.written, again.kept), (0, 2));
    }

    #[test]
    fn a_file_part_goes_to_its_own_place() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("home/.gitconfig");
        let data = stream(&[(".gitconfig", Some(b"[user]\n"))]);
        let tally = extract(
            &mut &data[..],
            ".gitconfig",
            &Target::Origin(target.clone()),
            false,
        )
        .unwrap();
        assert_eq!(tally.written, 1);
        assert_eq!(fs::read(target).unwrap(), b"[user]\n");
    }

    #[test]
    fn no_path_leaves_its_place() {
        let tmp = tempfile::tempdir().unwrap();
        let into = Target::Folder(tmp.path().join("out"));
        for bad in [
            raw_stream(b"Docs/../../escape.txt", b"x"),
            raw_stream(b"/etc/escape.txt", b"x"),
            raw_stream(b"Other/a.txt", b"x"),
        ] {
            assert!(extract(&mut &bad[..], "Docs", &into, false).is_err());
        }
        if cfg!(windows) {
            for bad in [
                &b"Docs/CON"[..],
                b"Docs/nul.txt",
                b"Docs/a:stream",
                b"Docs/trailing.",
                b"C:/escape.txt",
            ] {
                let data = raw_stream(bad, b"x");
                assert!(
                    extract(&mut &data[..], "Docs", &into, false).is_err(),
                    "{bad:?}"
                );
            }
        }
        assert!(!tmp.path().join("escape.txt").exists());
        assert!(!tmp.path().parent().unwrap().join("escape.txt").exists());
    }

    #[test]
    fn a_short_file_is_never_given_its_name() {
        let tmp = tempfile::tempdir().unwrap();
        let mut data = stream(&[("Docs", None), ("Docs/a.txt", Some(b"0123456789"))]);
        // The stream ends in the middle of the file.
        data.truncate(512 * 2 + 4);
        let into = Target::Folder(tmp.path().join("out"));
        assert!(extract(&mut &data[..], "Docs", &into, false).is_err());
        assert!(!tmp.path().join("out/Docs/a.txt").exists());
    }

    #[test]
    fn something_in_the_way_is_kept_and_the_rest_goes_on() {
        let tmp = tempfile::tempdir().unwrap();
        let documents = tmp.path().join("Documents");
        fs::create_dir(&documents).unwrap();
        // A file of the person's where the backup has a folder.
        fs::write(documents.join("Projects"), b"a file, not a folder").unwrap();
        let data = stream(&[
            ("Documents", None),
            ("Documents/Projects", None),
            ("Documents/Projects/a.txt", Some(b"a")),
            ("Documents/Projects/deeper", None),
            ("Documents/Projects/deeper/b.txt", Some(b"bb")),
            ("Documents/c.txt", Some(b"ccc")),
        ]);
        let tally = extract(
            &mut &data[..],
            "Documents",
            &Target::Origin(documents.clone()),
            false,
        )
        .unwrap();
        assert_eq!(
            tally,
            Tally {
                files: 3,
                bytes: 6,
                written: 1,
                kept: 2
            }
        );
        assert_eq!(
            fs::read(documents.join("Projects")).unwrap(),
            b"a file, not a folder"
        );
        assert_eq!(fs::read(documents.join("c.txt")).unwrap(), b"ccc");
    }

    /// Thousands of small files in many folders and one large file, each byte checked.
    #[test]
    fn many_files_and_a_large_one_come_back_whole() {
        let tmp = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut expected = std::collections::BTreeMap::new();
        let mut add = |builder: &mut tar::Builder<Vec<u8>>, path: String, data: Vec<u8>| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, &path, &data[..]).unwrap();
            expected.insert(path, data);
        };
        for i in 0..3000u32 {
            let data = format!("file {i} ")
                .repeat((i % 7 + 1) as usize)
                .into_bytes();
            add(&mut builder, format!("Big/d{:02}/f{i}.txt", i % 30), data);
        }
        // 24 MiB that differ everywhere (a simple generator, no two blocks alike).
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let large: Vec<u8> = (0..24 << 20)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        add(&mut builder, "Big/large.bin".into(), large);
        let data = builder.into_inner().unwrap();
        let out = tmp.path().join("out");
        let tally = extract(&mut &data[..], "Big", &Target::Folder(out.clone()), false).unwrap();
        assert_eq!((tally.files, tally.written, tally.kept), (3001, 3001, 0));
        for (path, bytes) in expected {
            assert_eq!(fs::read(out.join(&path)).unwrap(), bytes, "{path}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_parts_are_for_this_user_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let data = stream(&[(".ssh", None), (".ssh/id_test", Some(b"test key"))]);
        let home = tmp.path().join("home/.ssh");
        extract(&mut &data[..], ".ssh", &Target::Origin(home.clone()), true).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&home), 0o700);
        assert_eq!(mode(&home.join("id_test")), 0o600);
    }

    #[test]
    fn known_parts_go_back_to_this_computers_places() {
        let here = Places {
            home: Some(PathBuf::from(if cfg!(windows) {
                r"C:\Users\test"
            } else {
                "/home/test"
            })),
            documents: Some(PathBuf::from(if cfg!(windows) {
                r"C:\Users\test\Documents"
            } else {
                "/home/test/Documents"
            })),
            config: Some(PathBuf::from(if cfg!(windows) {
                r"C:\Users\test\AppData\Roaming"
            } else {
                "/home/test/.config"
            })),
            ..Default::default()
        };
        let os = std::env::consts::OS;
        let other = if os == "windows" { "linux" } else { "windows" };
        assert_eq!(
            here.origin(Category::Documents, "Documentos", other),
            here.documents
        );
        assert_eq!(
            here.origin(Category::Ssh, ".ssh", other),
            Some(here.home.clone().unwrap().join(".ssh"))
        );
        assert_eq!(
            here.origin(Category::Editor, "settings.json", other),
            Some(
                here.config
                    .clone()
                    .unwrap()
                    .join("Code")
                    .join("User")
                    .join("settings.json")
            )
        );
        // Not known here, or not for another system: into the chosen folder.
        assert_eq!(here.origin(Category::Desktop, "Desktop", os), None);
        for category in [
            Category::Vault,
            Category::Custom,
            Category::Installers,
            Category::Wallpaper,
            Category::Apps,
            Category::Layout,
        ] {
            assert_eq!(here.origin(category, "x", os), None);
        }
        assert_eq!(here.origin(Category::Editor, "..", os), None);
        assert_eq!(here.origin(Category::Skins, "Skins", other), None);
    }
}
