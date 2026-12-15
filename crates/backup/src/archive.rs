//! A normal tar of encrypted, content-addressed repository objects. Only regular files
//! with canonical repository names are read. Never unpack a path supplied by tar.
use crate::{
    Category, Engine, Error, Result, Source,
    catalog::{key, scan},
    engine::failure,
    fingerprint, inventory, local, plain,
    restore::{Places, Tally, Target, extract, private},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{self, File},
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
};
use tempfile::{NamedTempFile, TempDir};
use vault_core::{Vault, sealed_export};
use zeroize::Zeroizing;

const MAX_INDEX: u64 = 16 << 20;
const CATALOG: &str = "catalog.vaultx";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Summary {
    pub category: Category,
    pub name: String,
    pub files: u64,
    pub bytes: u64,
    snapshot: String,
    /// Files the engine couldn't read when it was saved (in use, no permission): left out.
    #[serde(default)]
    pub unread: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    version: u8,
    system: String,
    groups: Vec<Summary>,
    apps: Vec<String>,
    positions: Vec<u8>,
    // The engine key file is itself ciphertext. Keep its identifying metadata
    // (the local account and host) protected inside the sealed catalogue.
    key: Vec<u8>,
    config: [u8; 32],
}

pub struct Backup {
    sources: Vec<Source>,
    groups: Vec<Summary>,
    apps: Vec<String>,
    positions: Vec<u8>,
    destination: PathBuf,
    left_out: u64,
}

/// A saved backup: its file, and what couldn't be read (in use, no permission).
#[derive(Debug, Default)]
pub struct Saved {
    pub path: PathBuf,
    pub unread: u64,
    /// The first of them, by path.
    pub unread_names: Vec<String>,
}

/// Where a restore writes: the chosen parts (by index), whether the known ones go back to
/// their places on this computer (`origins`, with `places`), and the folder for the rest.
#[derive(Debug, Default, Clone)]
pub struct RestorePlan {
    pub selected: Vec<usize>,
    pub origins: bool,
    pub places: Places,
    pub folder: Option<PathBuf>,
}

/// What a restore did.
#[derive(Debug, Default)]
pub struct Restored {
    /// The new folder, when something went into one.
    pub folder: Option<PathBuf>,
    pub written: u64,
    /// Files already in their place, left as they were.
    pub kept: u64,
    /// The installers' folder among what was restored, for the Install tool.
    pub installers: Option<PathBuf>,
}

impl std::fmt::Debug for Backup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backup")
            .field("count", &self.groups.len())
            .finish_non_exhaustive()
    }
}

fn inspect(source: &Source, dest: &Path) -> Result<Summary> {
    let path = &source.path;
    local(path)?;
    if path.parent().is_none() {
        return Err(Error::Invalid);
    }
    if path.is_dir() {
        let src = path.canonicalize()?;
        for directory in [dest, std::env::temp_dir().as_path()] {
            let d = directory.canonicalize()?;
            if d.starts_with(&src)
                || (cfg!(windows)
                    && d.to_string_lossy()
                        .to_lowercase()
                        .starts_with(&format!("{}\\", src.to_string_lossy().to_lowercase())))
            {
                return Err(Error::Recursive);
            }
        }
    }
    let found = scan(path)?;
    let (files, bytes) = (found.files, found.bytes);
    if source.category == Category::Vault {
        if !path.is_file() || bytes > 512 << 20 {
            return Err(Error::Invalid);
        }
        let data = Zeroizing::new(fs::read(path)?);
        Vault::inspect(&data).map_err(|_| Error::Invalid)?;
    }
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or(Error::Invalid)?;
    Ok(Summary {
        category: source.category,
        name: name.to_owned(),
        files,
        bytes,
        snapshot: String::new(),
        unread: found.left_out,
    })
}

fn object(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn digest(path: &Path) -> Result<String> {
    Ok(fingerprint(path)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

impl Backup {
    #[cfg(test)]
    pub(crate) fn add_test_inventory(&mut self) {
        self.sources.push(Source::apps());
        self.groups.push(Summary {
            category: Category::Apps,
            name: "applications.txt".into(),
            files: 1,
            bytes: 9,
            snapshot: String::new(),
            unread: 0,
        });
        self.apps = vec!["Demo App".into()];
    }

    pub fn review(sources: Vec<Source>, destination: PathBuf) -> Result<Self> {
        if sources.is_empty() || sources.len() > 256 {
            return Err(Error::Empty);
        }
        let dir = destination.parent().ok_or(Error::Invalid)?;
        local(dir)?;
        if !dir.is_dir()
            || destination.try_exists()?
            || !destination
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("rewind"))
        {
            return Err(Error::Invalid);
        }
        let mut groups = Vec::new();
        let mut kept = Vec::new();
        let mut apps = Vec::new();
        let mut left_out = 0;
        #[cfg(windows)]
        let mut positions = Vec::new();
        #[cfg(not(windows))]
        let positions = Vec::new();
        for src in sources {
            match src.category {
                // The icons' places, read from Explorer now; without them, the rest goes on.
                #[cfg(windows)]
                Category::Layout => {
                    let Ok(read) = vault_platform::desktop_backup::icon_positions() else {
                        continue;
                    };
                    positions = read;
                    groups.push(Summary {
                        category: Category::Layout,
                        name: "desktop-icons.json".into(),
                        files: 1,
                        bytes: positions.len() as u64,
                        snapshot: String::new(),
                        unread: 0,
                    });
                }
                #[cfg(not(windows))]
                Category::Layout => continue,
                Category::Apps => {
                    apps = inventory()?;
                    groups.push(Summary {
                        category: src.category,
                        name: "applications.txt".into(),
                        files: 1,
                        bytes: apps.iter().map(|s| s.len() as u64 + 1).sum(),
                        snapshot: String::new(),
                        unread: 0,
                    });
                }
                // A folder emptied since it was offered: nothing to keep, nothing to stop for.
                _ => match inspect(&src, dir) {
                    Ok(summary) => {
                        left_out += summary.unread;
                        groups.push(summary);
                    }
                    Err(Error::Empty) => continue,
                    Err(e) => return Err(e),
                },
            }
            kept.push(src);
        }
        if groups.is_empty() {
            return Err(Error::Empty);
        }
        Ok(Self {
            sources: kept,
            groups,
            apps,
            positions,
            destination,
            left_out,
        })
    }
    /// Links and folders that can't be listed, found while reviewing: they stay out.
    pub fn left_out(&self) -> u64 {
        self.left_out
    }
    pub fn groups(&self) -> &[Summary] {
        &self.groups
    }
    pub fn applications(&self) -> &[String] {
        &self.apps
    }
    pub fn target(&self) -> &Path {
        &self.destination
    }
    pub fn save(
        mut self,
        engine: &Engine,
        password: &str,
        progress: &dyn Fn(usize) -> bool,
    ) -> Result<Saved> {
        if !sealed_export::password_holds(password)
            || password.contains(['\r', '\n'])
            || password.trim() != password
        {
            return Err(Error::Weak);
        }
        let parent = self.destination.parent().ok_or(Error::Invalid)?;
        local(parent)?;
        if !progress(0) {
            return Err(Error::Cancelled);
        }
        let scratch = tempfile::tempdir()?;
        let repo = scratch.path().join("store");
        engine.run(&repo, password, scratch.path(), &["init".as_ref()])?;
        // As administrator, Windows' shadow copy lets files in use be read too.
        #[cfg(windows)]
        let shadow = vault_platform::desktop_backup::is_elevated();
        #[cfg(not(windows))]
        let shadow = false;
        let mut saved = Saved::default();
        for (i, (src, g)) in self.sources.iter().zip(&mut self.groups).enumerate() {
            if !progress(i + 1) {
                return Err(Error::Cancelled);
            }
            if matches!(g.category, Category::Apps | Category::Layout) {
                continue;
            }
            local(&src.path)?;
            let found = scan(&src.path)?;
            let cwd = src.path.parent().ok_or(Error::Invalid)?;
            let mut args: Vec<&OsStr> =
                vec!["backup".as_ref(), "--host".as_ref(), "desktop".as_ref()];
            if shadow {
                args.push("--use-fs-snapshot".as_ref());
            }
            args.push(OsStr::new("--"));
            args.push(OsStr::new(&g.name));
            let ended = engine.run_to_end(&repo, password, cwd, &args)?;
            // Exit 3: a snapshot was made, without the files that couldn't be read.
            let readable = match ended.code {
                Some(0) => true,
                Some(3) => ended.problems.iter().all(|p| p.during == "archival"),
                _ => false,
            };
            if !readable {
                return Err(failure(&ended, ended.code));
            }
            #[derive(Deserialize)]
            struct Report {
                snapshot_id: String,
                total_files_processed: u64,
                total_bytes_processed: u64,
            }
            let report: Report =
                serde_json::from_slice(&ended.last).map_err(|_| Error::Incomplete)?;
            let unread: Vec<_> = ended
                .problems
                .iter()
                .filter(|p| found.sizes.contains_key(&key(Path::new(&p.item))))
                .collect();
            if !object(&report.snapshot_id) || report.total_files_processed == 0 {
                return Err(Error::Incomplete);
            }
            // What the engine read is what the backup holds, and what a restore checks.
            g.files = report.total_files_processed;
            g.bytes = report.total_bytes_processed;
            g.unread = unread.len() as u64;
            g.snapshot = report.snapshot_id;
            saved.unread += g.unread;
            for p in unread
                .iter()
                .take(20usize.saturating_sub(saved.unread_names.len()))
            {
                saved.unread_names.push(p.item.clone());
            }
        }
        if !progress(self.groups.len() + 1) {
            return Err(Error::Cancelled);
        }
        engine.run(
            &repo,
            password,
            scratch.path(),
            &["check".as_ref(), "--read-data".as_ref()],
        )?;
        let key = fs::read_dir(repo.join("keys"))?
            .next()
            .ok_or(Error::Invalid)??
            .path();
        let index = Index {
            version: 1,
            groups: self.groups,
            system: std::env::consts::OS.into(),
            apps: self.apps,
            positions: self.positions,
            key: fs::read(key)?,
            config: fingerprint(&repo.join("config"))?,
        };
        let output = pack(&repo, &index, password, parent)?;
        if !progress(index.groups.len() + 2) {
            return Err(Error::Cancelled);
        }
        // Re-read every byte from the selected drive before publishing the file.
        verify(output.as_file(), &index, password)?;
        output
            .persist_noclobber(&self.destination)
            .map_err(|_| Error::Io)?;
        saved.path = self.destination;
        Ok(saved)
    }
}

fn pack(repo: &Path, index: &Index, password: &str, parent: &Path) -> Result<NamedTempFile> {
    let raw = Zeroizing::new(serde_json::to_vec(index).map_err(|_| Error::Invalid)?);
    let sealed = sealed_export::seal(password, &raw).map_err(|_| Error::Invalid)?;
    if sealed.len() as u64 > MAX_INDEX {
        return Err(Error::Invalid);
    }
    let mut out = NamedTempFile::new_in(parent)?;
    {
        let mut archive = tar::Builder::new(out.as_file_mut());
        archive.mode(tar::HeaderMode::Deterministic);
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o600);
        header.set_size(sealed.len() as u64);
        header.set_cksum();
        archive.append_data(&mut header, CATALOG, &sealed[..])?;
        for folder in ["config", "index", "snapshots", "data"] {
            for entry in walkdir::WalkDir::new(repo.join(folder)).sort_by_file_name() {
                let entry = entry.map_err(|_| Error::Io)?;
                if plain(entry.path())?.is_dir() {
                    continue;
                }
                let name = entry
                    .path()
                    .strip_prefix(repo)
                    .map_err(|_| Error::Invalid)?;
                archive.append_file(name, &mut File::open(entry.path())?)?;
            }
        }
        archive.finish()?;
    }
    out.as_file().sync_all()?;
    Ok(out)
}

fn read_index<R: Read>(entries: &mut tar::Entries<'_, R>, password: &str) -> Result<Index> {
    let mut entry = entries.next().ok_or(Error::Corrupt)??;
    if entry.path_bytes().as_ref() != CATALOG.as_bytes()
        || entry.size() > MAX_INDEX
        || !entry.header().entry_type().is_file()
    {
        return Err(Error::Corrupt);
    }
    let mut sealed = Vec::with_capacity(entry.size() as usize);
    entry.read_to_end(&mut sealed)?;
    let clear = sealed_export::open(password, &sealed).map_err(|_| Error::Corrupt)?;
    let index: Index = serde_json::from_slice(&clear).map_err(|_| Error::Corrupt)?;
    if index.version != 1
        || index.groups.is_empty()
        || index.groups.len() > 256
        || index.key.len() > 16384
        || !matches!(index.system.as_str(), "windows" | "linux")
        || index.groups.iter().any(|s| {
            !matches!(s.category, Category::Apps | Category::Layout) && !object(&s.snapshot)
        })
    {
        return Err(Error::Corrupt);
    }
    Ok(index)
}

fn allowed(name: &str) -> bool {
    let parts: Vec<_> = name.split('/').collect();
    match parts.as_slice() {
        ["config"] => true,
        ["snapshots" | "index", id] => object(id),
        ["data", p, id] => object(id) && *p == &id[..2],
        _ => false,
    }
}

fn contents<R: Read>(
    entries: tar::Entries<'_, R>,
    index: &Index,
    repo: Option<&Path>,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let mut seen = BTreeSet::new();
    for record in entries {
        let mut entry = record?;
        let name =
            String::from_utf8(entry.path_bytes().into_owned()).map_err(|_| Error::Corrupt)?;
        if !entry.header().entry_type().is_file() || !allowed(&name) || !seen.insert(name.clone()) {
            return Err(Error::Corrupt);
        }
        let mut file = if let Some(root) = repo {
            let path = root.join(&name);
            fs::create_dir_all(path.parent().ok_or(Error::Invalid)?)?;
            Some(File::create_new(path)?)
        } else {
            None
        };
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let n = entry.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
            if let Some(f) = file.as_mut() {
                f.write_all(&buffer[..n])?
            }
        }
        let sum = hash.finalize();
        let valid = if name == "config" {
            sum[..] == index.config
        } else {
            name.rsplit('/').next()
                == Some(
                    sum.iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                        .as_str(),
                )
        };
        if !valid {
            return Err(Error::Corrupt);
        }
    }
    if !seen.contains("config")
        || index.groups.iter().any(|g| {
            !matches!(g.category, Category::Apps | Category::Layout)
                && !seen.contains(&format!("snapshots/{}", g.snapshot))
        })
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}

fn verify(mut file: &File, index: &Index, password: &str) -> Result<()> {
    file.rewind()?;
    let mut archive = tar::Archive::new(file);
    let mut entries = archive.entries()?.raw(true);
    let read = read_index(&mut entries, password)?;
    if index.config != read.config {
        return Err(Error::Corrupt);
    }
    contents(entries, &read, None)
}

pub struct Opened {
    dir: TempDir,
    index: Index,
    password: Zeroizing<String>,
}
impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Opened(<redacted>)")
    }
}

impl Opened {
    pub fn read(engine: &Engine, path: &Path, password: Zeroizing<String>) -> Result<Self> {
        local(path)?;
        if !plain(path)?.is_file() {
            return Err(Error::Invalid);
        }
        let mut archive = tar::Archive::new(File::open(path)?);
        let mut entries = archive.entries()?.raw(true);
        let index = read_index(&mut entries, &password)?;
        let dir = tempfile::tempdir()?;
        let repo = dir.path().join("store");
        for folder in ["keys", "locks", "index", "data", "snapshots"] {
            fs::create_dir_all(repo.join(folder))?
        }
        contents(entries, &index, Some(&repo))?;
        let key = repo.join("keys/key");
        fs::write(&key, &index.key)?;
        fs::rename(&key, repo.join("keys").join(digest(&key)?))?;
        engine
            .run(
                &repo,
                &password,
                dir.path(),
                &["check".as_ref(), "--read-data".as_ref()],
            )
            .map_err(|_| Error::Corrupt)?;
        Ok(Self {
            dir,
            index,
            password,
        })
    }
    pub fn groups(&self) -> &[Summary] {
        &self.index.groups
    }
    pub fn applications(&self) -> &[String] {
        &self.index.apps
    }
    pub fn system(&self) -> &str {
        &self.index.system
    }
    /// Where part `index` goes back to on this computer, if it has a known place.
    pub fn origin(&self, index: usize, places: &Places) -> Option<PathBuf> {
        let group = self.index.groups.get(index)?;
        let path = places.origin(group.category, &group.name, &self.index.system)?;
        // A place reached through a link or a junction (Documents moved to another drive that
        // way, say) is never written through: that part goes into the chosen folder.
        let reached = path.ancestors().find(|a| a.exists())?;
        local(reached).ok()?;
        Some(path)
    }

    /// Writes the chosen parts. Known ones go back to their places when `plan.origins` says
    /// so (what is already there is kept, never replaced); the rest go into a new private
    /// folder in `plan.folder`. Each file is written whole and checked, then named.
    pub fn restore(
        &self,
        engine: &Engine,
        plan: &RestorePlan,
        progress: &dyn Fn(usize) -> bool,
    ) -> Result<Restored> {
        let groups = &self.index.groups;
        if plan.selected.is_empty() || plan.selected.iter().any(|&i| i >= groups.len()) {
            return Err(Error::Empty);
        }
        let place = |i: usize| plan.origins.then(|| self.origin(i, &plan.places)).flatten();
        let needs_folder = plan.selected.iter().any(|&i| place(i).is_none());
        let staging = match (&plan.folder, needs_folder) {
            (Some(parent), true) => {
                local(parent)?;
                let staging = tempfile::Builder::new()
                    .prefix("Rewind-")
                    .tempdir_in(parent)?;
                #[cfg(windows)]
                vault_platform::desktop_backup::protect_recovery(staging.path())
                    .map_err(|_| Error::Private)?;
                private(staging.path(), true)?;
                Some(staging)
            }
            (None, true) => return Err(Error::Invalid),
            _ => None,
        };
        let repo = self.dir.path().join("store");
        let mut done = Restored::default();
        for (n, &idx) in plan.selected.iter().enumerate() {
            if !progress(n + 1) {
                return Err(Error::Cancelled);
            }
            let item = &groups[idx];
            let folder = staging.as_ref().map(|s| s.path());
            match item.category {
                Category::Layout | Category::Apps => {
                    let folder = folder.ok_or(Error::Invalid)?;
                    let (name, bytes) = if item.category == Category::Layout {
                        ("desktop-icons.json", self.index.positions.clone())
                    } else {
                        let mut list = Vec::new();
                        for app in &self.index.apps {
                            writeln!(list, "{app}")?;
                        }
                        ("applications.txt", list)
                    };
                    let mut f = File::create_new(folder.join(name))?;
                    f.write_all(&bytes)?;
                    f.sync_all()?;
                    done.written += 1;
                    continue;
                }
                _ => {}
            }
            let (target, secret) = match place(idx) {
                Some(path) => (Target::Origin(path), item.category == Category::Ssh),
                None => {
                    let dir = folder.ok_or(Error::Invalid)?.join(format!(
                        "{:02}-{:?}",
                        idx + 1,
                        item.category
                    ));
                    if item.category == Category::Installers {
                        done.installers = Some(dir.join(&item.name));
                    }
                    (Target::Folder(dir), true)
                }
            };
            let (tally, ended) = engine.stream(
                &repo,
                &self.password,
                self.dir.path(),
                &[
                    "dump".as_ref(),
                    "--archive".as_ref(),
                    "tar".as_ref(),
                    item.snapshot.as_ref(),
                    "/".as_ref(),
                ],
                |out| extract(out, &item.name, &target, secret),
            )?;
            if ended.code != Some(0) {
                return Err(failure(&ended, ended.code));
            }
            let Tally {
                files,
                bytes,
                written,
                kept,
            } = tally;
            if (files, bytes) != (item.files, item.bytes) {
                return Err(Error::Incomplete);
            }
            done.written += written;
            done.kept += kept;
        }
        done.folder = staging.map(TempDir::keep);
        Ok(done)
    }
}
