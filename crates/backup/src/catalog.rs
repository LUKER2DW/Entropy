use crate::{Error, Result, local, plain};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use walkdir::WalkDir;

/// Codes are stable in the encrypted catalogue and in the desktop translations.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(i32)]
pub enum Category {
    Vault = 1,
    Apps,
    Desktop,
    Documents,
    Pictures,
    Downloads,
    Ssh,
    Git,
    Wallpaper,
    Widgets,
    Skins,
    Editor,
    Shell,
    Appearance,
    Custom,
    Layout,
    /// A folder of installers (`Windows/`, `Linux/`), for the Install tool after a restore.
    Installers,
}

#[derive(Debug, Clone)]
pub struct Source {
    pub category: Category,
    pub path: PathBuf,
}
impl Source {
    pub fn file(category: Category, path: PathBuf) -> Self {
        Self { category, path }
    }
    pub fn apps() -> Self {
        Self::file(Category::Apps, PathBuf::new())
    }
}

pub fn discover(vault: Option<PathBuf>) -> Vec<Source> {
    use Category::*;
    let mut list = vec![Source::apps()];
    #[cfg(windows)]
    list.push(Source::file(Layout, PathBuf::from("desktop-icons.json")));
    let Some(home) = dirs::home_dir() else {
        return list;
    };
    // An empty folder has nothing to keep: it isn't offered.
    let mut add = |category, path: PathBuf| {
        if path != home
            && path.is_absolute()
            && plain(&path).is_ok()
            && has_files(&path)
            && !list.iter().any(|s| s.path == path)
        {
            list.push(Source::file(category, path));
        }
    };
    if let Some(v) = vault {
        add(Vault, v)
    }
    for (cat, folder) in [
        (Desktop, dirs::desktop_dir()),
        (Documents, dirs::document_dir()),
        (Pictures, dirs::picture_dir()),
        (Downloads, dirs::download_dir()),
    ] {
        if let Some(f) = folder {
            add(cat, f)
        }
    }
    add(Ssh, home.join(".ssh"));
    add(Git, home.join(".gitconfig"));
    if let Some(config) = dirs::config_dir() {
        add(Git, config.join("git"));
        for name in ["settings.json", "keybindings.json", "snippets"] {
            add(Editor, config.join("Code/User").join(name));
        }
        #[cfg(windows)]
        {
            let settings = config.join("Rainmeter");
            if let Some(path) = skin_folder(&settings)
                .or_else(|| dirs::document_dir().map(|d| d.join("Rainmeter/Skins")))
            {
                add(Skins, path);
            }
            add(Widgets, settings);
            if let Some(d) = dirs::document_dir() {
                for name in ["PowerShell", "WindowsPowerShell"] {
                    add(Shell, d.join(name))
                }
            }
        }
        #[cfg(not(windows))]
        {
            for name in [
                ".bashrc",
                ".profile",
                ".zshrc",
                ".bash_profile",
                ".zprofile",
            ] {
                add(Shell, home.join(name))
            }
            for name in [
                "gtk-3.0",
                "gtk-4.0",
                "dconf/user",
                "xfce4",
                "kdeglobals",
                "plasma-org.kde.plasma.desktop-appletsrc",
                "plasmashellrc",
                "hypr",
                "cinnamon",
            ] {
                add(Appearance, config.join(name))
            }
            for name in [
                ".icons",
                ".themes",
                ".local/share/icons",
                ".local/share/themes",
                ".local/share/fonts",
                ".local/share/gnome-shell/extensions",
            ] {
                add(Appearance, home.join(name))
            }
        }
    }
    if let Some(path) = wallpaper() {
        add(Wallpaper, path)
    }
    // A folder of installers kept where the Install tool's layout suggests.
    for parent in [
        dirs::document_dir(),
        dirs::download_dir(),
        Some(home.clone()),
    ]
    .into_iter()
    .flatten()
    {
        for name in ["Installers", "Instaladores"] {
            let folder = parent.join(name);
            if folder.join("Windows").is_dir() || folder.join("Linux").is_dir() {
                add(Installers, folder);
            }
        }
    }
    list
}

/// Whether `path` is a file, or a folder with at least one file somewhere in it.
fn has_files(path: &Path) -> bool {
    WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .flatten()
        .any(|e| e.file_type().is_file())
}

#[cfg(windows)]
fn skin_folder(dir: &Path) -> Option<PathBuf> {
    use zeroize::Zeroizing;
    let path = dir.join("Rainmeter.ini");
    if plain(&path).ok()?.len() > 4 << 20 {
        return None;
    }
    let b = Zeroizing::new(fs::read(path).ok()?);
    let text = Zeroizing::new(if b.starts_with(&[0xff, 0xfe]) {
        let utf16 = Zeroizing::new(
            b[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| u16::from_le_bytes(pair))
                .collect::<Vec<_>>(),
        );
        String::from_utf16(&utf16).ok()?
    } else {
        std::str::from_utf8(&b).ok()?.to_owned()
    });
    let mut global = false;
    for line in text.trim_start_matches('\u{feff}').lines().map(str::trim) {
        if line.starts_with('[') {
            global = line.eq_ignore_ascii_case("[Rainmeter]")
        }
        if global
            && let Some((key, value)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("SkinPath")
        {
            let p = PathBuf::from(value.trim().trim_matches('"'));
            return (p.is_absolute() && p.is_dir()).then_some(p);
        }
    }
    None
}

#[cfg(windows)]
fn wallpaper() -> Option<PathBuf> {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Control Panel\Desktop")
        .ok()
        .and_then(|k| k.get_value::<String, _>("WallPaper").ok())
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| {
            dirs::config_dir().map(|p| p.join("Microsoft/Windows/Themes/TranscodedWallpaper"))
        })
}

#[cfg(not(windows))]
fn wallpaper() -> Option<PathBuf> {
    let desk = std::env::var("XDG_CURRENT_DESKTOP").ok()?.to_lowercase();
    let schema = if desk.contains("cinnamon") {
        "org.cinnamon.desktop.background"
    } else if desk.contains("mate") {
        "org.mate.background"
    } else {
        "org.gnome.desktop.background"
    };
    let read = |s: &str, key: &str| {
        let output = std::process::Command::new("/usr/bin/gsettings")
            .args(["get", s, key])
            .output()
            .ok()?;
        output.status.success().then(|| {
            String::from_utf8_lossy(&output.stdout)
                .trim()
                .trim_matches('\'')
                .to_owned()
        })
    };
    let dark =
        read("org.gnome.desktop.interface", "color-scheme").as_deref() == Some("prefer-dark");
    let setting = if schema == "org.mate.background" {
        "picture-filename"
    } else if dark {
        "picture-uri-dark"
    } else {
        "picture-uri"
    };
    let path = read(schema, setting).or_else(|| read(schema, "picture-uri"))?;
    Some(PathBuf::from(
        path.trim_start_matches("file://").replace("%20", " "),
    ))
}

fn put(names: &mut BTreeMap<String, String>, s: &str) {
    let name = s.trim();
    if !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control) {
        names
            .entry(name.to_lowercase())
            .or_insert_with(|| name.to_owned());
    }
}

#[cfg(windows)]
fn system_names(names: &mut BTreeMap<String, String>) {
    use winreg::{RegKey, enums::*};
    if let Ok(apps) = vault_platform::desktop_backup::application_names() {
        for name in apps {
            put(names, &name);
        }
    }
    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | view,
            ) else {
                continue;
            };
            for key in root.enum_keys().flatten() {
                if let Ok(k) = root.open_subkey(key)
                    && k.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 0
                    && let Ok(name) = k.get_value::<String, _>("DisplayName")
                {
                    put(names, &name);
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn system_names(_names: &mut BTreeMap<String, String>) {}

pub(crate) fn launchers(paths: Vec<PathBuf>, names: &mut BTreeMap<String, String>) {
    for dir in paths {
        for entry in WalkDir::new(dir)
            .max_depth(8)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            let p = entry.path();
            if !entry.file_type().is_file() {
                continue;
            }
            if cfg!(windows) {
                if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
                    && let Some(s) = p.file_stem().and_then(|s| s.to_str())
                {
                    put(names, s)
                }
            } else if p.extension().is_some_and(|e| e == "desktop")
                && plain(p).is_ok_and(|m| m.len() < 256 * 1024)
                && let Ok(text) = fs::read_to_string(p)
            {
                let mut block = text
                    .lines()
                    .skip_while(|l| l.trim() != "[Desktop Entry]")
                    .skip(1)
                    .take_while(|l| !l.starts_with('['));
                if !block
                    .clone()
                    .any(|l| matches!(l.trim(), "NoDisplay=true" | "Hidden=true"))
                    && let Some(s) = block.find_map(|l| l.strip_prefix("Name="))
                {
                    put(names, s)
                }
            }
        }
    }
}

/// A human-readable checklist. Never collect uninstall commands or launch targets.
pub fn inventory() -> Result<Vec<String>> {
    let mut names = BTreeMap::new();
    system_names(&mut names);
    #[cfg(windows)]
    let paths = [
        std::env::var_os("ProgramData").map(PathBuf::from),
        dirs::config_dir(),
    ]
    .into_iter()
    .flatten()
    .map(|p| p.join("Microsoft/Windows/Start Menu/Programs"))
    .collect();
    #[cfg(not(windows))]
    let paths = {
        let mut paths = vec![
            PathBuf::from("/usr/share/applications"),
            PathBuf::from("/usr/local/share/applications"),
            PathBuf::from("/var/lib/flatpak/exports/share/applications"),
            PathBuf::from("/var/lib/snapd/desktop/applications"),
        ];
        if let Some(d) = dirs::data_dir() {
            paths.push(d.join("applications"));
            paths.push(d.join("flatpak/exports/share/applications"))
        }
        paths
    };
    launchers(paths, &mut names);
    if names.is_empty() {
        return Err(Error::Empty);
    }
    Ok(names.into_values().collect())
}

/// What a place holds that a backup can take: its regular files (sizes by path, as the
/// engine names them), and what stays out: links and junctions (never followed: Windows'
/// own "My Music" links in Documents, say) and folders that can't be listed.
#[derive(Debug, Default)]
pub(crate) struct Scan {
    pub files: u64,
    pub bytes: u64,
    pub sizes: BTreeMap<String, u64>,
    pub left_out: u64,
}

/// The key a file is known by, matched against the engine's own reports (Windows: case
/// doesn't matter, `\\?\` dropped).
pub(crate) fn key(path: &Path) -> String {
    let text = path.to_string_lossy();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    if cfg!(windows) {
        text.replace('/', "\\").to_lowercase()
    } else {
        text.to_owned()
    }
}

pub(crate) fn scan(path: &Path) -> Result<Scan> {
    local(path)?;
    let mut scan = Scan::default();
    let mut links = 0;
    let walk = WalkDir::new(path).follow_links(false).into_iter();
    for entry in walk.filter_entry(|e| {
        // A link or a junction: never followed, never taken.
        let link = e.path_is_symlink();
        links += u64::from(link);
        !link
    }) {
        let Ok(entry) = entry else {
            // A folder that can't be listed: the engine leaves it out too.
            scan.left_out += 1;
            continue;
        };
        let kind = entry.file_type();
        if kind.is_file() {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            scan.files += 1;
            scan.bytes += size;
            scan.sizes.insert(key(entry.path()), size);
        }
    }
    scan.left_out += links;
    if scan.files == 0 {
        return Err(Error::Empty);
    }
    Ok(scan)
}
