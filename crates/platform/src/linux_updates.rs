//! The Linux update service of a `.deb` installation (`apps/updater`, the systemd unit
//! `vault-updater.service`, running as root), and what the app says to it.
//!
//! As on Windows (`update_service`), what reaches root is kept to the fixed [`Command`]s: the
//! service never takes a path, link, file or argument from anyone. Differences:
//!
//! - The control socket lives in `/run/vault-updater`, a directory systemd makes for the
//!   service (root, 0755): no other user can put a socket there. Anyone local may ask how it
//!   stands, ask it to look, and ask it to install a release it already verified. Only root
//!   changes the machine-wide choices, which live in [`CHOICES_FILE`]. The app checks with
//!   `SO_PEERCRED` that root answers before it reads a byte.
//! - Downloads go to [`DOWNLOAD_FOLDER`], root's alone (0700, not a link, owned by root).
//! - The network is used only by a child of the service running as `nobody` with no
//!   supplementary groups (`fetch_as_nobody`); root reads its output as untrusted bytes, checks
//!   the release manifest's signature, size and SHA-256 itself, and parses no TLS or HTTP.
//! - The package is installed with `apt-get` from that folder, with a fixed environment and
//!   fixed arguments, once no copy of Entropy runs (by itself, or after Install now).

use std::{
    io::{self, Read},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::Duration,
};

use nix::sys::socket::{self, sockopt};

use crate::{
    browser_link::{read_frame, write_frame},
    update_service::{AUTO_CHECK_VALUE, AUTO_INSTALL_VALUE, Command, MAX_STATUS, Status},
};

/// The service's control socket.
pub const SOCKET: &str = "/run/vault-updater/control";
/// The machine-wide choices: `CheckAutomatically=0` or `InstallAutomatically=0` turn one
/// off. Root's file; a missing, unsafe or unreadable file leaves both on.
pub const CHOICES_FILE: &str = "/etc/vault-updater.conf";
/// Where packages are downloaded (systemd's `CacheDirectory=vault-updater`).
pub const DOWNLOAD_FOLDER: &str = "/var/cache/vault-updater";
/// The service's own program, as the package installs it.
pub const SERVICE_PROGRAM: &str = "/usr/lib/vault-desktop-preview/vault-updater";
/// Which package variant is installed (`base` or `integrations`), written by the package.
pub const VARIANT_FILE: &str = "/usr/lib/vault-desktop-preview/variant";
/// The desktop's program, as the package installs it.
pub const DESKTOP_PROGRAM: &str = "/usr/bin/vault-desktop";
/// The programs the package installs: an update waits while any of them runs.
pub const PROGRAMS: [&str; 4] = [
    DESKTOP_PROGRAM,
    "/usr/bin/vault-mcp",
    "/usr/bin/entropy",
    "/usr/bin/vault-backup-engine",
];
const TIMEOUT: Duration = Duration::from_secs(3);

/// Asks the service `message` (one of the fixed words) and returns its answer. Fails when the
/// service isn't running, or when the socket isn't root's.
pub fn ask(message: &[u8]) -> anyhow::Result<Vec<u8>> {
    ask_at(Path::new(SOCKET), 0, message)
}

/// [`ask`] at `path`, to a server run by `owner` (root, except in tests).
pub fn ask_at(path: &Path, owner: u32, message: &[u8]) -> anyhow::Result<Vec<u8>> {
    let stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let peer = socket::getsockopt(&stream, sockopt::PeerCredentials)?;
    if peer.uid() != owner {
        anyhow::bail!("the update service's socket isn't root's");
    }
    write_frame(&stream, message)?;
    let answer = read_frame(&stream)?.ok_or(io::Error::from(io::ErrorKind::UnexpectedEof))?;
    if answer.len() > MAX_STATUS {
        anyhow::bail!("the update service's answer is too long");
    }
    Ok(answer)
}

/// The service's end of the control socket.
#[derive(Debug)]
pub struct ControlSocket(UnixListener);

impl ControlSocket {
    /// Binds [`SOCKET`] (replacing a stale one) in systemd's runtime directory, which must be
    /// root's and not writable by others.
    pub fn bind() -> io::Result<Self> {
        Self::bind_at(Path::new(SOCKET), 0)
    }

    /// [`ControlSocket::bind`] at `path`, in a directory owned by `owner`.
    pub fn bind_at(path: &Path, owner: u32) -> io::Result<Self> {
        let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let meta = std::fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)?,
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let listener = UnixListener::bind(path)?;
        // Every local user may ask how it stands; what they may change is decided per peer.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        Ok(Self(listener))
    }

    /// Waits for one caller and answers it: `answer` gets the command (`None` when it isn't
    /// one) and whether the caller is root (the only one whose choice changes are taken).
    pub fn serve_one(
        &self,
        answer: impl FnOnce(Option<Command>, bool) -> Status,
    ) -> io::Result<()> {
        let (stream, _) = self.0.accept()?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let peer = socket::getsockopt(&stream, sockopt::PeerCredentials)?;
        let mut limited = (&stream).take(4 + crate::update_service::MAX_COMMAND as u64);
        let command = match read_frame(&mut limited) {
            Ok(Some(message)) => Command::parse(&message).ok(),
            _ => None,
        };
        write_frame(&stream, &answer(command, peer.uid() == 0).encode())
    }

    /// Makes a waiting [`ControlSocket::serve_one`] return.
    pub fn stop(&self) {
        use std::os::fd::AsRawFd;
        let _ = socket::shutdown(self.0.as_raw_fd(), socket::Shutdown::Both);
    }
}

/// Whether a command changes a machine-wide choice: taken from root only.
pub fn changes_choice(command: Command) -> bool {
    matches!(command, Command::AutoCheck(_) | Command::AutoInstall(_))
}

/// A machine-wide choice from [`CHOICES_FILE`] (`None`: not set there).
pub fn read_choice(value: &str) -> Option<bool> {
    let text = read_root_file(Path::new(CHOICES_FILE), 4096).ok()?;
    choice_in(&text, value)
}

/// The choice `value` in a choices file's `text`.
pub fn choice_in(text: &str, value: &str) -> Option<bool> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .filter(|(key, _)| key.trim() == value)
        .map(|(_, on)| on.trim() != "0")
        .next_back()
}

/// Writes a machine-wide choice (the service, as root).
pub fn write_choice(value: &str, on: bool) -> anyhow::Result<()> {
    if value != AUTO_CHECK_VALUE && value != AUTO_INSTALL_VALUE {
        anyhow::bail!("not a choice of the update service");
    }
    let mut lines: Vec<String> = read_root_file(Path::new(CHOICES_FILE), 4096)
        .unwrap_or_default()
        .lines()
        .filter(|line| {
            line.split_once('=')
                .is_none_or(|(key, _)| key.trim() != value)
        })
        .map(str::to_owned)
        .collect();
    lines.push(format!("{value}={}", u8::from(on)));
    let temp = PathBuf::from(format!("{CHOICES_FILE}.new"));
    let _ = std::fs::remove_file(&temp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)?;
    io::Write::write_all(&mut file, (lines.join("\n") + "\n").as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&temp, CHOICES_FILE)?;
    Ok(())
}

/// A small file that only root can have written: a regular file, not a link, owned by root,
/// writable by nobody else.
pub fn read_root_file(path: &Path, max: u64) -> io::Result<String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > max {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut text = String::new();
    file.take(max).read_to_string(&mut text)?;
    Ok(text)
}

/// Makes [`DOWNLOAD_FOLDER`] ready, or refuses (fail closed): a directory, not a link, owned
/// by root, nobody else's to read or write.
pub fn prepare_folder() -> anyhow::Result<PathBuf> {
    prepare_folder_at(Path::new(DOWNLOAD_FOLDER), 0)
}

/// [`prepare_folder`] at `folder`, for `owner`.
pub fn prepare_folder_at(folder: &Path, owner: u32) -> anyhow::Result<PathBuf> {
    match std::fs::symlink_metadata(folder) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
                .create(folder)?;
        }
        Err(err) => return Err(err.into()),
        Ok(_) => {}
    }
    let meta = std::fs::symlink_metadata(folder)?;
    if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o077 != 0 {
        anyhow::bail!("the download folder isn't root's alone");
    }
    Ok(folder.to_owned())
}

/// Opens a downloaded package to check and install it: a regular file with one link, owned
/// by `owner` and writable by nobody else (in a folder only `owner` writes, nobody can change
/// it after it is checked).
pub fn open_held(path: &Path, owner: u32) -> io::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != owner || meta.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

/// Whether a copy of Entropy runs: any process whose program is one of [`PROGRAMS`] (also
/// when replaced since it started). A process whose program can't be read doesn't count;
/// the service runs as root and reads them all.
pub fn copies_running() -> bool {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return true;
    };
    let me = std::process::id().to_string();
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        name.bytes().all(|b| b.is_ascii_digit())
            && name != me
            && std::fs::read_link(entry.path().join("exe"))
                .is_ok_and(|exe| is_ours(&exe.to_string_lossy()))
    })
}

/// Whether a process's program (as `/proc/<pid>/exe` names it) is one of ours.
pub fn is_ours(exe: &str) -> bool {
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    PROGRAMS.contains(&exe)
}

/// Whether the running program was replaced since it started (a package installed over it):
/// the service then ends, and systemd starts the new one.
pub fn replaced() -> bool {
    std::fs::read_link("/proc/self/exe")
        .is_ok_and(|exe| exe.to_string_lossy().ends_with(" (deleted)"))
}

/// Whether this process runs as root.
pub fn is_root() -> bool {
    nix::unistd::geteuid().is_root() && nix::unistd::getuid().is_root()
}

/// This system's Debian architecture, for the release's package.
pub fn architecture() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "amd64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "unsupported"
    }
}

/// Whether the installed package is the variant with the local integrations (`vault-mcp`, the
/// command's link): from the package's own [`VARIANT_FILE`]. `None` when it can't be told.
pub fn integrations_installed() -> Option<bool> {
    match read_root_file(Path::new(VARIANT_FILE), 64).ok()?.trim() {
        "base" => Some(false),
        "integrations" => Some(true),
        _ => None,
    }
}

/// Whether this desktop is the packaged one with its update service (`install_mode`).
pub fn packaged_desktop(exe: &Path) -> bool {
    exe == Path::new(DESKTOP_PROGRAM)
        && std::fs::symlink_metadata(SERVICE_PROGRAM)
            .is_ok_and(|meta| meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
}

/// What a package's control fields (`dpkg-deb --field <file> Package Version Architecture`)
/// must be for release `version` on `arch`: our package, that version (a `~preview` or other
/// Debian suffix allowed), this architecture.
pub fn control_matches(fields: &str, version: &str, arch: &str) -> bool {
    let mut package = None;
    let mut found = None;
    let mut architecture = None;
    for line in fields.lines() {
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        let slot = match key {
            "Package" => &mut package,
            "Version" => &mut found,
            "Architecture" => &mut architecture,
            _ => return false,
        };
        if slot.replace(value.trim().to_owned()).is_some() {
            return false;
        }
    }
    let version_ok = found.as_deref().is_some_and(|found| {
        found
            .strip_prefix(version)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('~') || rest.starts_with('+'))
    });
    package.as_deref() == Some("vault-desktop-preview")
        && version_ok
        && architecture.as_deref() == Some(arch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choices_are_read_last_one_winning() {
        assert_eq!(choice_in("", AUTO_CHECK_VALUE), None);
        let text = "# comment\nCheckAutomatically=0\nInstallAutomatically = 1\n";
        assert_eq!(choice_in(text, AUTO_CHECK_VALUE), Some(false));
        assert_eq!(choice_in(text, AUTO_INSTALL_VALUE), Some(true));
        let again = format!("{text}CheckAutomatically=1\n#CheckAutomatically=0\n");
        assert_eq!(choice_in(&again, AUTO_CHECK_VALUE), Some(true));
    }

    #[test]
    fn only_our_programs_count_as_copies() {
        assert!(is_ours("/usr/bin/vault-desktop"));
        assert!(is_ours("/usr/bin/entropy (deleted)"));
        assert!(!is_ours("/home/user/usr/bin/vault-desktop"));
        assert!(!is_ours("/usr/bin/vault"));
        assert!(!copies_running() || PROGRAMS.iter().any(|p| Path::new(p).exists()));
    }

    #[test]
    fn package_fields_must_be_ours_this_version_and_arch() {
        let ok = "Package: vault-desktop-preview\nVersion: 1.2.3~preview4\nArchitecture: amd64\n";
        assert!(control_matches(ok, "1.2.3", "amd64"));
        assert!(control_matches(
            "Package: vault-desktop-preview\nVersion: 1.2.3\nArchitecture: arm64",
            "1.2.3",
            "arm64"
        ));
        for wrong in [
            ok.replace("vault-desktop-preview", "other"),
            ok.replace("1.2.3~", "1.2.30~"),
            ok.replace("1.2.3~", "1.2.2~"),
            ok.replace("amd64", "arm64"),
            format!("{ok}Package: vault-desktop-preview\n"),
            format!("{ok}Pre-Depends: x\n"),
            "Package: vault-desktop-preview\nArchitecture: amd64".to_owned(),
        ] {
            assert!(!control_matches(&wrong, "1.2.3", "amd64"), "{wrong}");
        }
    }

    #[test]
    fn the_control_socket_answers_and_tells_root_apart() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let me = crate::local_socket::uid();
        let path = dir.path().join("control");
        let server = ControlSocket::bind_at(&path, me).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().mode() & 0o777,
            0o666,
            "everyone may ask how it stands"
        );
        let thread = std::thread::spawn(move || {
            for _ in 0..2 {
                server
                    .serve_one(|command, root| {
                        let mut status = Status {
                            running: "1.0.0".into(),
                            ..Status::default()
                        };
                        if command == Some(Command::AutoInstall(false)) && !root {
                            status.auto_install = false;
                        }
                        status
                    })
                    .unwrap();
            }
        });
        let status =
            Status::decode(&ask_at(&path, me, Command::Status.as_str().as_bytes()).unwrap())
                .unwrap();
        assert_eq!(status.running, "1.0.0");
        let answer = ask_at(&path, me, b"auto-install off").unwrap();
        assert!(!Status::decode(&answer).unwrap().auto_install);
        thread.join().unwrap();
        // A server of another user is never talked to.
        let other = me.wrapping_add(1);
        let _server = ControlSocket::bind_at(&path, me).unwrap();
        assert!(ask_at(&path, other, b"status").is_err());
        // A directory others may write is refused.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(ControlSocket::bind_at(&path, me).is_err());
    }

    #[test]
    fn the_download_folder_is_the_owners_alone() {
        let dir = tempfile::tempdir().unwrap();
        let me = crate::local_socket::uid();
        let folder = dir.path().join("cache");
        assert_eq!(prepare_folder_at(&folder, me).unwrap(), folder);
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(prepare_folder_at(&folder, me).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        assert!(prepare_folder_at(&link, me).is_err());
        let file = dir.path().join("x.deb");
        std::fs::write(&file, b"x").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(open_held(&file, me).is_ok());
        std::fs::hard_link(&file, dir.path().join("y.deb")).unwrap();
        assert!(
            open_held(&file, me).is_err(),
            "a second link could be changed"
        );
        let target = dir.path().join("z.deb");
        std::os::unix::fs::symlink(dir.path().join("y.deb"), &target).unwrap();
        assert!(open_held(&target, me).is_err());
    }
}
