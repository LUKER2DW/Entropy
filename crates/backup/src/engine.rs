use crate::{Error, Result, digest_of, local, plain};
use serde::Deserialize;
use std::{
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Mutex,
};
use zeroize::Zeroizing;

#[cfg(windows)]
pub const PROGRAM: &str = "vault-backup-engine.exe";
#[cfg(not(windows))]
pub const PROGRAM: &str = "vault-backup-engine";
#[cfg(windows)]
const DIGEST: &str = "2683eb2b061f11568b9132ac0242f183ba4b3a0ed7630f1186a57e889c82a0e2";
#[cfg(not(windows))]
const DIGEST: &str = "c109579d3a1a4d26094bef5400ac5645fceb1043414c05f51b8fb48272001c72";

/// What the engine said last when an operation failed, for the window to show next to the
/// error (one operation runs at a time). Local paths only; never a password.
static DETAIL: Mutex<String> = Mutex::new(String::new());

/// The engine's own words for the last failure, taken once.
pub fn take_detail() -> String {
    std::mem::take(
        &mut *DETAIL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

pub(crate) fn set_detail(text: &str) {
    let mut detail = DETAIL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *detail = text.chars().filter(|c| !c.is_control()).take(400).collect();
}

/// One problem the engine reported while it went on (`--json` on stderr): a file it couldn't
/// read during a backup, a timestamp it couldn't set…
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Problem {
    pub during: String,
    pub item: String,
    pub message: String,
}

/// How a run ended: its exit code, the last line it printed (its summary), and the problems
/// it reported on the way.
pub(crate) struct Ended {
    pub code: Option<i32>,
    pub last: Zeroizing<Vec<u8>>,
    pub problems: Vec<Problem>,
    pub fatal: String,
}

#[derive(Deserialize)]
struct Line {
    message_type: String,
    #[serde(default)]
    during: String,
    #[serde(default)]
    item: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: Option<Message>,
}
#[derive(Deserialize)]
struct Message {
    #[serde(default)]
    message: String,
}

/// Reads the engine's stderr on its own thread (both pipes are drained at once, so neither
/// side waits on the other): JSON problems kept, at most 10,000 of them.
fn read_problems(
    stderr: impl Read + Send + 'static,
) -> std::thread::JoinHandle<(Vec<Problem>, String)> {
    std::thread::spawn(move || {
        let mut problems = Vec::new();
        let mut fatal = String::new();
        for line in BufReader::new(stderr.take(16 << 20))
            .split(b'\n')
            .map_while(|l| l.ok())
        {
            let Ok(line) = serde_json::from_slice::<Line>(&line) else {
                continue;
            };
            match line.message_type.as_str() {
                "error" if problems.len() < 10_000 => problems.push(Problem {
                    during: line.during,
                    item: line.item,
                    message: line.error.map(|e| e.message).unwrap_or_default(),
                }),
                "exit_error" => fatal = line.message,
                _ => {}
            }
        }
        (problems, fatal)
    })
}

/// Whether `bytes` are the pinned engine (what a portable Rewind carries).
pub fn is_pinned(bytes: &[u8]) -> bool {
    digest_of(bytes).is_ok_and(|hash| hex(&hash) == DIGEST)
}

fn hex(hash: &[u8]) -> String {
    hash.iter().map(|x| format!("{x:02x}")).collect()
}

/// A folder for the engine's copy, this user's alone on Unix (the umask may be wider when
/// the folder is made by a test).
fn private_folder(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Only the pinned, packaged engine. Never search PATH for it.
#[derive(Debug, Clone)]
pub struct Engine(PathBuf);
impl Engine {
    pub fn beside_app() -> Option<Self> {
        Self::beside(&std::env::current_exe().ok()?)
    }
    pub fn beside(app: &Path) -> Option<Self> {
        let path = app.parent()?.join(PROGRAM);
        crate::plain(&path).ok()?.is_file().then_some(Self(path))
    }
    /// The engine a portable Rewind carries inside itself, written into `dir` (a folder of
    /// this user's own) the first time, and again whenever the copy there isn't the pinned one.
    /// Only the pinned engine is ever written, and each run checks the copy as it checks an
    /// installed one. Copies left by other versions are removed.
    pub fn unpacked(bytes: &[u8], dir: &Path) -> Result<Self> {
        if !is_pinned(bytes) {
            return Err(Error::Engine);
        }
        let name = &DIGEST[..16];
        let folder = dir.join(name);
        let engine = Self(folder.join(PROGRAM));
        if engine.verify().is_err() {
            private_folder(dir)?;
            private_folder(&folder)?;
            let mut staged = tempfile::Builder::new()
                .prefix(".engine-")
                .tempfile_in(&folder)?;
            staged.write_all(bytes)?;
            staged.as_file().sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                staged
                    .as_file()
                    .set_permissions(fs::Permissions::from_mode(0o700))?;
            }
            staged.persist(&engine.0).map_err(|_| Error::Engine)?;
            engine.verify()?;
        }
        for entry in fs::read_dir(dir)?.flatten() {
            if entry.file_name() != name && plain(&entry.path()).is_ok_and(|m| m.is_dir()) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        Ok(engine)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn verify(&self) -> Result<()> {
        self.checked().map(drop)
    }

    /// Opens the engine and checks that it is the pinned one. On Windows the handle lets
    /// others read the file but not change, replace or delete it: while it is held, the copy
    /// that starts is the copy that was checked.
    pub(crate) fn checked(&self) -> Result<fs::File> {
        local(&self.0).map_err(|_| Error::Engine)?;
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_SHARE_READ alone.
            options.share_mode(0x1);
        }
        let mut file = options.open(&self.0).map_err(|_| Error::Engine)?;
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err(Error::Engine);
        }
        let hash = digest_of(&mut file).map_err(|_| Error::Engine)?;
        if hex(&hash) != DIGEST {
            return Err(Error::Engine);
        }
        Ok(file)
    }

    fn spawn(&self, repo: &Path, password: &str, cwd: &Path, args: &[&OsStr]) -> Result<Child> {
        // Held until the engine has started.
        let _checked = self.checked()?;
        // No inherited backend, password command, debug log or remote destination.
        let mut cmd = Command::new(&self.0);
        cmd.env_clear();
        for key in [
            "SystemRoot",
            "WINDIR",
            "TEMP",
            "TMP",
            "TMPDIR",
            "USERPROFILE",
            "HOME",
            "LANG",
        ] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let mut child = cmd
            .current_dir(cwd)
            .args(["--json", "--no-cache", "--repo"])
            .arg(repo)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| Error::Engine)?;
        let written = (|| -> std::io::Result<()> {
            let mut stdin = child.stdin.take().ok_or(std::io::ErrorKind::BrokenPipe)?;
            stdin.write_all(password.as_bytes())?;
            stdin.write_all(b"\n")
        })();
        if written.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Engine);
        }
        Ok(child)
    }

    /// Runs the engine and hands its output to `consume` while it runs (a restore's files as
    /// they come). How it ended is told whatever `consume` did; a `consume` that fails stops
    /// the engine.
    pub(crate) fn stream<T>(
        &self,
        repo: &Path,
        password: &str,
        cwd: &Path,
        args: &[&OsStr],
        consume: impl FnOnce(&mut dyn Read) -> Result<T>,
    ) -> Result<(T, Ended)> {
        let mut child = self.spawn(repo, password, cwd, args)?;
        let problems = read_problems(child.stderr.take().ok_or(Error::Engine)?);
        let mut stdout = child.stdout.take().ok_or(Error::Engine)?;
        let consumed = consume(&mut stdout);
        if consumed.is_err() {
            let _ = child.kill();
        }
        // Whatever is left (a summary line) is read so the engine can finish.
        let mut rest = Zeroizing::new(Vec::new());
        let _ = (&mut stdout).take(1 << 20).read_to_end(&mut rest);
        drop(stdout);
        let status = child.wait()?;
        let (problems, fatal) = problems.join().map_err(|_| Error::Engine)?;
        let value = consumed?;
        let last = Zeroizing::new(
            rest.split(|&b| b == b'\n')
                .rfind(|l| !l.is_empty())
                .unwrap_or_default()
                .to_vec(),
        );
        Ok((
            value,
            Ended {
                code: status.code(),
                last,
                problems,
                fatal,
            },
        ))
    }

    /// Runs the engine to its end, keeping only its last line (the summary).
    pub(crate) fn run_to_end(
        &self,
        repo: &Path,
        password: &str,
        cwd: &Path,
        args: &[&OsStr],
    ) -> Result<Ended> {
        let (last, mut ended) = self.stream(repo, password, cwd, args, |out| {
            // Progress lines can be long. Keep only the final (summary) line.
            let mut last = Zeroizing::new(Vec::new());
            let mut reader = BufReader::new(out);
            let mut line = Zeroizing::new(Vec::new());
            loop {
                line.clear();
                let n = (&mut reader)
                    .take(1 << 20)
                    .read_until(b'\n', &mut line)
                    .map_err(|_| Error::Engine)?;
                if n == 0 {
                    break;
                }
                if line.iter().any(|b| !b.is_ascii_whitespace()) {
                    last.clear();
                    last.extend_from_slice(&line);
                }
            }
            Ok(last)
        })?;
        ended.last = last;
        Ok(ended)
    }

    /// Runs the engine, which must end well (exit 0): its summary line.
    pub(crate) fn run(
        &self,
        repo: &Path,
        password: &str,
        cwd: &Path,
        args: &[&OsStr],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let ended = self.run_to_end(repo, password, cwd, args)?;
        match ended.code {
            Some(0) => Ok(ended.last),
            other => Err(failure(&ended, other)),
        }
    }
}

/// The error for a run that didn't end well, its words kept for the window.
pub(crate) fn failure(ended: &Ended, code: Option<i32>) -> Error {
    let said = ended
        .problems
        .first()
        .map(|p| p.message.as_str())
        .filter(|m| !m.is_empty())
        .unwrap_or(&ended.fatal);
    set_detail(said);
    match code {
        Some(3) => Error::Incomplete,
        // A wrong password or a repository that doesn't open.
        Some(10 | 12) => Error::Corrupt,
        _ => Error::Engine,
    }
}
