use crate::{Error, Result, fingerprint, local};
use serde::Deserialize;
use std::{
    ffi::OsStr,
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
    pub fn verify(&self) -> Result<()> {
        local(&self.0).map_err(|_| Error::Engine)?;
        let hash = fingerprint(&self.0).map_err(|_| Error::Engine)?;
        if hash.iter().map(|x| format!("{x:02x}")).collect::<String>() != DIGEST {
            return Err(Error::Engine);
        }
        Ok(())
    }

    fn spawn(&self, repo: &Path, password: &str, cwd: &Path, args: &[&OsStr]) -> Result<Child> {
        self.verify()?;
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
