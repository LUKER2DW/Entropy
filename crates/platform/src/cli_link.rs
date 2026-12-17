//! The `vault` command asking the open desktop app for secrets (`vault run`, `vault inject`,
//! `vault git-credential`), each use approved in the app. The command never opens the vault for
//! these, so no master password is typed into a script.
//!
//! It goes through a named pipe of the signed-in user's (`browser_link`'s, with a name of its
//! own): only that user may open it, remote clients are refused, and the app listens only while
//! Settings → Security → "The vault command" is on (off by default). Any program of the user may
//! ask; the app shows which one (its full path), what it asks for and why, and answers only
//! after the person allows it. The command, for its part, talks only to the desktop app's own
//! program (`vault-desktop.exe`), so a program that took the pipe's name first gets no request.
//!
//! On Linux the installed command (`/usr/bin/entropy`) and the desktop prove their roles to
//! each other with kernel-checked credentials on `cli.sock` before a request byte is sent
//! (`mcp_link`, [`Peer::Cli`](crate::mcp_link::Peer)): a program of the same user can neither
//! ask the person as the command nor take the command's requests as the desktop. A copy of
//! the command that isn't the installed one never asks the app (it opens the vault itself).
//!
//! Messages are JSON in `browser_link`'s frames. An answer holds secrets as [`Secret`], wiped
//! when dropped.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// What a reference names: an item (by title, or the first characters of its id) and a field of
/// it (`password`, `username`, `totp` for its current one-time code, `url`, `notes`, or a custom
/// field's name).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reference {
    pub item: String,
    pub field: String,
}

impl Reference {
    /// `vault://<item>/<field>`. The item may hold `/` itself: the field is what follows the
    /// last one.
    pub fn parse(text: &str) -> Option<Self> {
        let rest = text.trim().strip_prefix("vault://")?;
        let (item, field) = rest.rsplit_once('/')?;
        let (item, field) = (item.trim(), field.trim());
        (!item.is_empty() && !field.is_empty() && item.len() <= 256 && field.len() <= 128).then(
            || Self {
                item: item.to_owned(),
                field: field.to_owned(),
            },
        )
    }
}

/// The value of `field` in `item`: `password`, `username` (or `user`), `totp` (or `code`, `otp`:
/// its code now), `url` (or `website`: the first one), `notes`, or a custom field by name (case
/// aside). `None` when there is none or it is empty, and for a counter-based code (it moves on
/// when used, so only an app shows it). What a `vault://` reference reads, in the app and in
/// the command alike.
pub fn field_value(item: &vault_core::ItemData, field: &str) -> Option<zeroize::Zeroizing<String>> {
    use zeroize::Zeroizing;
    let value = match field.to_ascii_lowercase().as_str() {
        "password" => Zeroizing::new(item.password.clone()),
        "username" | "user" => Zeroizing::new(item.username.clone()),
        "totp" | "code" | "otp" => {
            let totp = vault_core::totp::Totp::parse(&item.totp).ok()?;
            if totp.is_counter_based() {
                return None;
            }
            totp.now().0
        }
        "url" | "website" => Zeroizing::new(item.urls.first()?.clone()),
        "notes" => Zeroizing::new(item.notes.clone()),
        _ => Zeroizing::new(
            item.custom_fields
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(field))?
                .value
                .clone(),
        ),
    };
    (!value.is_empty()).then_some(value)
}

/// What the command asks.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// The values of `refs`, for `purpose` (what the command will do with them, shown in the
    /// app: "run cargo publish", "fill .env").
    Get {
        purpose: String,
        refs: Vec<Reference>,
    },
    /// The username and password of the login saved for the website `url` (git's credential
    /// helper), the one with `username` when it says.
    Login {
        purpose: String,
        url: String,
        username: Option<String>,
    },
}

/// A secret in an answer, wiped when dropped.
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(text: &str) -> Self {
        Self(text.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

/// What the app answers.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Answer {
    /// The values asked for, in the same order.
    Values {
        values: Vec<Secret>,
    },
    Login {
        username: Secret,
        password: Secret,
    },
    /// The person said no, or didn't answer in time.
    Denied,
    /// The vault is locked, or an item asked for waits for the item lock.
    Locked,
    /// No such item, or no such field (which one, by name).
    NotFound {
        what: String,
    },
    Error {
        detail: String,
    },
}

/// How long the app waits for the person to answer before it says no.
pub const ANSWER_TIME: std::time::Duration = std::time::Duration::from_secs(120);

/// The pipe of the signed-in user.
pub fn pipe_name() -> Result<String> {
    crate::browser_link::cli_pipe_name()
}

/// Whether `program` is the desktop app installed beside this command, with the same signer.
pub fn is_desktop_app(program: &Path) -> bool {
    crate::install_mode::is_desktop_beside_me(program)
}

/// Whether `program` is the command installed beside this desktop app, with the same signer.
pub fn is_command(program: &Path) -> bool {
    use crate::install_mode::{COMMAND_PROGRAM, is_program_in};

    std::env::current_exe().ok().is_some_and(|exe| {
        exe.parent().is_some_and(|dir| {
            [COMMAND_PROGRAM, "entropy.exe"]
                .iter()
                .any(|name| is_program_in(program, &dir.join(name)))
        })
    }) && crate::signature::same_signer_as_me(program)
}

/// Whether this command may ask the desktop app at all: always on Windows (the pipe's owner
/// is checked when asking); on Linux only the installed command with its role
/// (`mcp_link::can_ask_as`).
pub fn can_ask() -> bool {
    #[cfg(target_os = "linux")]
    return crate::mcp_link::can_ask_as(crate::mcp_link::Peer::Cli);
    #[cfg(not(target_os = "linux"))]
    return cfg!(windows);
}

/// Whether this desktop app can listen for the command (Linux: the installed pair and its
/// reserved groups; Windows: always).
pub fn available() -> bool {
    #[cfg(target_os = "linux")]
    return crate::mcp_link::available_for(crate::mcp_link::Peer::Cli);
    #[cfg(not(target_os = "linux"))]
    return cfg!(windows);
}

/// Sends `request` to the desktop app and waits for its answer (the person may take up to
/// [`ANSWER_TIME`] to choose). Fails when the app isn't listening (an `io::Error` of kind
/// `NotFound` or, on Linux, `ConnectionRefused` for a socket nobody listens on).
pub fn ask(request: &Request) -> Result<Answer> {
    let message = serde_json::to_vec(request)?;
    #[cfg(target_os = "linux")]
    let mut reply = crate::mcp_link::request_as(crate::mcp_link::Peer::Cli, &message, ANSWER_TIME)?;
    #[cfg(not(target_os = "linux"))]
    let mut reply = crate::browser_link::request_if(&pipe_name()?, is_desktop_app, &message)?;
    let answer = serde_json::from_slice(&reply).context("the app's answer");
    reply.zeroize();
    answer
}

/// The desktop's end on Linux: the installed command's requests on `cli.sock`, each from a
/// peer whose role the kernel vouched for.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct LinuxServer(crate::mcp_link::Server);

#[cfg(target_os = "linux")]
impl LinuxServer {
    pub fn bind() -> std::io::Result<Self> {
        crate::mcp_link::Server::bind_for(crate::mcp_link::Peer::Cli).map(Self)
    }

    /// Wakes a waiting [`LinuxServer::serve_one_from`] so its thread can stop.
    pub fn stop(&self) {
        self.0.stop();
    }

    /// Waits for one authenticated request; `answer` is told the command's program.
    pub fn serve_one_from(&self, answer: impl FnOnce(&Path, &[u8]) -> Vec<u8>) -> Result<()> {
        self.0.serve_one_from_client(|client, message| {
            let program = client
                .program
                .clone()
                .unwrap_or_else(|| crate::mcp_link::CLI.into());
            answer(&program, message)
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_are_read() {
        let r = Reference::parse("vault://GitHub/password").unwrap();
        assert_eq!((r.item.as_str(), r.field.as_str()), ("GitHub", "password"));
        let r = Reference::parse(" vault://Work/Mail server/API key ").unwrap();
        assert_eq!(
            (r.item.as_str(), r.field.as_str()),
            ("Work/Mail server", "API key")
        );
        for wrong in [
            "",
            "vault://",
            "vault://GitHub",
            "vault:///password",
            "vault://x/",
            "https://x/y",
        ] {
            assert_eq!(Reference::parse(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn messages_round_trip_and_hide_secrets() {
        let asked = Request::Get {
            purpose: "run cargo publish".into(),
            refs: vec![Reference::parse("vault://crates.io/token").unwrap()],
        };
        let text = serde_json::to_string(&asked).unwrap();
        assert!(text.contains(r#""type":"get""#), "{text}");
        let answer: Answer =
            serde_json::from_str(r#"{"type":"values","values":["s3cret"]}"#).unwrap();
        let Answer::Values { values } = &answer else {
            panic!("values");
        };
        assert_eq!(values[0].as_str(), "s3cret");
        assert!(!format!("{answer:?}").contains("s3cret"));
        assert!(!is_desktop_app(Path::new(r"C:\Apps\vault.exe")));
        assert!(!is_desktop_app(Path::new(
            r"C:\Apps\missing\vault-desktop.exe"
        )));
        assert!(!is_command(Path::new(r"C:\Apps\vault-desktop.exe")));
        // A binary with the right name in another directory does not qualify.
        let dir = tempfile::tempdir().unwrap();
        let command = dir.path().join("vault.exe");
        std::fs::write(&command, b"MZ test program").unwrap();
        assert!(!is_command(&command));
    }
}
