//! Listen on the system bus. Only logind may announce a lock or a change
//! to the session's state. A delay inhibitor gives the UI time to lock before sleep.
use super::SessionEvent;
use std::{collections::HashMap, sync::OnceLock, time::Duration};
use zbus::{
    MatchRule,
    blocking::{Connection, MessageIterator, Proxy},
    message::Type,
    zvariant::{OwnedFd, OwnedObjectPath, OwnedValue},
};

const SERVICE: &str = "org.freedesktop.login1";
const ROOT: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
type Handler = Box<dyn Fn(SessionEvent) + Send + Sync>;

pub(super) fn watch(handler: Handler) -> bool {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return false;
    }
    std::thread::Builder::new()
        .name("session-lock".into())
        .spawn(move || {
            loop {
                let _ = listen(&handler);
                std::thread::sleep(Duration::from_secs(5));
            }
        })
        .is_ok()
}

fn inhibit(manager: &Proxy<'_>) -> Option<OwnedFd> {
    manager
        .call(
            "Inhibit",
            &("sleep", "Entropy", "Lock the vault before sleep", "delay"),
        )
        .ok()
}

fn listen(handler: &Handler) -> zbus::Result<()> {
    let bus = Connection::system()?;
    let manager = Proxy::new(&bus, SERVICE, ROOT, MANAGER)?;
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(SERVICE)?
        .path_namespace(ROOT)?
        .build();
    let messages = MessageIterator::for_match_rule(rule, &bus, Some(64))?;
    let session: OwnedObjectPath = manager
        .call("GetSessionByPID", &std::process::id())
        .or_else(|_| manager.call("GetSession", &"auto"))?;
    let mut delay = inhibit(&manager);
    for msg in messages {
        let msg = msg?;
        let header = msg.header();
        let path = header.path().map(|p| p.as_str());
        let interface = header.interface().map(|i| i.as_str());
        let member = header.member().map(|m| m.as_str());
        if path == Some(ROOT) && interface == Some(MANAGER) {
            match member {
                Some("PrepareForSleep") => {
                    if msg.body().deserialize::<bool>()? {
                        handler(SessionEvent::Suspending);
                        delay = None;
                    } else {
                        delay = inhibit(&manager);
                    }
                }
                Some("PrepareForShutdown") if msg.body().deserialize::<bool>()? => {
                    handler(SessionEvent::SigningOut)
                }
                Some("SessionRemoved") => {
                    let (_, removed): (String, OwnedObjectPath) = msg.body().deserialize()?;
                    if removed == session {
                        handler(SessionEvent::SigningOut);
                        break;
                    }
                }
                _ => {}
            }
        } else if path == Some(session.as_str()) {
            match (interface, member) {
                (Some(SESSION), Some("Lock")) => handler(SessionEvent::Locked),
                (Some("org.freedesktop.DBus.Properties"), Some("PropertiesChanged")) => {
                    let (name, changes, _): (String, HashMap<String, OwnedValue>, Vec<String>) =
                        msg.body().deserialize()?;
                    if name == SESSION
                        && let Some(event) = event(&changes)
                    {
                        handler(event);
                    }
                }
                _ => {}
            }
        }
    }
    drop(delay);
    Ok(())
}

fn event(changes: &HashMap<String, OwnedValue>) -> Option<SessionEvent> {
    if changes
        .get("LockedHint")
        .and_then(|v| bool::try_from(v).ok())
        == Some(true)
    {
        Some(SessionEvent::Locked)
    } else if changes.get("Active").and_then(|v| bool::try_from(v).ok()) == Some(false) {
        Some(SessionEvent::Disconnected)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lock_and_switch_but_never_unlock_on_return() {
        for (key, value, expected) in [
            ("LockedHint", true, Some(SessionEvent::Locked)),
            ("LockedHint", false, None),
            ("Active", false, Some(SessionEvent::Disconnected)),
            ("Active", true, None),
            ("IdleHint", true, None),
        ] {
            assert_eq!(
                event(&HashMap::from([(key.into(), value.into())])),
                expected
            );
        }
    }
}
