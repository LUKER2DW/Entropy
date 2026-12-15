//! Private bus only. A fake logind signals the real watcher without ever
//! locking, switching or suspending the workstation.
#![cfg(target_os = "linux")]
use std::{collections::HashMap, sync::mpsc, time::Duration};
use vault_platform::session_watch::{self, SessionEvent};
use zbus::{
    blocking::{Connection, connection::Builder},
    zvariant::{OwnedFd, OwnedObjectPath, Value},
};

const ROOT: &str = "/org/freedesktop/login1";
const SESSION: &str = "/org/freedesktop/login1/session/test";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const INTERFACE: &str = "org.freedesktop.login1.Session";

struct Manager(mpsc::Sender<()>);

struct Notifications(mpsc::Sender<(String, String, u8)>);

#[zbus::interface(name = "org.freedesktop.Notifications")]
impl Notifications {
    #[allow(
        clippy::too_many_arguments,
        reason = "freedesktop Notify wire signature"
    )]
    fn notify(
        &self,
        app: &str,
        _replace: u32,
        _icon: &str,
        title: &str,
        body: &str,
        _actions: Vec<String>,
        hints: HashMap<String, zbus::zvariant::OwnedValue>,
        _timeout: i32,
    ) -> u32 {
        assert_eq!(app, "Entropy");
        let urgency = u8::try_from(&hints["urgency"]).unwrap();
        self.0.send((title.into(), body.into(), urgency)).unwrap();
        1
    }
}

fn private_bus() {
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap();
    assert_eq!(std::env::var("DBUS_SYSTEM_BUS_ADDRESS").unwrap(), address);
    assert!(address.starts_with("unix:path=/tmp/") || address.starts_with("unix:abstract=/tmp/"));
}

#[test]
#[ignore = "requires a private dbus-run-session"]
fn alerts_use_the_session_bus_and_escape_markup() {
    use raw_window_handle::{RawWindowHandle, XlibWindowHandle};
    use vault_platform::os_notice;
    private_bus();
    let (send, receive) = mpsc::channel();
    let _daemon = Builder::session()
        .unwrap()
        .name("org.freedesktop.Notifications")
        .unwrap()
        .serve_at("/org/freedesktop/Notifications", Notifications(send))
        .unwrap()
        .build()
        .unwrap();
    let window = RawWindowHandle::Xlib(XlibWindowHandle::new(1));
    assert!(os_notice::show(window, "Warning", "<test>"));
    assert!(os_notice::show_news(window, "Update", "One & two"));
    for (title, body, urgency) in [
        ("Warning", "&lt;test&gt;", 2),
        ("Update", "One &amp; two", 1),
    ] {
        assert_eq!(
            receive.recv_timeout(Duration::from_secs(5)).unwrap(),
            (title.into(), body.into(), urgency)
        );
    }
}

#[zbus::interface(name = "org.freedesktop.login1.Manager")]
impl Manager {
    #[zbus(name = "GetSessionByPID")]
    fn session(&self, _pid: u32) -> OwnedObjectPath {
        OwnedObjectPath::try_from(SESSION).unwrap()
    }

    fn inhibit(&self, _what: &str, _who: &str, _why: &str, _mode: &str) -> OwnedFd {
        let _ = self.0.send(());
        let file = std::fs::File::open("/dev/null").unwrap();
        OwnedFd::from(std::os::fd::OwnedFd::from(file))
    }
}

#[test]
#[ignore = "requires a private dbus-run-session"]
fn isolated_logind_signals_lock_switch_and_sleep() {
    private_bus();
    let (ready, subscribed) = mpsc::channel();
    let bus = Builder::session()
        .unwrap()
        .name("org.freedesktop.login1")
        .unwrap()
        .serve_at(ROOT, Manager(ready))
        .unwrap()
        .build()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    assert!(session_watch::watch(move |event| {
        let _ = tx.send(event);
    }));
    let wait = Duration::from_secs(5);
    subscribed.recv_timeout(wait).unwrap();
    // Wrong sender and wrong session must not be able to trigger the callback.
    let foreign = Connection::session().unwrap();
    foreign
        .emit_signal(None::<&str>, SESSION, INTERFACE, "Lock", &())
        .unwrap();
    bus.emit_signal(
        None::<&str>,
        "/org/freedesktop/login1/session/other",
        INTERFACE,
        "Lock",
        &(),
    )
    .unwrap();
    let changes = HashMap::from([("Active", Value::from(false))]);
    bus.emit_signal(
        None::<&str>,
        SESSION,
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
        &(INTERFACE, changes, Vec::<&str>::new()),
    )
    .unwrap();
    assert_eq!(rx.recv_timeout(wait), Ok(SessionEvent::Disconnected));
    bus.emit_signal(None::<&str>, SESSION, INTERFACE, "Lock", &())
        .unwrap();
    assert_eq!(rx.recv_timeout(wait), Ok(SessionEvent::Locked));
    bus.emit_signal(None::<&str>, ROOT, MANAGER, "PrepareForSleep", &true)
        .unwrap();
    assert_eq!(rx.recv_timeout(wait), Ok(SessionEvent::Suspending));
    bus.emit_signal(None::<&str>, ROOT, MANAGER, "PrepareForSleep", &false)
        .unwrap();
    subscribed.recv_timeout(wait).unwrap();
    bus.emit_signal(None::<&str>, ROOT, MANAGER, "PrepareForShutdown", &true)
        .unwrap();
    assert_eq!(rx.recv_timeout(wait), Ok(SessionEvent::SigningOut));
    assert!(rx.try_recv().is_err());
}
