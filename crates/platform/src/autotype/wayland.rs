//! Auto-type on Wayland compositors that let a program list the windows and type (Linux,
//! feature `linux-autotype`): niri, Sway, Hyprland and other wlroots compositors, through
//! `zwlr_foreign_toplevel_manager_v1` (the windows, their titles and which one is active) and
//! `zwp_virtual_keyboard_manager_v1` (keys). GNOME and KDE Plasma offer neither, so auto-type
//! isn't offered there.
//!
//! A connection of its own, opened when the app starts ([`start`]), follows the windows in
//! the order they were last active, so "the window behind the app" is the last one active
//! before the app's own (app ID [`OWN_APP_ID`], never typed into). Typing asks the
//! compositor to activate that window, then sends each key through a virtual keyboard made
//! for that one login and destroyed after it, looking before every key that the window is
//! still the active one: anything else stops the rest. The keymap handed to the compositor
//! holds every printable ASCII character, Tab and the other characters of what is typed in
//! code-point order, so it shows which characters a password uses beyond ASCII, never their
//! order. The compositor sees the keys, as Windows sees `SendInput`'s.

use std::{
    io::Write,
    os::fd::AsFd,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow};
use smithay_client_toolkit::reexports::{
    client::{
        Connection, Dispatch, QueueHandle, event_created_child,
        globals::{GlobalListContents, registry_queue_init},
        protocol::{wl_registry, wl_seat::WlSeat},
    },
    protocols_misc::zwp_virtual_keyboard_v1::client::{
        zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1,
        zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1,
    },
    protocols_wlr::foreign_toplevel::v1::client::{
        zwlr_foreign_toplevel_handle_v1::{self, ZwlrForeignToplevelHandleV1},
        zwlr_foreign_toplevel_manager_v1::{self, ZwlrForeignToplevelManagerV1},
    },
};
use zeroize::{Zeroize, Zeroizing};

use super::{KeyEvent, Target, VK_TAB};

/// The app's own windows (and its secure screen's): never typed into.
pub const OWN_APP_ID: &str = "vault-desktop";

/// How long the compositor has to activate the window before typing.
const ACTIVATION_WAIT: Duration = Duration::from_secs(1);

/// The pause after each key, so the window takes them in order.
const KEY_PAUSE: Duration = Duration::from_millis(6);

/// The pause after a keymap is handed over, and before the keyboard goes.
const KEYMAP_PAUSE: Duration = Duration::from_millis(40);

/// `zwlr_foreign_toplevel_handle_v1`'s "activated" state.
const ACTIVATED: u32 = 2;

/// `wl_keyboard`'s XKB keymap format, and a key's two states.
const KEYMAP_XKB_V1: u32 = 1;
const RELEASED: u32 = 0;
const PRESSED: u32 = 1;

/// One window as the compositor describes it.
struct Window {
    id: isize,
    handle: ZwlrForeignToplevelHandleV1,
    title: String,
    app_id: String,
    activated: bool,
    closed: bool,
    /// What the compositor sent since its last `done`.
    pending: Pending,
}

#[derive(Default)]
struct Pending {
    title: Option<String>,
    app_id: Option<String>,
    activated: Option<bool>,
}

/// What the connection's thread keeps up to date.
#[derive(Default)]
struct Shared {
    windows: Vec<Window>,
    /// Window ids in the order they were last active, the most recent last.
    order: Vec<isize>,
    next: isize,
}

/// The connection: the seat, the managers and the windows.
struct Watcher {
    connection: Connection,
    queue: QueueHandle<State>,
    seat: WlSeat,
    keyboards: ZwpVirtualKeyboardManagerV1,
    shared: Arc<Mutex<Shared>>,
}

static WATCHER: OnceLock<Option<Watcher>> = OnceLock::new();

/// Starts following the windows, once (when the app starts, so the window the person was in
/// before is known when they ask). Whether this compositor offers what auto-type needs.
pub fn start() -> bool {
    WATCHER.get_or_init(|| Watcher::start().ok()).is_some()
}

fn watcher() -> Option<&'static Watcher> {
    WATCHER.get().and_then(Option::as_ref)
}

fn shared() -> Option<MutexGuard<'static, Shared>> {
    watcher()?.shared.lock().ok()
}

impl Watcher {
    fn start() -> Result<Self> {
        if std::env::var_os("WAYLAND_SOCKET").is_some() {
            return Err(anyhow!("the app's own Wayland connection"));
        }
        let connection = Connection::connect_to_env()?;
        let (globals, mut queue) = registry_queue_init::<State>(&connection)?;
        let qh = queue.handle();
        let seat: WlSeat = globals.bind(&qh, 1..=7, ())?;
        let manager: ZwlrForeignToplevelManagerV1 = globals.bind(&qh, 1..=3, ())?;
        let keyboards: ZwpVirtualKeyboardManagerV1 = globals.bind(&qh, 1..=1, ())?;
        let shared = Arc::new(Mutex::new(Shared {
            next: 1,
            ..Shared::default()
        }));
        let mut state = State {
            shared: shared.clone(),
        };
        queue.roundtrip(&mut state)?;
        std::thread::Builder::new()
            .name("autotype-windows".into())
            .spawn(move || {
                let _manager = manager;
                while queue.blocking_dispatch(&mut state).is_ok() {}
            })?;
        Ok(Self {
            connection,
            queue: qh,
            seat,
            keyboards,
            shared,
        })
    }
}

/// The last window active before the app's own: not closed, with a title, not the app's.
pub fn window_behind() -> Option<Target> {
    let shared = shared()?;
    shared
        .order
        .iter()
        .rev()
        .filter_map(|id| shared.windows.iter().find(|w| w.id == *id))
        .find(|w| !w.closed && !w.title.is_empty() && w.app_id != OWN_APP_ID)
        .map(|w| Target {
            window: w.id,
            process: 0,
            title: w.title.clone(),
        })
}

/// Whether `target` is still that window: open, with the same title.
pub fn still_there(target: &Target) -> bool {
    shared().is_some_and(|shared| {
        shared
            .windows
            .iter()
            .any(|w| w.id == target.window && !w.closed && w.title == target.title)
    })
}

/// The window that is active now.
pub fn foreground() -> Option<isize> {
    let shared = shared()?;
    shared
        .windows
        .iter()
        .find(|w| w.activated && !w.closed)
        .map(|w| w.id)
}

/// Asks the compositor to activate `target`, and waits (briefly) until it is.
pub fn activate(target: &Target) -> bool {
    let Some(watcher) = watcher() else {
        return false;
    };
    let handle = shared().and_then(|shared| {
        shared
            .windows
            .iter()
            .find(|w| w.id == target.window && !w.closed)
            .map(|w| w.handle.clone())
    });
    let Some(handle) = handle else {
        return false;
    };
    handle.activate(&watcher.seat);
    if watcher.connection.flush().is_err() {
        return false;
    }
    let until = Instant::now() + ACTIVATION_WAIT;
    while Instant::now() < until {
        if foreground() == Some(target.window) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// One key typed: a character, or Tab.
#[derive(Clone, Copy)]
enum Key {
    Char(char),
    Tab,
}

/// The keys `events` press (their releases are sent with each press).
fn keys_of(events: &[KeyEvent]) -> Vec<Key> {
    fn flush(units: &mut Vec<u16>, keys: &mut Vec<Key>) {
        keys.extend(
            char::decode_utf16(units.drain(..))
                .filter_map(std::result::Result::ok)
                .map(Key::Char),
        );
    }
    let mut units = Vec::new();
    let mut keys = Vec::new();
    for event in events {
        match *event {
            KeyEvent::Unicode { unit, up: false } => units.push(unit),
            KeyEvent::Virtual { key, up: false } if key == VK_TAB => {
                flush(&mut units, &mut keys);
                keys.push(Key::Tab);
            }
            _ => {}
        }
    }
    flush(&mut units, &mut keys);
    units.zeroize();
    keys
}

/// The keymap's characters: printable ASCII, then the others typed, in code-point order.
fn characters(keys: &[Key]) -> Vec<char> {
    let mut extra: Vec<char> = keys
        .iter()
        .filter_map(|key| match key {
            Key::Char(c) if !(' '..='~').contains(c) => Some(*c),
            _ => None,
        })
        .collect();
    extra.sort_unstable();
    extra.dedup();
    (' '..='~').chain(extra).collect()
}

/// Tab's key: Linux's own code for it (evdev `KEY_TAB`), which compositors and toolkits may
/// read as such whatever the keymap says.
const TAB_CODE: u32 = 15;

/// The first character's key; the others follow it (past Tab's, and past Escape's 1).
const FIRST_CHAR_CODE: u32 = 16;

/// The key (evdev code) of character `index` in the keymap.
fn char_code(index: usize) -> Option<u32> {
    u32::try_from(index).ok()?.checked_add(FIRST_CHAR_CODE)
}

/// An XKB keymap with Tab on its own key and one key per character in `chars` (evdev codes
/// 16, 17… in that order), each on its first level (no modifier needed). XKB numbers a key
/// 8 above its evdev code.
fn keymap(chars: &[char]) -> Zeroizing<String> {
    use smithay_client_toolkit::seat::keyboard::Keysym;
    use std::fmt::Write as _;
    let last = char_code(chars.len().saturating_sub(1)).unwrap_or(FIRST_CHAR_CODE);
    let mut text = Zeroizing::new(String::with_capacity(64 * chars.len() + 320));
    let _ = write!(
        text,
        "xkb_keymap {{\nxkb_keycodes \"vault\" {{\n minimum = 8;\n maximum = {};\n <TAB> = {};\n",
        last + 8,
        TAB_CODE + 8
    );
    for (i, _) in chars.iter().enumerate() {
        if let Some(code) = char_code(i) {
            let _ = writeln!(text, " <C{i}> = {};", code + 8);
        }
    }
    text.push_str("};\nxkb_types \"vault\" { include \"complete\" };\n");
    text.push_str("xkb_compatibility \"vault\" { include \"complete\" };\n");
    let _ = writeln!(
        text,
        "xkb_symbols \"vault\" {{\n key <TAB> {{ [ 0x{:x} ] }};",
        Keysym::Tab.raw()
    );
    for (i, c) in chars.iter().enumerate() {
        let _ = writeln!(
            text,
            " key <C{i}> {{ [ 0x{:x} ] }};",
            Keysym::from_char(*c).raw()
        );
    }
    text.push_str("};\n};\n");
    text
}

/// The virtual keyboard of one login's typing, from its first key to [`done`], and the
/// characters its keymap has (the keymap's file kept to empty it at the end).
struct Session {
    keyboard: ZwpVirtualKeyboardV1,
    chars: Vec<char>,
    file: std::fs::File,
}

static SESSION: Mutex<Option<Session>> = Mutex::new(None);

/// A keymap file for `chars`, and its size with the closing NUL.
fn keymap_file(chars: &[char]) -> Option<(std::fs::File, u32)> {
    let map = keymap(chars);
    let file =
        rustix::fs::memfd_create("vault-autotype-keymap", rustix::fs::MemfdFlags::CLOEXEC).ok()?;
    let mut file = std::fs::File::from(file);
    file.write_all(map.as_bytes()).ok()?;
    file.write_all(&[0]).ok()?;
    Some((file, u32::try_from(map.len() + 1).ok()?))
}

/// Types `events` into `target` (the window just activated), through the login's virtual
/// keyboard (made at its first key, its keymap grown when a step needs characters it lacks),
/// looking before each key that `target` is still active.
pub fn send(target: isize, events: &[KeyEvent]) -> bool {
    let Some(watcher) = watcher() else {
        return false;
    };
    let Ok(mut session) = SESSION.lock() else {
        return false;
    };
    let keys = keys_of(events);
    let mut wanted = characters(&keys);
    if let Some(current) = session.as_ref() {
        wanted.extend(current.chars.iter().copied());
        wanted.sort_unstable_by_key(|c| (!(' '..='~').contains(c), *c));
        wanted.dedup();
    }
    if session
        .as_ref()
        .is_none_or(|current| current.chars != wanted)
    {
        let Some((file, size)) = keymap_file(&wanted) else {
            return false;
        };
        let keyboard = match session.take() {
            Some(old) => {
                let _ = old.file.set_len(0);
                old.keyboard
            }
            None => watcher
                .keyboards
                .create_virtual_keyboard(&watcher.seat, &watcher.queue, ()),
        };
        keyboard.keymap(KEYMAP_XKB_V1, file.as_fd(), size);
        if watcher.connection.flush().is_err() {
            keyboard.destroy();
            return false;
        }
        *session = Some(Session {
            keyboard,
            chars: wanted,
            file,
        });
        // The compositor takes the keymap before the first key.
        std::thread::sleep(KEYMAP_PAUSE);
    }
    let Some(current) = session.as_ref() else {
        return false;
    };
    let started = Instant::now();
    for key in &keys {
        if foreground() != Some(target) {
            return false;
        }
        let code = match key {
            Key::Char(c) => current
                .chars
                .iter()
                .position(|x| x == c)
                .and_then(char_code),
            Key::Tab => Some(TAB_CODE),
        };
        let Some(code) = code.filter(|code| *code + 8 <= 255) else {
            return false;
        };
        let time = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        current.keyboard.key(time, code, PRESSED);
        current.keyboard.key(time, code, RELEASED);
        if watcher.connection.flush().is_err() {
            return false;
        }
        std::thread::sleep(KEY_PAUSE);
    }
    true
}

/// The login's typing ended: its virtual keyboard goes (after the compositor has passed on
/// the last keys), and its keymap's file is emptied.
pub fn done() {
    let Some(session) = SESSION.lock().ok().and_then(|mut session| session.take()) else {
        return;
    };
    std::thread::sleep(KEYMAP_PAUSE);
    session.keyboard.destroy();
    if let Some(watcher) = watcher() {
        let _ = watcher.connection.flush();
    }
    let _ = session.file.set_len(0);
}
/// The connection thread's state.
struct State {
    shared: Arc<Mutex<Shared>>,
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<WlSeat, ()> for State {
    fn event(
        _: &mut Self,
        _: &WlSeat,
        _: <WlSeat as smithay_client_toolkit::reexports::client::Proxy>::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<ZwpVirtualKeyboardManagerV1, ()> for State {
    fn event(
        _: &mut Self,
        _: &ZwpVirtualKeyboardManagerV1,
        _: <ZwpVirtualKeyboardManagerV1 as smithay_client_toolkit::reexports::client::Proxy>::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<ZwpVirtualKeyboardV1, ()> for State {
    fn event(
        _: &mut Self,
        _: &ZwpVirtualKeyboardV1,
        _: <ZwpVirtualKeyboardV1 as smithay_client_toolkit::reexports::client::Proxy>::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<ZwlrForeignToplevelManagerV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &ZwlrForeignToplevelManagerV1,
        event: zwlr_foreign_toplevel_manager_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let zwlr_foreign_toplevel_manager_v1::Event::Toplevel { toplevel } = event
            && let Ok(mut shared) = state.shared.lock()
        {
            let id = shared.next;
            shared.next += 1;
            shared.windows.push(Window {
                id,
                handle: toplevel,
                title: String::new(),
                app_id: String::new(),
                activated: false,
                closed: false,
                pending: Pending::default(),
            });
        }
    }

    event_created_child!(State, ZwlrForeignToplevelManagerV1, [
        zwlr_foreign_toplevel_manager_v1::EVT_TOPLEVEL_OPCODE => (ZwlrForeignToplevelHandleV1, ()),
    ]);
}

impl Dispatch<ZwlrForeignToplevelHandleV1, ()> for State {
    fn event(
        state: &mut Self,
        handle: &ZwlrForeignToplevelHandleV1,
        event: zwlr_foreign_toplevel_handle_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        use zwlr_foreign_toplevel_handle_v1::Event;
        let Ok(mut shared) = state.shared.lock() else {
            return;
        };
        let shared = &mut *shared;
        let Some(window) = shared.windows.iter_mut().find(|w| &w.handle == handle) else {
            return;
        };
        match event {
            Event::Title { title } => window.pending.title = Some(title),
            Event::AppId { app_id } => window.pending.app_id = Some(app_id),
            Event::State { state } => {
                let activated = state
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .any(|bytes| u32::from_ne_bytes(*bytes) == ACTIVATED);
                window.pending.activated = Some(activated);
            }
            Event::Done => {
                let pending = std::mem::take(&mut window.pending);
                if let Some(title) = pending.title {
                    window.title = title;
                }
                if let Some(app_id) = pending.app_id {
                    window.app_id = app_id;
                }
                if let Some(activated) = pending.activated {
                    let newly = activated && !window.activated;
                    window.activated = activated;
                    if newly {
                        let id = window.id;
                        shared.order.retain(|other| *other != id);
                        shared.order.push(id);
                    }
                }
            }
            Event::Closed => {
                window.closed = true;
                window.activated = false;
                let id = window.id;
                handle.destroy();
                shared.order.retain(|other| *other != id);
                shared.windows.retain(|w| w.id != id);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The keymap holds every printable ASCII character, Tab and the others typed once each in
    /// code-point order (not in the order typed), and the keys map onto it.
    #[test]
    fn the_keymap_shows_the_characters_not_their_order() {
        let events = super::super::key_events(super::super::Step::Text("zé€a é"));
        let mut all = events.clone();
        all.extend(super::super::key_events(super::super::Step::Tab));
        let keys = keys_of(&all);
        assert_eq!(keys.len(), 7);
        let chars = characters(&keys);
        assert_eq!(chars.len(), 95 + 2);
        assert_eq!(&chars[95..], ['é', '€']);
        let map = keymap(&chars);
        assert!(map.contains(" <TAB> = 23;"));
        assert!(map.contains(" key <TAB> { [ 0xff09 ] };"));
        assert!(map.contains(" <C0> = 24;"));
        assert!(map.contains(" key <C0> { [ 0x20 ] };"));
        assert!(map.contains(" key <C95> { [ 0xe9 ] };"));
        // € has a keysym of its own (EuroSign), as XKB maps it.
        assert!(map.contains(" key <C96> { [ 0x20ac ] };"));
        assert!(map.contains("maximum = 120;"));
        assert!(matches!(keys.last(), Some(Key::Tab)));
    }
}
