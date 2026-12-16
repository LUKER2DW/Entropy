//! Which Linux desktop this session runs, from the variables the session sets: for the words
//! that say who can capture the screen there and what keeps the app's window out. It names
//! the desktop; it never stands for a protection being on.

/// The desktops the app words differently (Settings → Security on Linux).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxDesktop {
    /// One the app doesn't know.
    Other = 0,
    /// GNOME (Mutter): optional Shell screenshot extension, no recording exclusion.
    Gnome = 1,
    /// KDE Plasma (KWin): the same, and its "Hide from Screen Capture" since Plasma 6.6.
    Kde = 2,
    /// niri: its `block-out-from` rules (apps/desktop/linux/capture.kdl).
    Niri = 3,
    /// Hyprland: its `no_screen_share` rules.
    Hyprland = 4,
    /// A wlroots compositor (Sway, river, Wayfire, labwc): any program may capture.
    Wlroots = 5,
    /// An X11 session: any program may capture the screen and read the keyboard.
    X11 = 6,
}

/// This session's desktop.
pub fn current() -> LinuxDesktop {
    detect(|name| std::env::var(name).ok())
}

/// The desktop that the session variables `var` returns describe.
pub fn detect(var: impl Fn(&str) -> Option<String>) -> LinuxDesktop {
    let set = |name: &str| var(name).is_some_and(|value| !value.is_empty());
    if !set("WAYLAND_DISPLAY") && !set("WAYLAND_SOCKET") {
        return LinuxDesktop::X11;
    }
    let current = var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is = |name: &str| current.split(':').any(|desktop| desktop == name);
    if set("NIRI_SOCKET") || is("niri") {
        LinuxDesktop::Niri
    } else if set("HYPRLAND_INSTANCE_SIGNATURE") || is("hyprland") {
        LinuxDesktop::Hyprland
    } else if is("gnome") {
        LinuxDesktop::Gnome
    } else if is("kde") {
        LinuxDesktop::Kde
    } else if set("SWAYSOCK") || ["sway", "river", "wayfire", "labwc"].into_iter().any(is) {
        LinuxDesktop::Wlroots
    } else {
        LinuxDesktop::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(vars: &[(&str, &str)]) -> LinuxDesktop {
        detect(|name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        })
    }

    #[test]
    fn the_session_variables_name_the_desktop() {
        let wayland = ("WAYLAND_DISPLAY", "wayland-0");
        assert_eq!(with(&[]), LinuxDesktop::X11);
        assert_eq!(with(&[("XDG_CURRENT_DESKTOP", "GNOME")]), LinuxDesktop::X11);
        assert_eq!(
            with(&[wayland, ("XDG_CURRENT_DESKTOP", "ubuntu:GNOME")]),
            LinuxDesktop::Gnome
        );
        assert_eq!(
            with(&[wayland, ("XDG_CURRENT_DESKTOP", "KDE")]),
            LinuxDesktop::Kde
        );
        assert_eq!(
            with(&[wayland, ("NIRI_SOCKET", "/run/user/1000/niri.sock")]),
            LinuxDesktop::Niri
        );
        assert_eq!(
            with(&[wayland, ("XDG_CURRENT_DESKTOP", "Hyprland")]),
            LinuxDesktop::Hyprland
        );
        assert_eq!(
            with(&[wayland, ("SWAYSOCK", "/run/user/1000/sway.sock")]),
            LinuxDesktop::Wlroots
        );
        assert_eq!(
            with(&[wayland, ("XDG_CURRENT_DESKTOP", "river")]),
            LinuxDesktop::Wlroots
        );
        // A desktop the app doesn't know, or one that only shares a name's beginning.
        assert_eq!(
            with(&[wayland, ("XDG_CURRENT_DESKTOP", "COSMIC")]),
            LinuxDesktop::Other
        );
        assert_eq!(
            with(&[wayland, ("XDG_CURRENT_DESKTOP", "gnomeish")]),
            LinuxDesktop::Other
        );
        assert_eq!(with(&[wayland]), LinuxDesktop::Other);
    }
}
