//! Settings → Notifications (docs/MOBILE.md, "Notifications"): what the phone tells while the
//! app is closed, each off until turned on. A new version from GitHub, and saved passwords
//! found in new leaks (with the leak watch on, after the master password: the phone then keeps
//! part of each strong password's SHA-1 outside the vault, `vault_platform::closed_watch`). The
//! checks themselves run in Android's job (`crate::background`); here the switches start and
//! stop it, and the closed-app leak watch is written while the vault is open (`watch.rs`).
//! Shown only where the system runs such a job (`System::notifies`).

use super::Controller;

impl Controller {
    /// The group's switches and Android's answer, on screen.
    pub(super) fn publish_notifications(&self) {
        let system = self.system();
        let app = self.app();
        let (updates, leaks, every) = {
            let state = self.state.borrow();
            let prefs = &state.prefs;
            (
                prefs.notify_updates,
                prefs.leaks_notified(),
                prefs.leak_every,
            )
        };
        app.set_notify_available(system.notifies());
        app.set_notify_allowed(system.notifications_allowed());
        app.set_notify_updates(updates);
        app.set_notify_leaks(leaks);
        app.set_leak_every(i32::from(every.min(2)));
        if !leaks {
            app.set_closed_watched(-1);
        }
    }

    /// A switch that the job depends on changed: the job starts or stops, and without the
    /// leaks' notifications every closed-app leak watch goes, with its key.
    pub(super) fn background_changed(&self) {
        let (on, leaks) = {
            let state = self.state.borrow();
            let prefs = &state.prefs;
            (
                prefs.updates_notified() || prefs.leaks_notified(),
                prefs.leaks_notified(),
            )
        };
        let system = self.system();
        if system.notifies() {
            system.run_in_background(on);
            if !leaks {
                self.state.borrow_mut().pending_watches.clear();
                system.forget_closed_watches();
            }
        }
        self.publish_notifications();
    }

    /// Settings → Notifications → "A new version is out".
    pub(super) fn notify_updates_changed(&self, on: bool) {
        if !self.save_preference(|prefs| prefs.notify_updates = on) {
            self.publish_notifications();
            return;
        }
        if on {
            self.ask_notifications_if_needed();
        }
        self.background_changed();
    }

    /// Settings → Notifications → "New leaks of saved passwords", turned off: the file and its
    /// key go at once.
    pub(super) fn notify_leaks_off(&self) {
        self.save_preference(|prefs| prefs.notify_leaks = false);
        self.background_changed();
    }

    /// The same switch turned on, after a fresh settings check (`check_settings_then`):
    /// the closed-app leak watch is written now.
    pub(super) fn notify_leaks_on(&self) {
        if !self.save_preference(|prefs| prefs.notify_leaks = true) {
            return;
        }
        self.ask_notifications_if_needed();
        self.background_changed();
        self.refresh_closed_watch();
    }

    /// How often the closed-app watch goes over every password: twice a day, daily, weekly.
    pub(super) fn leak_every_changed(&self, index: i32) {
        let every = u8::try_from(index.clamp(0, 2)).unwrap_or(1);
        self.save_preference(|prefs| prefs.leak_every = every);
        self.publish_notifications();
    }

    /// Android asks the person only once a switch is on, never before.
    fn ask_notifications_if_needed(&self) {
        let system = self.system();
        if system.notifies() && !system.notifications_allowed() {
            system.ask_notifications();
        }
    }

    /// Android's answer to [`System::ask_notifications`](crate::System::ask_notifications).
    pub fn notifications_answered(&self) {
        self.publish_notifications();
    }
}
