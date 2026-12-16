//! Desktop app entry point.
//!
//! A `.vault` file given as the first argument (a double-click in Explorer, "Open with") is
//! the vault the app opens. `--at-sign-in` is Windows starting it at sign-in (Settings →
//! Appearance): it then waits in the notification area when the person chose so.
//! `--after-update <pid>` is the copy an update replaced starting this one (Restart): it waits
//! for that copy to end first. Started
//! again without a file while it runs, it brings the running copy's window to the front.
//! Set `VAULT_ALLOW_CAPTURE=1` to allow screenshots of the window (design reviews only).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::{path::PathBuf, time::Duration};

use slint::ComponentHandle;
use vault_desktop::{
    apply_sketches,
    controller::{Controller, Runner, TrayAction},
    ui::{AppWindow, Messages},
};
use vault_platform::{
    autostart, file_types, self_update,
    single_instance::{self, Claim},
};

fn main() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    vault_platform::mcp_link::drop_effective_group()?;
    vault_platform::process::private_new_files();
    // Before anything loads a DLL by name: System32 only, never next to the exe.
    vault_platform::process::restrict_dll_search();
    // Other programs of this user can't read, write or steer the process (release builds: a
    // debugger can't attach afterwards), and the mitigation policies that keep it working.
    #[cfg(target_os = "linux")]
    if !vault_platform::process::protect_memory() {
        anyhow::bail!("Linux process memory protection failed");
    }
    #[cfg(not(target_os = "linux"))]
    if !cfg!(debug_assertions) {
        vault_platform::process::protect_memory();
    }
    vault_platform::process::apply_mitigations();
    // The vault key and the item guard key stay encrypted between uses.
    let shield = vault_platform::secure_memory::install_key_shield();
    if cfg!(target_os = "linux") && !shield {
        anyhow::bail!("Linux could not protect the vault keys. Check the locked memory limit.");
    }
    // Started by a browser as the browser extension's native host (Chrome and Edge give the
    // extension's origin, Firefox the host's manifest and the extension's id): relay its
    // messages to the app that holds the pipe, show nothing.
    let first: Vec<String> = std::env::args_os()
        .skip(1)
        .take(2)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if vault_browser::host::is_our_extension(&first) {
        let me = std::env::current_exe()?;
        return if vault_browser::host::run(&me) {
            Ok(())
        } else {
            Err(anyhow::anyhow!("the browser link ended with an error"))
        };
    }
    // An independent process, also available on a clean machine with no vault.
    if first.first().is_some_and(|arg| arg == "--backup") {
        return vault_desktop::controller::backup::run(
            std::env::args_os().nth(2).map(PathBuf::from),
        );
    }
    // `--lock` (a shortcut, a script): the running copy locks its vault, and nothing else
    // starts, also when no copy runs.
    if std::env::args_os().skip(1).any(|arg| arg == "--lock") {
        if let Ok(app_dir) = vault_platform::paths::app_dir() {
            single_instance::ask_to_lock(&app_dir);
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if first.first().is_some_and(|arg| arg == "--search")
        && single_instance::ask_to_search(&vault_platform::paths::app_dir()?)
    {
        return Ok(());
    }
    let opened = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .filter(|path| file_types::is_vault_file(path) && path.is_file())
        .and_then(|path| std::path::absolute(path).ok());
    let at_sign_in = autostart::is_sign_in_start(std::env::args_os().skip(1));
    // Started by the copy it replaced (an update, Restart): that copy is closing; wait for it
    // to end, so this one is the running copy and not sent back to it.
    if let Some(old) = self_update::after_update(std::env::args_os().skip(1)) {
        self_update::wait_for_exit(old, vault_desktop::controller::UPDATE_HANDOVER);
    }
    // What an earlier update left next to the program (the old copy renamed aside, a download
    // that didn't finish), now that nothing runs from it.
    if let Ok(exe) = std::env::current_exe() {
        std::thread::spawn(move || self_update::clean_leftovers(&exe));
    }
    // One copy of the app: started again, it shows the running copy's window and ends. A file
    // to open, or a test vault in VAULT_FILE, still gets a window of its own.
    let alone = opened.is_none() && std::env::var_os("VAULT_FILE").is_none();
    let instance = match alone.then(vault_platform::paths::app_dir) {
        Some(Ok(app_dir)) => match single_instance::claim(&app_dir) {
            Claim::Running => return Ok(()),
            Claim::First(instance) => Some(instance),
        },
        _ => None,
    };
    let app = AppWindow::new()?;
    // Stable identity for compositor window rules and desktop launchers.
    #[cfg(target_os = "linux")]
    {
        slint::set_xdg_app_id("vault-desktop")?;
        app.global::<vault_desktop::ui::DesktopPlatform>()
            .set_x11_guard(true);
    }
    apply_sketches(&app);
    // A file opened from Explorer wins, then VAULT_FILE, then the vault used last on this
    // computer, if it is still there.
    let path = if let Some(path) = opened {
        path
    } else if std::env::var_os("VAULT_FILE").is_some() {
        vault_platform::paths::default_vault_path()?
    } else {
        match vault_platform::DeviceState::load()
            .ok()
            .and_then(|state| state.recent_vaults().into_iter().find(|p| p.exists()))
        {
            Some(path) => path,
            None => vault_platform::paths::default_vault_path()?,
        }
    };
    let controller =
        Controller::install(&app, path, Runner::Thread, Controller::desktop_verifier())?;

    if let Some(instance) = instance {
        #[cfg(target_os = "linux")]
        single_instance::on_search(&vault_platform::paths::app_dir()?, || {
            let _ = slint::invoke_from_event_loop(Controller::search_from_desktop);
        });
        instance.when_called(
            || {
                let _ = slint::invoke_from_event_loop(|| Controller::tray_action(TrayAction::Open));
            },
            || {
                let _ = slint::invoke_from_event_loop(|| Controller::tray_action(TrayAction::Lock));
            },
        );
    }

    // Windows locking the session, switching user, signing out or going to sleep locks the
    // vault (Settings → Security). The watching thread waits for the lock, up to a second and
    // a half, before Windows hears back: a suspend is given about two seconds.
    vault_platform::session_watch::watch(|event| {
        let (done, locked) = std::sync::mpsc::channel();
        let asked = slint::invoke_from_event_loop(move || {
            Controller::windows_session_ended(event);
            let _ = done.send(());
        });
        if asked.is_ok() {
            let _ = locked.recv_timeout(Duration::from_millis(1500));
        }
    });

    // .vault files show this app's icon and open in it (for this user, pointing at this
    // program), and a start at sign-in starts this copy (a moved app, a newer one downloaded).
    // A development build leaves both to the installed app, and so does a run on a test vault
    // or app folder (VAULT_FILE, VAULT_HOME) for the start at sign-in. A portable copy changes
    // nothing of Windows by itself: it registers .vault files only when asked (Settings →
    // Appearance), on that computer, and never takes over another copy's start at sign-in.
    let portable =
        vault_platform::install_mode::mode() == vault_platform::install_mode::Mode::Portable;
    if !cfg!(debug_assertions)
        && !portable
        && let Ok(exe) = std::env::current_exe()
    {
        let type_name = app.global::<Messages>().get_vault_file_type();
        let follow =
            std::env::var_os("VAULT_FILE").is_none() && std::env::var_os("VAULT_HOME").is_none();
        std::thread::spawn(move || {
            if !cfg!(target_os = "linux") {
                let _ = file_types::register_vault_files(&exe, &type_name);
            }
            if follow && let Ok(Some(before)) = autostart::follow(&exe) {
                let _ = slint::invoke_from_event_loop(move || {
                    Controller::sign_in_start_moved(&before);
                });
            }
        });
    }

    // The native window exists once the event loop runs. Leave the undecorated shadow
    // disabled because winit reserves a visible one-pixel strip above the title bar for it.
    let weak = app.as_weak();
    slint::Timer::single_shot(Duration::from_millis(120), move || {
        // Exactly "1": an empty or stray value left in the environment keeps the protection.
        if std::env::var_os("VAULT_ALLOW_CAPTURE").is_some_and(|value| value == "1") {
            return;
        }
        if let Some(app) = weak.upgrade() {
            use raw_window_handle::HasWindowHandle;
            if let Ok(handle) = app.window().window_handle().window_handle() {
                vault_platform::screen::exclude_from_capture(handle.as_raw());
            }
        }
    });

    // The icon next to the clock. Closing the window then hides it (when the setting is on)
    // and the app keeps answering the browser extension; Quit in the icon's menu ends it.
    let tray = vault_desktop::tray::install(&app);
    let in_tray = tray.is_some();
    app.global::<vault_desktop::ui::DesktopPlatform>()
        .set_tray(in_tray);
    let weak_controller = std::rc::Rc::downgrade(&controller);
    let weak_app = app.as_weak();
    app.window().on_close_requested(move || {
        let keep = weak_controller.upgrade().is_some_and(|controller| {
            controller.close_to_tray(in_tray && controller.tray_available())
        });
        if !keep {
            let _ = slint::quit_event_loop();
            return slint::CloseRequestResponse::HideWindow;
        }
        // Into the notification area: hidden once a frame without any secret is drawn
        // (close_to_tray hid them), so the frame Windows shows when it comes back has none.
        let weak_app = weak_app.clone();
        slint::Timer::single_shot(vault_desktop::controller::FRAME, move || {
            if let Some(app) = weak_app.upgrade()
                && app
                    .global::<vault_desktop::ui::DesktopPlatform>()
                    .get_tray()
            {
                let _ = app.hide();
            }
        });
        slint::CloseRequestResponse::KeepWindowShown
    });

    app.show()?;
    if at_sign_in && in_tray && controller.starts_in_tray() {
        // Start with only the tray icon visible.
        app.hide()?;
    }
    // The secure screen for the master password (drawn in the app's own monospaced font), where
    // the compositor can show one.
    #[cfg(target_os = "linux")]
    {
        vault_platform::secure_desktop::use_font(include_bytes!(
            "../ui/fonts/JetBrainsMono-Regular.ttf"
        ));
        let platform = app.global::<vault_desktop::ui::DesktopPlatform>();
        // Stay covered until the native window exists in the event loop.
        platform.set_desktop(vault_platform::linux_desktop::LinuxDesktop::X11 as i32);
    }
    slint::run_event_loop_until_quit()?;
    drop(tray);
    Ok(())
}
