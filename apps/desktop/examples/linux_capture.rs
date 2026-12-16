//! Exercise the real Wayland prompt with a mapped desktop window in the same
//! protected process, as in the app. Only run in the isolated Plasma test.

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use slint::ComponentHandle;
    use vault_platform::secure_desktop::{self, PromptWords};

    anyhow::ensure!(std::env::var_os("VAULT_TEST_PLASMA").is_some());
    anyhow::ensure!(vault_platform::process::protect_memory());
    anyhow::ensure!(vault_platform::secure_memory::install_key_shield());
    secure_desktop::use_font(include_bytes!("../ui/fonts/JetBrainsMono-Regular.ttf"));
    let app = vault_desktop::ui::AppWindow::new()?;
    slint::set_xdg_app_id("vault-desktop")?;
    slint::Timer::single_shot(std::time::Duration::from_millis(500), || {
        let words = PromptWords {
            title: "Master password".into(),
            lead: "Disposable capture test".into(),
            ..PromptWords::default()
        };
        let _ = secure_desktop::ask(&words);
        // The parent terminates us while the prompt is visible. Ending the
        // prompt for any reason before that invalidates the capture.
        std::process::exit(1);
    });
    app.run()?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {}
