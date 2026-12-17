//! Run only through tools/test-linux-mcp.sh in its disposable installation: this test binary
//! is installed as `/usr/bin/vault-desktop` and the debug `vault` command as
//! `/usr/bin/entropy`, each with its reserved group.
#![cfg(all(target_os = "linux", debug_assertions))]

use slint::{ComponentHandle, Model};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};
use vault_core::{ItemData, KdfParams, SecretKey, Vault};
use vault_desktop::{
    controller::{Controller, Runner},
    ui::{AppWindow, Screen, Secrets},
};
use vault_platform::{cli_link, local_socket, mcp_link, secret_store};

const MASTER: &str = "disposable test passphrase";
const PASSWORD: &str = "test-only-cli-password";
/// The secret field of the question's master password check.
const REPROMPT: i32 = 11;

fn type_master(app: &AppWindow, field: i32) {
    for ch in MASTER.chars() {
        app.global::<Secrets>()
            .invoke_insert(field, ch.to_string().into());
    }
}

/// Runs `work` on the UI thread and waits for its answer.
fn on_ui<T: Send + 'static>(
    ui: &slint::Weak<AppWindow>,
    work: impl FnOnce(&AppWindow) -> T + Send + 'static,
) -> T {
    let (tx, rx) = mpsc::channel();
    ui.upgrade_in_event_loop(move |app| {
        let _ = tx.send(work(&app));
    })
    .unwrap();
    rx.recv_timeout(Duration::from_secs(10)).unwrap()
}

/// The installed command reading `reference`, while `decide` answers the question the
/// desktop shows (`None`: no question is expected).
fn read(ui: &slint::Weak<AppWindow>, reference: &str, decide: Option<i32>) -> Output {
    let child = Command::new(cli_link_program())
        .args(["read", "-n", reference])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(choice) = decide {
        let started = Instant::now();
        while !on_ui(ui, |app| app.get_cli_asking()) {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the desktop never asked"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        on_ui(ui, move |app| {
            assert_eq!(app.get_cli_lines().row_count(), 1);
            assert!(!app.get_cli_hello(), "Linux has no Windows Hello");
            if choice == 1 {
                // Allowing asks for the master password again, every time.
                app.invoke_cli_decide(1);
                assert!(app.get_cli_asking(), "not before the master password");
                type_master(app, REPROMPT);
            }
            app.invoke_cli_decide(choice);
            assert!(!app.get_cli_asking());
        });
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains(MASTER),
        "the master password never shows"
    );
    output
}

fn cli_link_program() -> PathBuf {
    PathBuf::from(mcp_link::CLI)
}

#[test]
#[ignore = "requires the isolated installation in tools/test-linux-mcp.sh"]
fn installed_command_asks_the_desktop_and_each_read_is_approved() {
    mcp_link::drop_effective_group().unwrap();
    assert!(vault_platform::secure_memory::install_key_shield());
    assert_eq!(std::env::var("VAULT_TEST_MCP").as_deref(), Ok("1"));
    assert!(cli_link::available(), "the installed pair and its groups");
    assert!(!cli_link::can_ask(), "the desktop isn't the command");
    i_slint_backend_testing::init_integration_test_with_system_time();
    vault_platform::clipboard::use_test_clipboard();
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(MASTER, &key, None, KdfParams::minimum().unwrap()).unwrap();
    vault
        .add_item(&ItemData::login(
            "Deploy",
            "test-only-user",
            PASSWORD,
            "https://deploy.example",
        ))
        .unwrap();
    let file = PathBuf::from("/home/test/test.vault");
    fs::write(&file, vault.to_bytes().unwrap()).unwrap();
    secret_store::store(&vault.id_hex(), &key).unwrap();
    drop(vault);
    let app = AppWindow::new().unwrap();
    let _controller = Controller::install(&app, file, Runner::Inline, None).unwrap();
    type_master(&app, 0);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    app.set_cli_link(true);
    app.invoke_settings_changed();
    let path = local_socket::runtime_dir().unwrap().join("cli.sock");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    // The right user and marker without the command's kernel-checked role: no desktop proof.
    let mut peer = UnixStream::connect(&path).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    peer.write_all(b"C").unwrap();
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    drop(peer);

    let ui = app.as_weak();
    let worker = std::thread::spawn(move || {
        struct Quit;
        impl Drop for Quit {
            fn drop(&mut self) {
                let _ = slint::quit_event_loop();
            }
        }
        let _quit = Quit;
        let reference = "vault://Deploy/password";
        let allowed = read(&ui, reference, Some(1));
        assert!(allowed.status.success(), "{allowed:?}");
        assert_eq!(allowed.stdout, PASSWORD.as_bytes());
        // Each use asks again; a refusal gives nothing.
        let refused = read(&ui, reference, Some(0));
        assert!(!refused.status.success());
        assert!(refused.stdout.is_empty());
        let missing = read(&ui, "vault://Nothing/password", None);
        assert!(!missing.status.success());
        assert!(missing.stdout.is_empty());
        // Locked: the app answers nothing, and asks nothing.
        on_ui(&ui, |app| app.invoke_lock());
        let locked = read(&ui, reference, None);
        assert!(!locked.status.success());
        assert!(locked.stdout.is_empty());
        // Turned off: the command can't reach the app (and opens nothing without a prompt).
        on_ui(&ui, |app| {
            app.set_cli_link(false);
            app.invoke_settings_changed();
        });
        let off = read(&ui, reference, None);
        assert!(!off.status.success());
        assert!(off.stdout.is_empty());
    });
    slint::run_event_loop().unwrap();
    worker.join().unwrap();
    assert!(
        UnixStream::connect(path).is_err(),
        "disabled listener still accepts clients"
    );
}
