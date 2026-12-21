//! Optional end-to-end test. A disposable Chromium profile runs the shipped
//! pairing, messaging and form modules with a synthetic vault and a local DOM.
#![cfg(all(target_os = "linux", debug_assertions))]

use slint::ComponentHandle;
use std::{
    fs,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use vault_core::{GuardCheck, ItemData, KdfParams, SecretKey, Vault};
use vault_desktop::{
    controller::{Controller, Runner},
    ui::{AppWindow, Screen, Secrets},
};
use vault_platform::{
    browser_link::{self, read_frame, write_frame},
    local_socket, secret_store,
};

struct Browser(Child);
impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "requires VAULT_TEST_BROWSER pointing to Chrome for Testing on Linux"]
fn test_browser_pairs_and_fills_a_disposable_form() {
    let browser = std::env::var_os("VAULT_TEST_BROWSER").expect("test browser");
    assert!(Path::new(&browser).is_absolute());
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("profile");
    local_socket::private_dir(&home).unwrap();
    let run = home.join("run");
    local_socket::private_dir(&run).unwrap();
    let config = home.join(".config");
    let profile = config.join("google-chrome-for-testing");
    let ext = home.join("extension");
    fs::create_dir_all(&ext).unwrap();
    // SAFETY: this integration binary has a single test. No worker exists
    // before the environment is set. All files belong to this temporary home.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_CONFIG_HOME", &config);
        std::env::set_var("XDG_RUNTIME_DIR", &run);
        std::env::set_var("VAULT_HOME", home.join("state"));
        std::env::set_var("VAULT_TEST_CREDENTIALS", home.join("credentials"));
    }
    i_slint_backend_testing::init_no_event_loop();
    vault_platform::clipboard::use_test_clipboard();
    let master = "temporary browser test passphrase";
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(master, &key, None, KdfParams::minimum().unwrap()).unwrap();
    vault
        .add_item(&ItemData::login(
            "Test",
            "demo",
            "test-only-value",
            "https://login.example",
        ))
        .unwrap();
    vault
        .set_item_guard(true, GuardCheck::Pin, Some("4821"), None)
        .unwrap();
    vault.lock_secrets();
    let file = home.join("test.vault");
    fs::write(&file, vault.to_bytes().unwrap()).unwrap();
    secret_store::store(&vault.id_hex(), &key).unwrap();
    drop(vault);
    let app = AppWindow::new().unwrap();
    let controller = Controller::install(&app, file, Runner::Inline, None).unwrap();
    let type_master = |field| {
        for ch in master.chars() {
            app.global::<Secrets>()
                .invoke_insert(field, ch.to_string().into());
        }
    };
    type_master(0);
    app.invoke_unlock();
    assert_eq!(app.get_screen(), Screen::Vault);
    app.invoke_open_settings();
    app.set_browser_extension(true);
    app.invoke_settings_changed();
    // Each setting has its own confirmation. This local fixture has no DNS.
    let confirm = |kind| {
        app.invoke_settings_changed();
        assert_eq!(app.get_settings_dialog(), kind);
        for ch in "4821".chars() {
            app.global::<Secrets>()
                .invoke_insert(20, ch.to_string().into());
        }
        app.invoke_confirm_settings(kind);
        assert_eq!(app.get_settings_dialog(), 0);
    };
    app.set_browser_always_asks(false);
    confirm(18);
    app.set_browser_check_certificates(false);
    confirm(19);
    assert!(!app.get_browser_always_asks() && !app.get_browser_check_certificates());

    let host = Path::new(env!("CARGO_BIN_EXE_vault-desktop"));
    browser_link::native::register_host(host).unwrap();
    assert!(browser_link::native::registration_intact(host));
    let listener = local_socket::listen(&run.join("vault/browser.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    // Use the files Settings actually installs, including the embedded manifest and key.
    app.invoke_add_extension(0);
    assert!(app.get_extension_steps() && !app.get_extension_steps_firefox());
    let source = std::path::PathBuf::from(app.get_extension_steps_folder().as_str());
    app.set_extension_steps(false);
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(source.join("manifest.json")).unwrap()).unwrap();
    let test_manifest = serde_json::json!({
        "manifest_version": 3, "name": "Vault local test", "version": manifest["version"],
        "key": manifest["key"], "permissions": ["nativeMessaging"],
        "background": { "service_worker": "start.js" }
    });
    fs::write(ext.join("manifest.json"), test_manifest.to_string()).unwrap();
    for file in ["link.js", "app.js", "fill.js"] {
        fs::copy(source.join(file), ext.join(file)).unwrap();
    }
    fs::write(ext.join("start.js"), r#"chrome.runtime.onInstalled.addListener(() => chrome.tabs.create({url: chrome.runtime.getURL("form.html")}));"#).unwrap();
    fs::write(ext.join("form.html"), r#"<!doctype html><form><input autocomplete="username"><input type="password" autocomplete="current-password"></form><script type="module" src="check.js"></script>"#).unwrap();
    fs::write(ext.join("check.js"), r#"
        import {ask, confirmWaiting, selectConnection, send} from './app.js';
        import {agree, startWaiting, waitingConnection} from './link.js';
        import {fillLogin} from './fill.js';
        let step = 0;
        try {
            const pairing = await agree(send, startWaiting);
            if (!pairing.code) throw Error();
            step = 1;
            const pending = await waitingConnection();
            if (pending?.code !== pairing.code) throw Error();
            const status = await confirmWaiting(pending.ref);
            if (status.type !== 'status' || status.locked || !status.vault_id) throw Error();
            const selected = await selectConnection();
            if (selected.connection !== pending.ref || selected.status.vault_id !== status.vault_id) throw Error();
            const url = 'https://login.example/';
            const id = (await ask({type:'logins',url})).items[0].id;
            step = 2;
            if ((await ask({type:'fill',url:'https://other.example/',id})).code !== 'no_match') throw Error();
            step = 3;
            // A reusable toolbar token does not grant any guarded login.
            const windowReply = await ask({type:'open_window',check:'4821'});
            if (windowReply.type !== 'window_opened') throw Error();
            const options = {window:windowReply.window};
            if ((await ask({type:'fill',url,id},options)).code !== 'item_locked') throw Error();
            if ((await ask({type:'fill',url,id,check:'0000'},options)).code !== 'wrong_check') throw Error();
            const reply = await ask({type:'fill',url,id,check:'4821'},options);
            if (reply.type !== 'fill') throw Error();
            step = 4;
            if (fillLogin(url, reply.username, reply.password) !== 'wrong_page') throw Error();
            if (fillLogin(location.origin, reply.username, reply.password) !== 'both') throw Error();
            const [user, password] = document.querySelectorAll('input');
            if (user.value !== 'demo' || password.value !== 'test-only-value') throw Error();
            user.value = password.value = '';
            if ((await ask({type:'fill',url,id},options)).code !== 'item_locked') throw Error();
            step = 5;
            await send({type:'test_lock'});
            if ((await ask({type:'fill',url,id})).code !== 'not_paired') throw Error();
            step = 6;
            await send({type:'test_unlock'});
            const reopened = await selectConnection();
            if (reopened.connection !== pending.ref || reopened.status.vault_id !== status.vault_id) throw Error();
            if ((await ask({type:'logins',url})).items[0].id !== id) throw Error();
            step = 7;
        } finally {
            await send({type:'test_result', step});
        }
    "#).unwrap();

    let mut browser = Browser(
        Command::new(browser)
            .args([
                "--headless",
                "--log-level=3",
                "--disable-component-update",
                "--disable-background-networking",
                "--disable-sync",
                "--no-first-run",
                "--no-default-browser-check",
                "--password-store=basic",
                "--host-resolver-rules=MAP * ~NOTFOUND",
            ])
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg(format!("--load-extension={}", ext.display()))
            .arg(format!("--disable-extensions-except={}", ext.display()))
            .arg("about:blank")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut paired = false;
    loop {
        assert!(Instant::now() < deadline, "browser test timed out");
        let (peer, _) = match listener.accept() {
            Ok(peer) => peer,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(browser.0.try_wait().unwrap().is_none(), "browser ended");
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            Err(err) => panic!("{err}"),
        };
        assert_eq!(local_socket::peer_uid(&peer).unwrap(), local_socket::uid());
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let packet = read_frame(&peer).unwrap().unwrap();
        let meta: serde_json::Value = serde_json::from_slice(&packet).unwrap();
        if meta["type"] == "test_result" {
            assert_eq!(meta["step"], 7);
            assert!(paired);
            break;
        }
        if meta["type"] == "test_lock" {
            app.invoke_lock();
            assert_eq!(app.get_screen(), Screen::Unlock);
            write_frame(&peer, br#"{"type":"status","locked":true}"#).unwrap();
            continue;
        }
        if meta["type"] == "test_unlock" {
            assert_eq!(app.get_screen(), Screen::Unlock);
            type_master(0);
            app.invoke_unlock();
            assert_eq!(app.get_screen(), Screen::Vault);
            write_frame(&peer, br#"{"type":"status","locked":false}"#).unwrap();
            continue;
        }
        let answer = controller.browser_request(&packet);
        if meta["type"] == "pair_key" {
            assert!(!app.get_pairing_code().is_empty());
            type_master(14);
            app.invoke_pairing_decided(true);
            assert!(app.get_browser_paired());
            paired = true;
        }
        write_frame(&peer, &answer).unwrap();
    }
}
