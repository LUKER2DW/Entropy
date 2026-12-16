//! Run only through tools/test-linux-mcp.sh in its disposable installation.
#![cfg(all(target_os = "linux", debug_assertions))]

use serde_json::{Value, json};
use slint::ComponentHandle;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};
use vault_core::{ItemData, KdfParams, SecretKey, Vault};
use vault_desktop::{
    controller::{Controller, Runner},
    ui::{AppWindow, Screen, Secrets},
};
use vault_platform::{local_socket, mcp_link, secret_store};

const MASTER: &str = "disposable test passphrase";
const LOGIN: &str = "test-only-login";
const PASSWORD: &str = "test-only-password";

fn type_master(app: &AppWindow, field: i32) {
    for ch in MASTER.chars() {
        app.global::<Secrets>()
            .invoke_insert(field, ch.to_string().into());
    }
}

#[test]
#[ignore = "requires the isolated installation in tools/test-linux-mcp.sh"]
fn installed_mcp_needs_approval_and_loses_access_on_lock_and_disconnect() {
    mcp_link::drop_effective_group().unwrap();
    assert!(vault_platform::secure_memory::install_key_shield());
    assert_eq!(std::env::var("VAULT_TEST_MCP").as_deref(), Ok("1"));
    assert!(mcp_link::available());
    i_slint_backend_testing::init_integration_test_with_system_time();
    vault_platform::clipboard::use_test_clipboard();
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(MASTER, &key, None, KdfParams::minimum().unwrap()).unwrap();
    vault
        .add_item(&ItemData::login(
            "Test",
            LOGIN,
            PASSWORD,
            "https://login.example",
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
    assert!(!app.get_ai_agents());
    app.invoke_ai_setting_toggled(true);
    type_master(&app, 23);
    app.invoke_ai_enable_decided(true);
    assert!(app.get_ai_agents());
    let path = local_socket::runtime_dir().unwrap().join("mcp.sock");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    // Correct user, correct marker, wrong role. No desktop proof or offer.
    let mut peer = UnixStream::connect(&path).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    peer.write_all(b"M").unwrap();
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
        let mut child = Command::new("/usr/bin/vault-mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut call = |name: &str, arguments: Value| {
            let message = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":name,"arguments":arguments}});
            writeln!(input, "{message}").unwrap();
            let mut line = String::new();
            output.read_line(&mut line).unwrap();
            for secret in [MASTER, LOGIN, PASSWORD] {
                assert!(!line.contains(secret));
            }
            let reply: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(reply["id"], 1);
            reply["result"].clone()
        };
        let connect = call("vault_connect", json!({"name":"Test agent"}));
        assert_eq!(connect["isError"], false);
        let code = connect["content"][0]["text"]
            .as_str()
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .strip_prefix("Connection code: ")
            .unwrap()
            .to_owned();
        let site = json!({"site":"login.example"});
        assert_eq!(
            call("vault_status", json!({}))["structuredContent"]["approved"],
            false
        );
        assert_eq!(
            call("vault_has_login", site.clone())["structuredContent"]["type"],
            "denied"
        );
        ui.upgrade_in_event_loop(move |app| {
            assert!(!code.is_empty());
            assert_eq!(app.get_ai_connect_code(), code.as_str());
            assert_eq!(app.get_ai_connect_name(), "Test agent");
            type_master(&app, 23);
            app.invoke_ai_connect_decided(true);
            assert_eq!(app.get_ai_connected(), "Test agent");
        })
        .unwrap();
        assert_eq!(
            call("vault_status", json!({}))["structuredContent"]["approved"],
            true
        );
        let result = call("vault_has_login", site.clone());
        assert_eq!(
            result["structuredContent"],
            json!({"type":"has_login","found":true,"count":1})
        );
        ui.upgrade_in_event_loop(|app| app.invoke_lock()).unwrap();
        assert_eq!(
            call("vault_has_login", site)["structuredContent"]["type"],
            "locked"
        );
        ui.upgrade_in_event_loop(|app| app.invoke_ai_disconnect())
            .unwrap();
        assert_eq!(call("vault_status", json!({}))["isError"], true);
        assert_eq!(call("vault_connect", json!({}))["isError"], true);
        drop(input);
        assert!(child.wait().unwrap().success());
    });
    slint::run_event_loop().unwrap();
    worker.join().unwrap();
    app.invoke_ai_setting_toggled(false);
    assert!(!app.get_ai_agents());
    assert!(
        UnixStream::connect(path).is_err(),
        "disabled listener still accepts clients"
    );
}
