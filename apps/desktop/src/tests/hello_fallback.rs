//! Windows Hello that can't open the item lock is never a dead end (`item_hello_failed` in
//! controller/protection.rs): failed, or with its key gone, the item lock's PIN can be typed in
//! its place, for a look that waits and on the item's page. A key gone for good turns Windows
//! Hello off for the item lock on this computer, so it isn't offered again. Closed by the
//! person, it was a no: nothing is asked in its place.

use std::sync::{Arc, atomic::Ordering};

use vault_core::{GuardCheck, ItemData, ItemKind, KdfParams, SecretKey, Vault};
use vault_platform::{
    quick_unlock::{self, DeviceVerifier},
    secret_store,
};

use super::{FakeHello, ForgetOnDrop, PASSWORD, app_home, type_into};
use crate::{
    apply_sketches,
    controller::{Controller, Runner},
    ui::{AppWindow, Screen},
};

const MASTER: i32 = 0;
const REPROMPT: i32 = 11;
const PIN: &str = "246813";
const SECRET: &str = "test mail password";

#[test]
fn windows_hello_that_fails_leaves_the_pin_to_type() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = tempfile::tempdir().unwrap();
    let _turn = app_home(&dir.path().join("home"));
    let key = SecretKey::generate().unwrap();
    let path = dir.path().join("hello-fallback.vault");
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let mut login = ItemData::new(ItemKind::Login, "Mail");
    login.username = "test.user".into();
    login.password = SECRET.into();
    vault.add_item(&login).unwrap();
    vault
        .set_item_guard(true, GuardCheck::Pin, Some(PIN), None)
        .unwrap();
    let id = vault.id_hex();
    // Windows Hello set up for the item lock on this computer, as Settings leaves it.
    let hello = Arc::new(FakeHello::default());
    let device = hello.secret(&quick_unlock::item_lock_key_id(&id)).unwrap();
    quick_unlock::item_lock_enroll(&vault, &device).unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let _cleanup = ForgetOnDrop(id.clone());
    secret_store::store(&id, &key).unwrap();

    let app = AppWindow::new().unwrap();
    apply_sketches(&app);
    let _controller = Controller::install(
        &app,
        path,
        Runner::Inline,
        Some(hello.clone() as Arc<dyn DeviceVerifier>),
    )
    .unwrap();
    crate::i18n::apply("en");
    type_into(&app, MASTER, PASSWORD);
    app.invoke_unlock();
    assert_eq!(
        app.get_screen(),
        Screen::Vault,
        "{}",
        app.get_error_detail()
    );
    app.invoke_select_category(0);
    app.invoke_select(0);
    assert!(app.get_detail_locked());
    assert!(app.get_guard_hello_on(), "Windows Hello is the way in");
    assert!(!app.get_guard_typed());

    // Closed at its prompt: a no. Nothing opens, nothing is asked or said.
    hello.cancel.store(true, Ordering::SeqCst);
    app.invoke_reveal();
    assert!(!app.get_secret_prompt());
    assert!(!app.get_guard_typed());
    assert!(!app.get_secrets_open());
    assert_eq!(app.get_error_code(), 0);
    assert_eq!(app.get_revealed_password(), "");
    hello.cancel.store(false, Ordering::SeqCst);

    // Failed this time (its chip locked for now): said, and the PIN typed opens the look that
    // waited. Windows Hello stays on: it may answer next time.
    hello.fail.store(true, Ordering::SeqCst);
    app.invoke_reveal();
    assert!(app.get_secret_prompt());
    assert_eq!(app.get_error_code(), 265);
    assert!(app.get_error_detail().contains("security chip"));
    assert!(app.get_guard_hello_on());
    type_into(&app, REPROMPT, PIN);
    app.invoke_secret_prompt_answer(true);
    assert!(!app.get_secret_prompt());
    assert_eq!(app.get_revealed_password(), SECRET);
    assert!(!app.get_guard_typed(), "Windows Hello first again");
    hello.fail.store(false, Ordering::SeqCst);
    app.invoke_conceal();
    app.invoke_lock_secrets();
    assert!(app.get_detail_locked());

    // Its key gone (Windows Hello reset on the computer): said, Windows Hello turned off for
    // the item lock here, and the PIN typed on the item's page opens it.
    hello.gone.store(true, Ordering::SeqCst);
    app.invoke_unlock_item_hello();
    assert_eq!(app.get_error_code(), 39);
    assert!(!app.get_guard_hello_on());
    assert!(app.get_guard_typed());
    assert!(!quick_unlock::item_lock_enrolled(&id));
    type_into(&app, REPROMPT, PIN);
    app.invoke_unlock_item();
    assert!(app.get_secrets_open(), "{}", app.get_error_code());
    assert!(!app.get_detail_locked());
    // From now on the PIN is asked first, with no Windows Hello to try.
    app.invoke_lock_secrets();
    let prompts = hello.prompts.load(Ordering::SeqCst);
    app.invoke_reveal();
    assert!(app.get_secret_prompt());
    assert_eq!(hello.prompts.load(Ordering::SeqCst), prompts);
}
