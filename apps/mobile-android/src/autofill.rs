//! Autofill's native methods (`java/org/passwordvault/phone/Autofill.java`): what the autofill
//! service and its activity ask of the app (`vault_mobile::autofill` decides). Every question
//! brings who asks (`Place.java`), and who that stands for is worked out here each time
//! ([`recipient`]): nothing is answered to nobody. With the app running, a question goes to the
//! controller on the UI thread and its answer comes back within two seconds; without it
//! (Android started the process for autofill alone) the vault counts as locked, and only
//! fingerprint unlock or the drop box are used.
//!
//! An app that names a website gets that site's logins only when the site lists it (Digital
//! Asset Links): [`Java_org_passwordvault_phone_Autofill_checkLinks`] asks the site once per
//! fill request, off the UI thread, and every other question reads only the answer kept
//! (`vault_mobile::asset_links::Cached`).

use std::{
    path::{Path, PathBuf},
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use jni::{
    JNIEnv,
    objects::{JByteArray, JClass, JObject, JString, JValue},
    sys::{jboolean, jbyteArray, jint, jobjectArray, jstring},
};
use vault_mobile::autofill::selection::{self, Field, Proof, Refused, Request};
use vault_mobile::{
    Controller,
    asset_links::{self, Cached, Checked, Links, NoLinks, Online},
    autofill::{self, Asker, Kept, Recipient},
};
use zeroize::Zeroizing;

use crate::shell::{CONTROLLER, bytes, string};

/// How long a question to the running app may take.
const WAIT: Duration = Duration::from_secs(2);

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Asks the running app (on its UI thread) and waits for the answer; `None` when the app isn't
/// running, its vault is locked, or it doesn't answer in time.
pub(crate) static CONTROLLER_RUNNING: AtomicBool = AtomicBool::new(false);

pub(crate) fn ask_app<T: Send + 'static>(
    ask: impl FnOnce(&Controller) -> Option<T> + Send + 'static,
) -> Option<T> {
    if !CONTROLLER_RUNNING.load(Ordering::Acquire) {
        return None;
    }
    let (answer, answered) = mpsc::channel();
    slint::invoke_from_event_loop(move || {
        let found = CONTROLLER
            .with(|current| current.borrow().upgrade())
            .and_then(|controller| ask(&controller));
        let _ = answer.send(found);
    })
    .ok()?;
    answered.recv_timeout(WAIT).ok().flatten()
}

/// A Java `String[]` of `items`, or null.
pub(crate) fn strings(env: &mut JNIEnv, items: &[&str]) -> jobjectArray {
    let made = (|| -> jni::errors::Result<jobjectArray> {
        let length = i32::try_from(items.len()).unwrap_or(i32::MAX);
        let array = env.new_object_array(length, "java/lang/String", JObject::null())?;
        for (index, item) in items.iter().enumerate() {
            let text = env.new_string(item)?;
            env.set_object_array_element(&array, i32::try_from(index).unwrap_or(0), &text)?;
            env.delete_local_ref(text)?;
        }
        Ok(array.into_raw())
    })();
    made.unwrap_or(ptr::null_mut())
}

pub(crate) fn text(env: &mut JNIEnv, value: &str) -> jstring {
    env.new_string(value)
        .map_or(ptr::null_mut(), JString::into_raw)
}

/// What a place's parts (`Place.java`) say of who asks.
fn asker(
    env: &mut JNIEnv,
    app: &JString,
    signers: &JByteArray,
    browser: jboolean,
    domain: &JString,
    scheme: &JString,
) -> Asker {
    let signers = bytes(env, signers).unwrap_or_default();
    let (digests, rest) = signers.as_chunks::<96>();
    let digests = if rest.is_empty() { digests } else { &[] };
    Asker {
        app: string(env, app).unwrap_or_default(),
        // Cut short, they are nobody's.
        signers: digests
            .iter()
            .map(|pair| *pair.first_chunk::<32>().expect("paired digests"))
            .collect(),
        signers_sha512: digests
            .iter()
            .map(|pair| *pair.last_chunk::<64>().expect("paired digests"))
            .collect(),
        browser: browser != 0,
        domain: string(env, domain),
        scheme: string(env, scheme),
    }
}

/// The answers of sites' lists of apps kept so far (never a request); none without the app's
/// folder.
fn kept_links(now: i64, ask: impl FnOnce(&dyn Links) -> Option<Recipient>) -> Option<Recipient> {
    match asset_links::folder() {
        Some(folder) => ask(&Cached {
            folder: &folder,
            now,
        }),
        None => ask(&NoLinks),
    }
}

/// Who a place's parts (`Place.java`) stand for; `None` when nothing is offered or saved there.
fn recipient(
    env: &mut JNIEnv,
    app: &JString,
    signers: &JByteArray,
    browser: jboolean,
    domain: &JString,
    scheme: &JString,
) -> Option<Recipient> {
    let asker = asker(env, app, signers, browser, domain, scheme);
    kept_links(now(), |links| Recipient::of_linked(&asker, links))
}

/// Parse the field against the actual caller again. A native app cannot
/// request an HTTPS-only document field by forging an item id.
fn fill_target(asker: &Asker, personal: Option<String>, code: bool) -> Option<(Recipient, Field)> {
    let field = if let Some(name) = personal {
        if code {
            return None;
        }
        let https_web = asker.domain.is_some() && asker.scheme.as_deref() == Some("https");
        Field::Personal(autofill::FormField::parse(&name, https_web)?)
    } else if code {
        Field::Code
    } else {
        Field::Login
    };
    let to = if matches!(field, Field::Personal(_)) {
        Recipient::of(asker)?
    } else {
        kept_links(now(), |links| Recipient::of_linked(asker, links))?
    };
    Some((to, field))
}

/// Label-only rows for the keyboard or the private, authenticated picker.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_choices<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
    secret: JByteArray<'local>,
    private: jboolean,
    personal: JString<'local>,
    code: jboolean,
    app: JString<'local>,
    signers: JByteArray<'local>,
    browser: jboolean,
    domain: JString<'local>,
    scheme: JString<'local>,
) -> jobjectArray {
    let from = asker(&mut env, &app, &signers, browser, &domain, &scheme);
    let Some((to, field)) = fill_target(&from, string(&mut env, &personal), code != 0) else {
        return strings(&mut env, &[]);
    };
    let rows = if secret.is_null() {
        ask_app(move |c| c.autofill_offers(&to, field, private != 0))
    } else {
        let Some(key) = bytes(&mut env, &secret).map(Zeroizing::new) else {
            return ptr::null_mut();
        };
        let Some(home) = string(&mut env, &home).filter(|_| private != 0) else {
            return ptr::null_mut();
        };
        field.quick_choices(Path::new(&home), &key, &to, now())
    };
    let Some(rows) = rows.map(Zeroizing::new) else {
        return ptr::null_mut();
    };
    strings(
        &mut env,
        &rows.iter().map(String::as_str).collect::<Vec<_>>(),
    )
}

/// The item lock has a distinct Keystore alias. Never use the vault unlock
/// secret as an item key, even for a previously authenticated activity.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_itemHardware<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
    id: JString<'local>,
) -> jbyteArray {
    let Some(home) = string(&mut env, &home) else {
        return ptr::null_mut();
    };
    let Some(id) = string(&mut env, &id) else {
        return ptr::null_mut();
    };
    selection::hardware(Path::new(&home), &id)
        .and_then(|sealed| env.byte_array_from_slice(&sealed).ok())
        .map_or(ptr::null_mut(), JByteArray::into_raw)
}

/// One request, checked at the time the value leaves. The first array element
/// is a status code, never part of a login or a reason copied from a secret.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_selected<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
    secret: JByteArray<'local>,
    choice: JString<'local>,
    device: JByteArray<'local>,
    typed: JByteArray<'local>,
    personal: JString<'local>,
    code: jboolean,
    website: jboolean,
    remember: jboolean,
    app: JString<'local>,
    signers: JByteArray<'local>,
    browser: jboolean,
    domain: JString<'local>,
    scheme: JString<'local>,
) -> jobjectArray {
    let from = asker(&mut env, &app, &signers, browser, &domain, &scheme);
    let Some((to, field)) = fill_target(&from, string(&mut env, &personal), code != 0) else {
        return ptr::null_mut();
    };
    let Some(choice) = string(&mut env, &choice) else {
        return ptr::null_mut();
    };
    let field = if website != 0 {
        if !matches!(field, Field::Login) || browser != 0 || (remember != 0 && !secret.is_null()) {
            return ptr::null_mut();
        }
        Field::Website {
            remember: remember != 0,
        }
    } else {
        field
    };
    let proof = if !typed.is_null() {
        let Some(text) = bytes(&mut env, &typed) else {
            return ptr::null_mut();
        };
        Proof::Typed(Zeroizing::new(text))
    } else if !device.is_null() {
        let Some(key) = bytes(&mut env, &device) else {
            return ptr::null_mut();
        };
        Proof::Device(Zeroizing::new(key))
    } else {
        Proof::Presence
    };
    let request = Request {
        to,
        field,
        choice,
        proof,
    };
    let result = if secret.is_null() {
        ask_app(move |c| Some(c.autofill_select(request))).unwrap_or(Err(Refused::Unavailable))
    } else {
        let Some(key) = bytes(&mut env, &secret).map(Zeroizing::new) else {
            return ptr::null_mut();
        };
        let Some(home) = string(&mut env, &home) else {
            return ptr::null_mut();
        };
        request.quick(Path::new(&home), &key, now())
    };
    match result {
        Ok(answer) => {
            let mut fields = vec!["ok"];
            fields.extend(answer.values.iter().map(String::as_str));
            strings(&mut env, &fields)
        }
        Err(Refused::Wait(seconds)) => strings(&mut env, &["wait", &seconds.to_string()]),
        Err(Refused::Wrong) => strings(&mut env, &["wrong"]),
        Err(Refused::Lock) => strings(&mut env, &["locked"]),
        Err(Refused::Unavailable) => ptr::null_mut(),
    }
}

/// An explicit choice made inside the authenticated Android activity.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_website<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
    secret: JByteArray<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    browser: jboolean,
    domain: JString<'local>,
    scheme: JString<'local>,
) -> jobjectArray {
    let Some(to) = recipient(&mut env, &app, &signers, browser, &domain, &scheme) else {
        return ptr::null_mut();
    };
    if browser != 0 {
        return ptr::null_mut();
    }
    let field = Field::Website { remember: false };
    let values = if secret.is_null() {
        ask_app(move |c| c.autofill_offers(&to, field, true))
    } else {
        let Some(key) = bytes(&mut env, &secret).map(Zeroizing::new) else {
            return ptr::null_mut();
        };
        let Some(home) = string(&mut env, &home) else {
            return ptr::null_mut();
        };
        field.quick_choices(Path::new(&home), &key, &to, now())
    };
    let Some(values) = values.map(Zeroizing::new) else {
        return ptr::null_mut();
    };
    strings(
        &mut env,
        &values.iter().map(String::as_str).collect::<Vec<_>>(),
    )
}

/// `Autofill.useFolder`: the app's own folder, where the answers of sites' lists are kept.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_useFolder<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
) {
    if let Some(home) = string(&mut env, &home).filter(|h| !h.is_empty()) {
        asset_links::use_folder(PathBuf::from(home));
    }
}

/// `Autofill.checkLinks`: for an app whose fields name a website, asks that site whether it
/// lists the app (once, kept a day for yes and an hour for no). Blocks: the autofill service
/// calls it on its own thread, for the request the person made by tapping a field.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_checkLinks<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    browser: jboolean,
    domain: JString<'local>,
    scheme: JString<'local>,
) -> jboolean {
    let asker = asker(&mut env, &app, &signers, browser, &domain, &scheme);
    let Some(folder) = asset_links::folder() else {
        return 0;
    };
    if Recipient::linkable(&asker).is_none() {
        return 0;
    }
    let checked = Checked {
        folder: &folder,
        now: now(),
        fetch: Online,
    };
    let linked = Recipient::of_linked(&asker, &checked)
        .is_some_and(|to| Recipient::of(&asker).as_ref() != Some(&to));
    jboolean::from(linked)
}

/// `Autofill.recipient`: the website or app the place stands for, for the prompt; null when
/// nothing is offered or saved there.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_recipient<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    browser: jboolean,
    domain: JString<'local>,
    scheme: JString<'local>,
) -> jstring {
    match recipient(&mut env, &app, &signers, browser, &domain, &scheme) {
        Some(to) => text(&mut env, to.name()),
        None => ptr::null_mut(),
    }
}

/// The locked vault's labels, scoped to this signed app or verified website.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_lockedAccounts<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    context: JObject<'local>,
    home: JString<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    browser: jboolean,
    domain: JString<'local>,
    scheme: JString<'local>,
    code: jboolean,
) -> jobjectArray {
    let Some(to) = recipient(&mut env, &app, &signers, browser, &domain, &scheme) else {
        return ptr::null_mut();
    };
    let for_running = to.clone();
    let labels = match ask_app(move |c| {
        Some((
            c.allows_cached_autofill_accounts(),
            c.autofill_locked_accounts(&for_running, code != 0),
        ))
    }) {
        Some((_, Some(labels))) => Some(labels),
        Some((true, None)) => string(&mut env, &home).and_then(|home| {
            cached_accounts(&mut env, &context, &PathBuf::from(home), &to, code != 0)
        }),
        None if !CONTROLLER_RUNNING.load(Ordering::Acquire) => {
            string(&mut env, &home).and_then(|home| {
                cached_accounts(&mut env, &context, &PathBuf::from(home), &to, code != 0)
            })
        }
        Some((false, None)) | None => None,
    };
    let Some(labels) = labels.map(Zeroizing::new) else {
        return ptr::null_mut();
    };
    strings(
        &mut env,
        &labels.iter().map(String::as_str).collect::<Vec<_>>(),
    )
}

fn cached_accounts(
    env: &mut JNIEnv,
    context: &JObject,
    home: &std::path::Path,
    to: &Recipient,
    code: bool,
) -> Option<Vec<String>> {
    let revision = autofill::account_label_revision(home, now())?;
    let id = env.new_string(revision.vault_id()).ok()?;
    let array = env
        .call_static_method(
            "org/passwordvault/phone/AutofillAccounts",
            "load",
            "(Landroid/content/Context;Ljava/lang/String;)[B",
            &[JValue::Object(context), JValue::Object(&id)],
        )
        .ok()?
        .l()
        .ok()?;
    if array.is_null() {
        return None;
    }
    let array = JByteArray::from(array);
    let data = bytes(env, &array).map(Zeroizing::new);
    let _ = env.call_static_method(
        "java/util/Arrays",
        "fill",
        "([BB)V",
        &[JValue::Object(&array), JValue::Byte(0)],
    );
    revision.matching_accounts(&data?, to, code)
}

/// An already cached icon or the bundled site mark. The service supplies a verified host.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_websiteIcon<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    host: JString<'local>,
) -> jbyteArray {
    use vault_platform::website_icons;
    let Some(host) = string(&mut env, &host) else {
        return ptr::null_mut();
    };
    let requested = host.clone();
    let cached = ask_app(move |c| c.autofill_website_icon(&requested));
    let pixels = cached
        .as_deref()
        .or_else(|| website_icons::bundled_mark(&host));
    pixels
        .and_then(|pix| env.byte_array_from_slice(pix).ok())
        .map_or(ptr::null_mut(), JByteArray::into_raw)
}

/// `Autofill.isCodeField`: whether a text field takes a one-time code
/// (`autofill::is_code_field`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_isCodeField<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    hints: JString<'local>,
    autocomplete: JString<'local>,
    names: JString<'local>,
    sign_in: jboolean,
) -> jboolean {
    let hints = string(&mut env, &hints).unwrap_or_default();
    let autocomplete = string(&mut env, &autocomplete).unwrap_or_default();
    let names = string(&mut env, &names).unwrap_or_default();
    jboolean::from(autofill::is_code_field(
        &hints,
        &autocomplete,
        &names,
        sign_in != 0,
    ))
}

/// `Autofill.lockedVault`: the vault with a fresh fingerprint unlock, while the app is locked.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_lockedVault<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
) -> jstring {
    let home = PathBuf::from(string(&mut env, &home).unwrap_or_default());
    match autofill::locked_unlock(&home, now()) {
        Some((id, _)) => text(&mut env, &id),
        None => ptr::null_mut(),
    }
}

/// `Autofill.lockedSealed`: that vault's device secret, as the secure hardware sealed it.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_lockedSealed<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
) -> jbyteArray {
    let home = PathBuf::from(string(&mut env, &home).unwrap_or_default());
    match autofill::locked_unlock(&home, now()) {
        Some((_, sealed)) => env
            .byte_array_from_slice(&sealed)
            .map_or(ptr::null_mut(), JByteArray::into_raw),
        None => ptr::null_mut(),
    }
}

/// `Autofill.suggest`: a strong password from the app's generator.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_suggest<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    match autofill::suggest() {
        Some(password) => text(&mut env, &password),
        None => ptr::null_mut(),
    }
}

/// `Autofill.sameSite`: whether a frame at `frame` inside a page at `top` are one site's
/// (`autofill::same_site`); a login is neither offered nor saved in a frame of another one.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_sameSite<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    top: JString<'local>,
    frame: JString<'local>,
) -> jboolean {
    let top = string(&mut env, &top).unwrap_or_default();
    let frame = string(&mut env, &frame).unwrap_or_default();
    jboolean::from(!top.is_empty() && !frame.is_empty() && autofill::same_site(&top, &frame))
}

// The caller must still be waiting when the UI claims the save. Once claimed, only the
// UI can decide whether to save into the vault or the drop box and report the result.
fn change_in_app<T, F>(change: F) -> Option<T>
where
    T: Send + 'static,
    F: FnOnce(&Controller) -> Option<T> + Send + 'static,
{
    let (ready, start) = mpsc::sync_channel(0);
    let (answer, answered) = mpsc::channel();
    let (send_change, receive_change) = mpsc::sync_channel::<F>(0);
    slint::invoke_from_event_loop(move || {
        if ready.send(()).is_ok()
            && let Ok(change) = receive_change.recv()
        {
            let saved = CONTROLLER
                .with(|current| current.borrow().upgrade())
                .and_then(|controller| change(&controller));
            let _ = answer.send(saved);
        }
    })
    .ok()?;
    start.recv_timeout(WAIT).ok()?;
    // Until the UI has accepted the operation, its values belong to this caller and are
    // dropped on timeout even if the event loop is stalled.
    send_change.send(change).ok()?;
    answered.recv().ok().flatten()
}

fn save_reply(
    env: &mut JNIEnv,
    kept: Kept,
    offer: Option<(u64, autofill::LinkOffer)>,
) -> jobjectArray {
    let status = if kept == Kept::AddedBeside {
        "beside"
    } else {
        "saved"
    };
    let Some((number, offer)) = offer else {
        return strings(env, &[status]);
    };
    let number = number.to_string();
    let mut items: Vec<&str> = vec![status, &number, &offer.site, &offer.package];
    for choice in &offer.choices {
        items.extend([
            choice.title.as_str(),
            choice.username.as_str(),
            choice.website.as_str(),
            if choice.same_password { "1" } else { "0" },
        ]);
    }
    strings(env, &items)
}

/// `Autofill.link`: the person's answer to offer `number` (`LinkActivity`), for the site's
/// login `choice` of the offer: 1 when the app was linked to it, 0 when nothing changed.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_link<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    number: JString<'local>,
    choice: jint,
    link: jboolean,
    take_password: jboolean,
) -> jint {
    let Some(number) = string(&mut env, &number).and_then(|n| n.parse::<u64>().ok()) else {
        return 0;
    };
    let Ok(choice) = usize::try_from(choice) else {
        return 0;
    };
    let (link, take_password) = (link != 0, take_password != 0);
    if !CONTROLLER_RUNNING.load(Ordering::Acquire) {
        return 0;
    }
    jint::from(
        change_in_app(move |c| c.autofill_link(number, choice, link, take_password)) == Some(true),
    )
}

/// `Autofill.save`: "Save to Vault?" from another app: into the open vault, or, while it is
/// locked, into its drop box for the next unlock.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Autofill_save<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
    app: JString<'local>,
    signers: JByteArray<'local>,
    browser: jboolean,
    domain: JString<'local>,
    scheme: JString<'local>,
    username: JString<'local>,
    password: JString<'local>,
) -> jobjectArray {
    let home = PathBuf::from(string(&mut env, &home).unwrap_or_default());
    let Some(from) = recipient(&mut env, &app, &signers, browser, &domain, &scheme) else {
        return ptr::null_mut();
    };
    let username = string(&mut env, &username).unwrap_or_default();
    let password = Zeroizing::new(string(&mut env, &password).unwrap_or_default());
    let keep_locked = |home: &Path, from: &Recipient, username: &str, password: &str| {
        autofill::keep_locked(home, from, username, password).then_some((Kept::Added, None))
    };
    let result = if CONTROLLER_RUNNING.load(Ordering::Acquire) {
        change_in_app(move |controller| {
            if !controller.is_unlocked() {
                return keep_locked(&home, &from, &username, &password);
            }
            let kept = controller.autofill_save(&from, &username, &password)?;
            Some((kept, controller.autofill_link_offer()))
        })
    } else {
        keep_locked(&home, &from, &username, &password)
    };
    match result {
        Some((kept, offer)) => save_reply(&mut env, kept, offer),
        None => ptr::null_mut(),
    }
}
