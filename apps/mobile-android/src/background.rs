//! The native methods of the job that runs while the app is closed
//! (`java/org/passwordvault/phone/Background.java`): what to check, and the checks themselves
//! (`vault_mobile::background` decides). They answer with numbers and a version only; the job
//! posts the notifications in the phone's language. Called on the job's own thread, never on the
//! activity's, and without the activity: nothing here touches the controller, the credential
//! store or the vault.

use std::{
    path::Path,
    ptr,
    time::{Duration, SystemTime},
};

use jni::{
    JNIEnv,
    objects::{JByteArray, JClass, JString},
    sys::{jbyte, jint, jstring},
};
use vault_mobile::background::{self, LeakRun, Wanted};
use zeroize::Zeroizing;

use crate::{
    autofill::{now, text},
    shell::{bytes, string},
};

/// `Background.wanted`: what the person turned on (1 a new version, 2 new leaks; 0 nothing,
/// and the job stops).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Background_wanted<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
) -> jint {
    let Some(home) = string(&mut env, &home) else {
        return 0;
    };
    let wanted = Wanted::read(Path::new(&home));
    jint::from(wanted.updates) | (jint::from(wanted.leaks) << 1)
}

/// `Background.checkUpdate`: the version to tell (once), or null. Asks GitHub when due, the
/// release's manifest checked as in the app. Blocks.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Background_checkUpdate<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
    installed: JString<'local>,
) -> jstring {
    let (Some(home), Some(installed)) = (string(&mut env, &home), string(&mut env, &installed))
    else {
        return ptr::null_mut();
    };
    let told = background::check_update(Path::new(&home), &installed, now(), || {
        vault_platform::updates::latest().map(|release| release.version().to_owned())
    });
    told.map_or(ptr::null_mut(), |version| text(&mut env, &version))
}

/// `Background.checkLeaks`: one run of the closed-app leak watch over a vault's file, its bytes
/// (`plain`, unsealed by the job) rewritten in place. Answers -1 to delete the file and its key,
/// 0 to keep it as it is, 1 to seal and keep the new bytes, and 1 + n when also n passwords were
/// found in new leaks since the app was last opened. Blocks: a few requests, spread out.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_passwordvault_phone_Background_checkLeaks<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
    plain: JByteArray<'local>,
) -> jint {
    let Some(home) = string(&mut env, &home) else {
        return 0;
    };
    let Some(mut data) = bytes(&mut env, &plain).map(Zeroizing::new) else {
        return -1;
    };
    let every = Wanted::read(Path::new(&home)).leak_every;
    let mut first = true;
    let run = background::check_leaks(
        &mut data,
        every,
        now(),
        vault_platform::device::uptime_seconds(),
        |prefix| {
            if !first {
                pause();
            }
            first = false;
            vault_platform::leak_check::range(prefix)
        },
    );
    match run {
        LeakRun::Delete => -1,
        LeakRun::Unchanged => 0,
        LeakRun::Changed(tell) => {
            let signed: Zeroizing<Vec<jbyte>> = Zeroizing::new(
                data.iter()
                    .map(|byte| jbyte::from_ne_bytes([*byte]))
                    .collect(),
            );
            if env.set_byte_array_region(&plain, 0, &signed).is_err() {
                let _ = env.exception_clear();
                return 0;
            }
            1 + tell.map_or(0, |n| jint::try_from(n).unwrap_or(jint::MAX - 1))
        }
    }
}

/// A wait of 0.3 to 1.5 seconds between two range requests, so they don't go out as one burst
/// (the order of the prefixes is random already).
fn pause() {
    let jitter = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |time| time.subsec_nanos() % 1_200);
    std::thread::sleep(Duration::from_millis(300 + u64::from(jitter)));
}
