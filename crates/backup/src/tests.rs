use super::*;
use vault_core::{KdfParams, SecretKey, Unlock, Vault};

#[test]
fn application_inventory_only_records_display_names() {
    let dir = tempfile::tempdir().unwrap();
    let mut names = std::collections::BTreeMap::new();
    if cfg!(windows) {
        fs::write(dir.path().join("Sample.lnk"), b"ignored path and arguments").unwrap();
        fs::write(dir.path().join("sample.exe"), b"not a shortcut").unwrap();
    } else {
        fs::write(
            dir.path().join("sample.desktop"),
            b"[Desktop Entry]\nName=Sample\nExec=never\n[Desktop Action]\nName=ignored",
        )
        .unwrap();
        fs::write(
            dir.path().join("hidden.desktop"),
            b"[Desktop Entry]\nHidden=true\nName=Hidden",
        )
        .unwrap();
    }
    catalog::launchers(vec![dir.path().to_owned()], &mut names);
    assert_eq!(names.into_values().collect::<Vec<_>>(), ["Sample"]);
}

#[test]
fn review_is_read_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    fs::create_dir(&dir).unwrap();
    let name = dir.join("sample.txt");
    fs::write(&name, b"demo").unwrap();
    let data = vec![Source::file(Category::Documents, dir.clone())];
    assert_eq!(
        Backup::review(data.clone(), dir.join("copy.rewind")).unwrap_err(),
        Error::Recursive
    );
    assert!(Backup::review(data.clone(), name.clone()).is_err());
    let dest = tmp.path().join("copy.rewind");
    let job = Backup::review(data.clone(), dest.clone()).unwrap();
    assert!(!dest.exists());
    assert_eq!(job.groups()[0].bytes, 4);
    let engine = Engine::beside(&tmp.path().join("absent"));
    assert!(engine.is_none());
    fs::write(&dest, b"keep").unwrap();
    assert!(Backup::review(data, dest.clone()).is_err());
    assert_eq!(fs::read(dest).unwrap(), b"keep");
}

#[test]
fn refuses_untrusted_engine_and_bad_vault() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join(engine::PROGRAM), b"not an engine").unwrap();
    assert_eq!(
        Engine::beside(&tmp.path().join("app")).unwrap().verify(),
        Err(Error::Engine)
    );
    let file = tmp.path().join("demo.vault");
    fs::write(&file, b"not a vault").unwrap();
    assert!(
        Backup::review(
            vec![Source::file(Category::Vault, file)],
            tmp.path().join("demo.rewind")
        )
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn links_never_enter_the_copy_or_queue() {
    let tmp = tempfile::tempdir().unwrap();
    installers::prepare(tmp.path()).unwrap();
    std::os::unix::fs::symlink("/dev/null", tmp.path().join("Linux/test.deb")).unwrap();
    assert_eq!(installers::scan(tmp.path()).unwrap_err(), Error::Link);
    // In a backup, a link is never followed: it stays out, and the rest goes in.
    fs::write(tmp.path().join("Linux/notes.txt"), b"x").unwrap();
    let found = catalog::scan(tmp.path()).unwrap();
    assert_eq!((found.files, found.left_out), (1, 1));
}

/// Restores `selected` parts into a new folder under `parent` (none back to their places).
fn restore_into(
    opened: &Opened,
    engine: &Engine,
    selected: &[usize],
    parent: &std::path::Path,
) -> std::path::PathBuf {
    let plan = RestorePlan {
        selected: selected.to_vec(),
        folder: Some(parent.to_owned()),
        ..Default::default()
    };
    opened
        .restore(engine, &plan, &|_| true)
        .unwrap()
        .folder
        .unwrap()
}

/// The pinned engine prepared beside this build (`tools/prepare-backup.py target/debug`).
fn test_engine() -> Engine {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("target")
        .join(if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        });
    Engine::beside(&directory.join("app"))
        .expect("run tools/prepare-backup.py for this build first")
}

/// Every file under `root`, by its path below it, with its bytes.
fn tree(root: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    walkdir::WalkDir::new(root)
        .into_iter()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().is_file())
        .map(|e| {
            let name = e
                .path()
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            (name, fs::read(e.path()).unwrap())
        })
        .collect()
}

/// What a real desktop holds: hidden and system files, a read-only one, an empty one, empty
/// folders, accents and symbols, and a path past Windows' old 260-character limit. Each comes
/// back byte for byte.
#[test]
#[ignore = "requires the pinned engine prepared beside the test build"]
fn awkward_files_round_trip() {
    let engine = test_engine();
    let tmp = tempfile::tempdir().unwrap();
    let desk = tmp.path().join("Desktop");
    let deep = desk
        .join("nested")
        .join("x".repeat(90))
        .join("y".repeat(90));
    fs::create_dir_all(&deep).unwrap();
    fs::create_dir(desk.join("empty")).unwrap();
    fs::write(desk.join("desktop.ini"), b"[.ShellClassInfo]\r\n").unwrap();
    fs::write(
        desk.join("Atalho de teste.lnk"),
        b"L\0\0\0 test shortcut bytes",
    )
    .unwrap();
    fs::write(desk.join("vazio.txt"), b"").unwrap();
    fs::write(desk.join("nested").join("ação ✓ #1.txt"), "olá".as_bytes()).unwrap();
    fs::write(deep.join(format!("{}.txt", "z".repeat(90))), b"long path").unwrap();
    let read_only = desk.join("somente-leitura.txt");
    fs::write(&read_only, b"read only").unwrap();
    let mut perms = fs::metadata(&read_only).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&read_only, perms).unwrap();
    #[cfg(windows)]
    assert!(
        std::process::Command::new("attrib")
            .args(["+h", "+s"])
            .arg(desk.join("desktop.ini"))
            .status()
            .unwrap()
            .success()
    );
    let before = tree(&desk);
    assert_eq!(before.len(), 6);
    let dest = tmp.path().join("awkward.rewind");
    let plan = Backup::review(
        vec![Source::file(Category::Desktop, desk.clone())],
        dest.clone(),
    )
    .unwrap();
    const TEST_ONLY: &str = "Synthetic awkward 581# files Example Lantern";
    plan.save(&engine, TEST_ONLY, &|_| true).unwrap();
    let opened = Opened::read(&engine, &dest, Zeroizing::new(TEST_ONLY.into())).unwrap();
    let out = tmp.path().join("out");
    fs::create_dir(&out).unwrap();
    let folder = restore_into(&opened, &engine, &[0], &out);
    assert_eq!(tree(&folder.join("01-Desktop").join("Desktop")), before);
}

#[test]
#[ignore = "requires the pinned engine prepared beside the test build"]
fn encrypted_portable_round_trip() {
    let engine = test_engine();
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("copy.rewind");
    let file = tmp.path().join("example.vault");
    let sk = SecretKey::generate().unwrap();
    let mut vault = Vault::create("test", &sk, None, KdfParams::minimum().unwrap()).unwrap();
    let bytes = vault.to_bytes().unwrap();
    fs::write(&file, &bytes).unwrap();
    let ssh = tmp.path().join(".ssh");
    fs::create_dir(&ssh).unwrap();
    fs::write(ssh.join("fictitious-key"), b"dummy key contents").unwrap();
    let plan = Backup::review(
        vec![
            Source::file(Category::Vault, file),
            Source::file(Category::Ssh, ssh),
        ],
        dest.clone(),
    )
    .unwrap();
    let pass = vault_core::generator::generate_password(&Default::default()).unwrap();
    plan.save(&engine, &pass, &|_| true).unwrap();
    let raw = fs::read(&dest).unwrap();
    assert!(!raw.windows(14).any(|w| w == b"fictitious-key"));
    assert_eq!(
        Opened::read(&engine, &dest, Zeroizing::new("wrong".into())).unwrap_err(),
        Error::Corrupt
    );
    let opened = Opened::read(&engine, &dest, pass.clone()).unwrap();
    assert_eq!(opened.groups().len(), 2);
    let first = restore_into(&opened, &engine, &[0], tmp.path());
    assert!(!first.join("02-Ssh").exists());
    let restored = fs::read(first.join("01-Vault/example.vault")).unwrap();
    assert_eq!(restored, bytes);
    Vault::open(
        &restored,
        Unlock::Password {
            password: "test",
            secret_key: &sk,
        },
    )
    .unwrap();
    let second = restore_into(&opened, &engine, &[1], tmp.path());
    let key = second.join("02-Ssh/.ssh/fictitious-key");
    assert_eq!(fs::read(&key).unwrap(), b"dummy key contents");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Optional CI exchange directory. Only synthetic data and an obvious test
    // password are used here. The receiving OS has its own fresh destination.
    if let Some(exchange) = std::env::var_os("VAULT_TEST_BACKUP_EXCHANGE") {
        let exchange = std::path::PathBuf::from(exchange);
        const TEST_ONLY: &str = "Synthetic xPlat 427# desk example Velvet Quartz";
        let there = exchange.join(if cfg!(windows) {
            "linux.rewind"
        } else {
            "windows.rewind"
        });
        let here = exchange.join(if cfg!(windows) {
            "windows.rewind"
        } else {
            "linux.rewind"
        });
        if there.is_file() {
            let foreign = Opened::read(&engine, &there, Zeroizing::new(TEST_ONLY.into())).unwrap();
            assert_ne!(foreign.system(), std::env::consts::OS);
            let folder = restore_into(&foreign, &engine, &[0, 1], tmp.path());
            assert_eq!(
                fs::read(folder.join("01-Custom/olá.txt")).unwrap(),
                b"test data"
            );
            assert_eq!(
                fs::read(folder.join("applications.txt")).unwrap(),
                b"Demo App\n"
            );
            println!("Cross-platform restore passed.");
        }
        if !here.is_file() {
            let sample = tmp.path().join("olá.txt");
            fs::write(&sample, b"test data").unwrap();
            let mut outgoing =
                Backup::review(vec![Source::file(Category::Custom, sample)], here).unwrap();
            outgoing.add_test_inventory();
            outgoing.save(&engine, TEST_ONLY, &|_| true).unwrap();
        }
    }
    let mut corrupt = raw;
    corrupt[555] ^= 1;
    fs::write(&dest, corrupt).unwrap();
    assert!(Opened::read(&engine, &dest, pass).is_err());
}

/// Files a backup meets on a real computer: one that can't be read (no permission) stays
/// out and is named, one whose Windows rights are a system file's comes back with the
/// folder's own, a junction is never followed, and an emptied folder is simply left out.
#[cfg(windows)]
#[test]
#[ignore = "requires the pinned engine prepared beside the test build"]
fn unreadable_restricted_and_linked_files() {
    let engine = test_engine();
    let tmp = tempfile::tempdir().unwrap();
    let docs = tmp.path().join("Docs");
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::create_dir_all(&docs).unwrap();
    fs::write(elsewhere.join("outside.txt"), b"never in the backup").unwrap();
    fs::write(docs.join("plain.txt"), b"plain").unwrap();
    fs::write(docs.join("restricted.jpg"), b"like a system wallpaper").unwrap();
    fs::write(docs.join("denied.txt"), b"no permission").unwrap();
    let icacls = |args: &[&std::ffi::OsStr]| {
        assert!(
            std::process::Command::new(r"C:\Windows\System32\icacls.exe")
                .args(args)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        );
    };
    // Read-only rights, set apart from the folder's (as C:\Windows\Web's files have).
    icacls(&[
        docs.join("restricted.jpg").as_os_str(),
        "/inheritance:r".as_ref(),
        "/grant:r".as_ref(),
        "*S-1-5-32-545:(R)".as_ref(),
        "/grant:r".as_ref(),
        "*S-1-5-18:(F)".as_ref(),
    ]);
    let user = std::env::var("USERNAME").unwrap();
    icacls(&[
        docs.join("denied.txt").as_os_str(),
        "/deny".as_ref(),
        format!("{user}:(R)").as_ref(),
    ]);
    assert!(
        std::process::Command::new(r"C:\Windows\System32\cmd.exe")
            .args(["/c", "mklink", "/J"])
            .arg(docs.join("My Link"))
            .arg(&elsewhere)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let empty = tmp.path().join("Empty");
    fs::create_dir(&empty).unwrap();

    let dest = tmp.path().join("real.rewind");
    let plan = Backup::review(
        vec![
            Source::file(Category::Documents, docs.clone()),
            Source::file(Category::Custom, empty),
        ],
        dest.clone(),
    )
    .unwrap();
    assert_eq!(plan.groups().len(), 1, "the empty folder is left out");
    assert_eq!(plan.left_out(), 1, "the junction");
    const TEST_ONLY: &str = "Synthetic restricted 913# files Example Harbor";
    let saved = plan.save(&engine, TEST_ONLY, &|_| true).unwrap();
    assert_eq!(saved.unread, 1);
    assert!(
        saved.unread_names[0].ends_with("denied.txt"),
        "{:?}",
        saved.unread_names
    );

    let opened = Opened::read(&engine, &dest, Zeroizing::new(TEST_ONLY.into())).unwrap();
    assert_eq!(
        (opened.groups()[0].files, opened.groups()[0].unread),
        (2, 1)
    );
    let out = tmp.path().join("out");
    fs::create_dir(&out).unwrap();
    let folder = restore_into(&opened, &engine, &[0], &out);
    let back = folder.join("01-Documents").join("Docs");
    assert_eq!(fs::read(back.join("plain.txt")).unwrap(), b"plain");
    assert_eq!(
        fs::read(back.join("restricted.jpg")).unwrap(),
        b"like a system wallpaper"
    );
    assert!(!back.join("denied.txt").exists());
    assert!(!back.join("My Link").exists());
    // The restored file takes the folder's rights: the person can change and remove it.
    fs::write(back.join("restricted.jpg"), b"changed").unwrap();
    fs::remove_file(back.join("restricted.jpg")).unwrap();
}

/// Known parts go back to their places on this computer (here, stand-in folders), next to
/// what is there and never over it; the rest goes into the chosen folder.
#[test]
#[ignore = "requires the pinned engine prepared beside the test build"]
fn known_parts_go_back_to_their_places() {
    let engine = test_engine();
    let tmp = tempfile::tempdir().unwrap();
    let old = tmp.path().join("old");
    let docs = old.join("Documents");
    fs::create_dir_all(docs.join("Projects")).unwrap();
    fs::write(docs.join("letter.txt"), b"from the backup").unwrap();
    fs::write(docs.join("Projects").join("plan.md"), b"plan").unwrap();
    let ssh = old.join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    fs::write(ssh.join("config"), b"Host example").unwrap();
    let mine = old.join("notes.txt");
    fs::write(&mine, b"added by hand").unwrap();
    let dest = tmp.path().join("places.rewind");
    let plan = Backup::review(
        vec![
            Source::file(Category::Documents, docs),
            Source::file(Category::Ssh, ssh),
            Source::file(Category::Custom, mine),
        ],
        dest.clone(),
    )
    .unwrap();
    const TEST_ONLY: &str = "Synthetic places 274# restore Example Meadow";
    plan.save(&engine, TEST_ONLY, &|_| true).unwrap();
    let opened = Opened::read(&engine, &dest, Zeroizing::new(TEST_ONLY.into())).unwrap();

    // A new computer, where the person already wrote a letter of the same name.
    let home = tmp.path().join("new");
    let documents = home.join("Documentos");
    fs::create_dir_all(&documents).unwrap();
    fs::write(documents.join("letter.txt"), b"newer, mine").unwrap();
    let places = Places {
        home: Some(home.clone()),
        documents: Some(documents.clone()),
        ..Default::default()
    };
    assert_eq!(opened.origin(0, &places), Some(documents.clone()));
    assert_eq!(opened.origin(1, &places), Some(home.join(".ssh")));
    assert_eq!(opened.origin(2, &places), None);
    let rest = tmp.path().join("rest");
    fs::create_dir(&rest).unwrap();
    let done = opened
        .restore(
            &engine,
            &RestorePlan {
                selected: vec![0, 1, 2],
                origins: true,
                places,
                folder: Some(rest.clone()),
            },
            &|_| true,
        )
        .unwrap();
    assert_eq!((done.written, done.kept), (3, 1));
    assert_eq!(
        fs::read(documents.join("letter.txt")).unwrap(),
        b"newer, mine"
    );
    assert_eq!(
        fs::read(documents.join("Projects/plan.md")).unwrap(),
        b"plan"
    );
    assert_eq!(fs::read(home.join(".ssh/config")).unwrap(), b"Host example");
    let folder = done.folder.unwrap();
    assert!(folder.starts_with(&rest));
    assert_eq!(
        fs::read(folder.join("03-Custom/notes.txt")).unwrap(),
        b"added by hand"
    );
    // Everything known goes back: no folder is made, none is needed.
    let again = opened
        .restore(
            &engine,
            &RestorePlan {
                selected: vec![0],
                origins: true,
                places: Places {
                    documents: Some(documents.clone()),
                    ..Default::default()
                },
                folder: None,
            },
            &|_| true,
        )
        .unwrap();
    assert_eq!((again.written, again.kept, again.folder), (0, 2, None));
}

/// A small backup of one folder, for the tests below: (its file, the opened backup).
fn one_folder_backup(
    engine: &Engine,
    tmp: &std::path::Path,
    category: Category,
) -> (std::path::PathBuf, Opened) {
    let src = tmp.join("Source");
    fs::create_dir_all(src.join("inner")).unwrap();
    fs::write(src.join("a.txt"), b"first").unwrap();
    fs::write(src.join("inner").join("b.txt"), b"second").unwrap();
    let dest = tmp.join("small.rewind");
    Backup::review(vec![Source::file(category, src)], dest.clone())
        .unwrap()
        .save(engine, TEST_PASSWORD, &|_| true)
        .unwrap();
    let opened = Opened::read(engine, &dest, Zeroizing::new(TEST_PASSWORD.into())).unwrap();
    (dest, opened)
}
const TEST_PASSWORD: &str = "Synthetic robust 640# checks Example Orchard";

/// Stopped at any step, a backup leaves no file where it was going, and a restore leaves
/// no folder behind.
#[test]
#[ignore = "requires the pinned engine prepared beside the test build"]
fn stopping_midway_leaves_nothing_behind() {
    let engine = test_engine();
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("Source");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.txt"), b"data").unwrap();
    let second = tmp.path().join("Second");
    fs::create_dir_all(&second).unwrap();
    fs::write(second.join("b.txt"), b"more").unwrap();
    let out = tmp.path().join("drive");
    fs::create_dir(&out).unwrap();
    for stop_at in 0..4 {
        let dest = out.join(format!("stopped-{stop_at}.rewind"));
        let plan = Backup::review(
            vec![
                Source::file(Category::Documents, src.clone()),
                Source::file(Category::Custom, second.clone()),
            ],
            dest.clone(),
        )
        .unwrap();
        assert_eq!(
            plan.save(&engine, TEST_PASSWORD, &|n| n < stop_at)
                .unwrap_err(),
            Error::Cancelled
        );
        assert!(!dest.exists());
    }
    assert_eq!(
        fs::read_dir(&out).unwrap().count(),
        0,
        "no partial file on the drive"
    );

    let (_, opened) = one_folder_backup(&engine, tmp.path(), Category::Documents);
    let parent = tmp.path().join("restore-here");
    fs::create_dir(&parent).unwrap();
    let plan = RestorePlan {
        selected: vec![0],
        folder: Some(parent.clone()),
        ..Default::default()
    };
    assert_eq!(
        opened.restore(&engine, &plan, &|_| false).unwrap_err(),
        Error::Cancelled
    );
    assert_eq!(
        fs::read_dir(&parent).unwrap().count(),
        0,
        "no folder left behind"
    );
}

/// A damaged or cut backup, or a wrong password, is refused before anything is written.
#[test]
#[ignore = "requires the pinned engine prepared beside the test build"]
fn damaged_backups_are_refused_before_anything_is_written() {
    let engine = test_engine();
    let tmp = tempfile::tempdir().unwrap();
    let (dest, _) = one_folder_backup(&engine, tmp.path(), Category::Documents);
    let good = fs::read(&dest).unwrap();
    let damaged = tmp.path().join("damaged.rewind");
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("cut in half", good[..good.len() / 2].to_vec()),
        // Past the closing zeros (which carry nothing), into the last part's data.
        (
            "cut inside its last part",
            good[..good.len() - 1024 - 3000].to_vec(),
        ),
        ("one byte flipped in the data", {
            let mut bytes = good.clone();
            let at = bytes.len() - 4096;
            bytes[at] ^= 0x40;
            bytes
        }),
        ("one byte flipped in the catalogue", {
            let mut bytes = good.clone();
            bytes[700] ^= 0x01;
            bytes
        }),
        ("empty", Vec::new()),
    ];
    for (what, bytes) in cases {
        fs::write(&damaged, &bytes).unwrap();
        assert!(
            Opened::read(&engine, &damaged, Zeroizing::new(TEST_PASSWORD.into())).is_err(),
            "{what}"
        );
    }
    assert!(Opened::read(&engine, &dest, Zeroizing::new("not the password".into())).is_err());
    // The good one still opens.
    assert!(Opened::read(&engine, &dest, Zeroizing::new(TEST_PASSWORD.into())).is_ok());
}

/// Installers kept in a backup come back ready for the Install tool on this system.
#[test]
#[ignore = "requires the pinned engine prepared beside the test build"]
fn installers_come_back_ready_to_install() {
    let engine = test_engine();
    let tmp = tempfile::tempdir().unwrap();
    let folder = tmp.path().join("Installers");
    installers::prepare(&folder.parent().unwrap().join("Installers")).ok();
    fs::create_dir_all(folder.join("Windows")).unwrap();
    fs::create_dir_all(folder.join("Linux")).unwrap();
    fs::write(folder.join("Windows").join("01-test.msi"), b"test package").unwrap();
    fs::write(folder.join("Linux").join("01-test.deb"), b"test package").unwrap();
    let dest = tmp.path().join("apps.rewind");
    Backup::review(
        vec![Source::file(Category::Installers, folder)],
        dest.clone(),
    )
    .unwrap()
    .save(&engine, TEST_PASSWORD, &|_| true)
    .unwrap();
    let opened = Opened::read(&engine, &dest, Zeroizing::new(TEST_PASSWORD.into())).unwrap();
    let out = tmp.path().join("out");
    fs::create_dir(&out).unwrap();
    let done = opened
        .restore(
            &engine,
            &RestorePlan {
                selected: vec![0],
                origins: true,
                folder: Some(out),
                ..Default::default()
            },
            &|_| true,
        )
        .unwrap();
    let ready = installers::scan(&done.installers.unwrap()).unwrap();
    assert_eq!(ready.len(), 1);
    assert!(ready[0].path().ends_with(if cfg!(windows) {
        "01-test.msi"
    } else {
        "01-test.deb"
    }));
}

/// Documents moved to another drive through a junction: never written through; that part
/// goes into the chosen folder instead.
#[cfg(windows)]
#[test]
#[ignore = "requires the pinned engine prepared beside the test build"]
fn a_place_reached_through_a_junction_is_never_written_through() {
    let engine = test_engine();
    let tmp = tempfile::tempdir().unwrap();
    let (_, opened) = one_folder_backup(&engine, tmp.path(), Category::Documents);
    let real = tmp.path().join("other drive");
    fs::create_dir(&real).unwrap();
    let home = tmp.path().join("home");
    fs::create_dir(&home).unwrap();
    let moved = home.join("Documents");
    assert!(
        std::process::Command::new(r"C:\Windows\System32\cmd.exe")
            .args(["/c", "mklink", "/J"])
            .arg(&moved)
            .arg(&real)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let places = Places {
        documents: Some(moved.clone()),
        ..Default::default()
    };
    assert_eq!(opened.origin(0, &places), None);
    let rest = tmp.path().join("rest");
    fs::create_dir(&rest).unwrap();
    let done = opened
        .restore(
            &engine,
            &RestorePlan {
                selected: vec![0],
                origins: true,
                places,
                folder: Some(rest),
            },
            &|_| true,
        )
        .unwrap();
    assert_eq!(
        fs::read_dir(&real).unwrap().count(),
        0,
        "nothing through the junction"
    );
    assert!(
        done.folder
            .unwrap()
            .join("01-Documents/Source/a.txt")
            .exists()
    );
}

/// A portable Rewind writes nothing but the pinned engine.
#[test]
fn a_carried_engine_that_isnt_the_pinned_one_is_never_written() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("rewind");
    assert!(!is_pinned(b"not the engine"));
    assert_eq!(
        Engine::unpacked(b"not the engine", &dir).unwrap_err(),
        Error::Engine
    );
    assert!(!dir.exists());
}

/// The engine a portable Rewind carries: written once, checked before each run, written
/// again when the copy was changed, older copies removed, and while a run starts the copy
/// can't be changed under it (Windows).
#[test]
#[ignore = "requires the pinned engine prepared beside the test build"]
fn the_carried_engine_is_written_once_and_mended_when_changed() {
    let bytes = fs::read(test_engine().path()).unwrap();
    assert!(is_pinned(&bytes));
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("rewind");
    let older = dir.join("0123456789abcdef");
    fs::create_dir_all(&older).unwrap();
    fs::write(older.join(engine::PROGRAM), b"an older copy").unwrap();

    let engine = Engine::unpacked(&bytes, &dir).unwrap();
    assert!(engine.path().starts_with(&dir));
    assert!(!older.exists());
    let written = fs::metadata(engine.path()).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(30));
    let again = Engine::unpacked(&bytes, &dir).unwrap();
    assert_eq!(again.path(), engine.path());
    assert_eq!(
        fs::metadata(engine.path()).unwrap().modified().unwrap(),
        written
    );

    #[cfg(windows)]
    {
        let held = engine.checked().unwrap();
        assert!(
            fs::OpenOptions::new()
                .write(true)
                .open(engine.path())
                .is_err()
        );
        assert!(fs::rename(engine.path(), dir.join("moved")).is_err());
        assert!(fs::remove_file(engine.path()).is_err());
        drop(held);
    }

    fs::write(engine.path(), b"changed by someone else").unwrap();
    assert_eq!(engine.verify(), Err(Error::Engine));
    let mended = Engine::unpacked(&bytes, &dir).unwrap();
    mended.verify().unwrap();
    let work = tempfile::tempdir().unwrap();
    let (_, opened) = one_folder_backup(&mended, work.path(), Category::Documents);
    assert_eq!(opened.groups().len(), 1);
}
