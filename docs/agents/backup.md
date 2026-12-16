# Optional desktop backup

Read [BACKUP.md](../BACKUP.md) before changing the format or the installation queue.
The desktop opens `--backup` before single-instance handling and never initializes a
vault session in that process. The add-on is detected by a plain engine file beside
the executable. The Windows installer task is `backup`.

| File | Responsibility |
| --- | --- |
| `crates/backup/src/catalog.rs` | Source detection, names-only inventory and local source checks |
| `crates/backup/src/engine.rs` | Fixed executable digest (checked through a handle held until the engine starts: on Windows no one can change the file meanwhile), the copy a one-file Rewind carries (`unpacked`, `is_pinned`), environment, pipe and child exit status |
| `crates/backup/src/archive.rs` | Portable catalogue, package verification, saving (unreadable files left out and named, VSS when elevated) and restore plans |
| `crates/backup/src/restore.rs` | Files written from the engine's `dump` tar: names checked, never over an existing file, temporary name then a hard link; `Places` maps known parts back to this computer's folders |
| `crates/backup/src/installers.rs` | Separate user-selected OS folder, reviewed hashes and serial execution |
| `crates/platform/src/desktop_backup.rs` | Windows ACLs, Start app names, Explorer coordinates and setup process handle |
| `apps/desktop/src/rewind.rs` | The one-file Rewind (`vault-rewind`): the app's hardening first, then the window with the engine it carries (`rewind-engine`, `Engine::unpacked` into `<app dir>/rewind`) or the one beside it; skips a leading `--backup` (the administrator copy) |
| `apps/desktop/src/controller/backup.rs` | UI lifecycle, native pickers, worker and cancellation between steps, places sorted under their headings, the password fields' eye (text sent to the window only while open) and the shared Linux screen cover |
| `apps/desktop/ui/backup.slint` | The rail (the three tools, the steps of the one in use, what it never does), grouped lists with sizes, short centred forms, final confirmation and results |
| `tools/prepare-backup.py` | Explicit build-time download of hash-pinned x64 engine packages |

Run `cargo test -p vault-backup` for simulated tests. Prepare the engine with
`python tools/prepare-backup.py target/debug` for `cargo test -p vault-backup -- --include-ignored`.
To exchange an artificial archive, set `VAULT_TEST_BACKUP_EXCHANGE` to a dedicated empty
shared test folder and run the ignored test on one OS, the other and then the first again.
No production file, installer or credential is required. The optional Windows
`desktop_backup::tests::read_layout` integration test only reads item positions.

Keep package execution separate from recovery. Never interpret a file, software inventory,
archive field or command-line argument as consent to install software. A restore writes only
through `restore::extract`: known parts into their places (never replacing a file), the rest
into a fresh private directory. Never use the engine's own `restore` (it brings back other
computers' access rights and owners). Do not copy a device credential, app state directory or
emergency kit automatically. All actual vault opening goes through the existing vault chooser.
