# `crates/platform` (vault-platform): modules

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


Linux desktop integration is outlined in [LINUX.md](../LINUX.md). The launcher and the MIME definition accept the exact former entries during the Entropy transition. The Linux modules are
`secret_store/linux_tpm.rs` (TPM 2.0 using the kernel resource manager, desktop feature
`linux-tpm`), `session_watch/linux.rs` (logind over the system bus) and
`browser_link/native.rs` (native messaging manifests and a same-user socket).
`local_socket.rs` provides private endpoints for the browser, MCP and `single_instance.rs`.
`mcp_link.rs` drops the effective role group at startup. Each MCP or command (`Peer::Cli`,
`/usr/bin/entropy`, `cli.sock`) frame requires single-link installed executables and mutual
kernel credential checks with SO_PEERCRED and SCM_CREDENTIALS (THREAT_MODEL §2.5);
`cli_link.rs` uses it on Linux (`can_ask`, `available`, `LinuxServer`).
`linux_updates.rs` is the Linux update service's system side (root-only socket choices,
download folder, running copies, package control fields) and what the app asks it.
`secure_memory.rs` installs a Linux sealing key in a locked slot with dump/fork
controls. Linux desktop startup requires it and `process.rs` dump protection. `clipboard.rs` marks
secret copies for history exclusion. `site_check.rs` uses the OS verifier on both desktops and distinguishes a rejected
TLS handshake from an unavailable site, including wrapped Rustls errors.
`locale.rs` uses localtime_r for Linux's current UTC offset, including daylight saving.
`quick_unlock/linux.rs` implements the separate PIN-authorized TPM credential and
fresh verification challenge. `quick_unlock/account.rs` is the account's password through
polkit (`org.entropy.vault.confirm-user`, refused where polkit wouldn't ask) and `Either`,
which routes each enrolled key independently. `DeviceVerifier::enroll_with` selects the
provider for either the vault or its item lock. `device::Settings::linux_tpm_pin` is the
preference for vault unlock.
`ssh_agent::openssh_setup` is the Linux "Set it up for me" (a systemd user unit).
`secret_store::chip_refused` tells a TPM the account may not open. `secure_desktop/wayland_screen.rs` (feature `linux-prompt`) is
the master password's secure screen: an overlay layer surface on every output (the prompt on
the primary one, from `kde_output_order_v1` where Plasma offers it, the others black) with the
keyboard exclusively, on a Wayland connection of its own, ended as `SwitchedAway` when the
keyboard leaves, and full-screen windows where there is no layer shell (GNOME;
`VAULT_SECURE_SCREEN=window` forces them in debug builds, for tests);
`secure_desktop/picture.rs` (feature `screen-picture`) draws its frames as the Windows prompt
looks, from the shared layout, and the screenshots' `preview` of it. `linux_desktop.rs` names
the session's desktop from its variables for Settings. The desktop checks the actual
native window handle before lifting its X11 cover.
`autotype/wayland.rs` (feature `linux-autotype`) is auto-type on compositors with the wlr
window list and a virtual keyboard: a connection from the app's start follows the windows'
activation order, one virtual keyboard per login (keymap in code-point order), each key
only while the target is active. `desktop_entry.rs` handles opt-in XDG autostart and MIME
registration. Both it and the native browser host use `files::user_config_dir` when
creating integration folders. `browsers.rs` uses the user's XDG HTTPS handler to order
known browsers without executing a desktop entry. `os_notice.rs` queues Linux D-Bus notifications. `ssh_agent.rs` listens
on a private socket with no program-based grants and `ssh_keys.rs` delegates Linux RSA
generation to core. `device.rs` preserves case in recent paths and their icons.

`desktop_backup.rs` provides the Windows backup worker with display names from the Apps
folder, Explorer coordinates, a user-only recovery ACL and a shell launch with a waitable
process for one confirmed EXE. See [backup.md](backup.md).

Everything that touches the operating system: Secret Key in the credential store
(`secret_store.rs`; the Android Keystore on a phone), on Windows under a key in the TPM where
there is one (`tpm.rs`: RSA-2048 made in the chip through NCrypt's Platform Crypto Provider,
not exportable, CRYPTO.md §2.2.1; the plain form kept only without a TPM, an older one moved
under the chip after an unlock, checked first; the chip behind `KeyWrapper`, and the tests'
stand-in `MemoryChip` behind the `test-chip` feature, so the apps' tests make no keys in the
real chip), per-device state, rollback detection, the newest version of the apps that
opened each vault here and unlock attempts (`device.rs`), clipboard that stays out of history (`clipboard.rs`, `clipboard_android.rs`),
screen-capture blocking (`screen.rs`), typed secrets (`secure_buffer.rs`) kept in one area
locked in RAM, and the Windows key shield (`secure_memory.rs`), the global allocator that wipes
every block it frees (`wiping_alloc.rs`),
the leak check and its per-item sealed result cache for manual and automatic checks (`leak_check.rs`), the phone's opt-in background checks (`closed_watch.rs`), a Brazilian address
found from its CEP on a click (`postal_code.rs`, ViaCEP), a website's Digital Asset Links file fetched for the phone (`asset_links.rs`), a site's certificate checked against Windows'
trust store before the extension fills there (`site_check.rs`),
Windows Hello quick unlock (`quick_unlock.rs`; its files sealed at rest with the vault key, so
Windows Hello opens a vault only after the master password did in the same run; `verify` for a
presence check with a fresh challenge; the master password session's end, `session_ends`,
from the sealed date of the last master password unlock), the master password typed away from the
normal desktop (`secure_desktop.rs`: Windows' own secure screen where its policy puts the
credential prompt there, `secure_desktop/credential_prompt.rs`, else a desktop of the app's
own closed to other programs, `secure_desktop/own_desktop.rs`), RSA SSH keys made by Windows'
CNG (`ssh_keys.rs`), the security log of each vault on this device
(`security_log.rs`, sealed to a key only the open vault reads), DPAPI (`dpapi.rs`), keyfiles on disk
(`keyfile.rs`), the person's language (`locale.rs`), installed browsers and the default one (`browsers.rs`), the
extension's local pipe and host registration (`browser_link.rs`; also the AI agents' pipe, whose caller and the program that started it are named, `serve_one_from_client`), the SSH agent's protocol and
pipe (`ssh_agent.rs`), auto-type into the window behind the app (`autotype.rs`, `SendInput`
behind a `Desktop` trait), a hardware key asked through `webauthn.dll` behind a trait with a
stand-in (`hardware_key.rs`; designed, only the API version read so far), the extension's own folder
that the browser loads it from, kept as the app wrote it (`extension_folder.rs`), where its
files come from: a GitHub release's zip read strictly, a folder of the person's, or the copy
built into the app (`extension_source.rs`), the
emergency kit PDF
(`kit_pdf.rs`, with a QR code for each key; a kit saved as a file is encrypted by the PDF's own
AES-256 password protection, `kit_pdf/protect.rs`; `kit_print.rs` renders the kit with Windows'
PDF renderer in memory and sends it to the chosen printer), a recovery part hidden in a picture
(`part_picture.rs`), opt-in website icons
fetched directly from each site and compressed for the sealed vault, with a sealed local
fallback (`website_icons.rs`: asked as a browser
asks and again plainly, `website_icons/client.rs`; the page and manifest read in `page.rs`,
pictures in `picture.rs`, Simple Icons' bundled marks for sites that give none in `marks.rs`
and `data/brand-marks.txt`; measured by hand with `examples/icon_survey.rs`), the `.vault` file
type for this user on Windows (icon, opens in the app; `file_types.rs`), starting at sign-in
(`autostart.rs`, the user's `Run` key), one running copy of the desktop app
(`single_instance.rs`, and `--lock` passed to it), shortcuts from any program (`hotkeys.rs`),
the `vault` command's requests to the open app (`cli_link.rs`, on the browser link's pipe code), the registry calls these share (`registry.rs`), locking with Windows
(`session_watch.rs`: session lock, user switch, sign-out, sleep), the process's own hardening
(`process.rs`: DLLs from System32 only), file helpers and
secure wiping (`files.rs`), app paths (`paths.rs`), local rotating encrypted vault copies
(`backups.rs`), the apps' updates from GitHub's releases
(`updates.rs`: the release list, taken only with its manifest signed, GitHub's redirect for
a renamed repository followed only within api.github.com; the phone's package
and the extension's zip checked against that manifest. The phone and
`sync/server.rs` share the bounded `read_download` reader with byte progress.
`self_update.rs` downloads the desktop app, checks it against the manifest and swaps
it in place of the running one, undoing the swap on failure.
`os_notice.rs` handles Windows notifications with separate icon IDs for
each pending alert, and a browser-use banner with a local icon in `os_notice/browser.rs`), how this copy runs
(`install_mode.rs`: installed, portable with its `data\` folder and a folder per computer, or loose;
the add-ons the installer recorded or that lie next to the app, and the MCP server and the app
recognising each other by their folder), whose Authenticode signature a program carries and
whether a peer is signed as this program is (`signature.rs`, no network),
what the app and the update service say (`update_service.rs`: fixed commands over a pipe owned by
SYSTEM, the machine-wide choices, the protected download folder), sync targets and one sync
round (`sync.rs`: the folder target, fetch, merge, this device joining the vault;
`sync/folder_access.rs` anchors file operations to the opened sync directory;
`sync/server.rs` the sync server client, `sync/webdav.rs` WebDAV, `sync/http.rs` enforces
HTTPS for remote sync). The server key and the WebDAV password live in the credential store
(`secret_store.rs`), the place in device state (`SyncTo`).

For an installed Windows copy, `paths::new_vault_directory` honors the per-user Documents/Vaults installer preference. Device state stays in the app directory.
