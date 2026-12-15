# Entropy for Linux (preview)

The Linux build runs the existing Slint desktop and opens the same encrypted vault format.
Use disposable test data only. It is a developer preview. There is no signed Linux desktop
release yet. A Linux CLI or server release is a different program.

## Build on Ubuntu 24.04

Use stable Rust, a graphical session (prefer Wayland), a private XDG runtime directory,
and an unlocked Secret Service keyring on the session bus. Install build dependencies
and a keyring if the desktop does not already provide one.

```sh
sudo apt-get install build-essential pkg-config libfontconfig1-dev libxkbcommon-dev \
  libtss2-dev libtss2-tcti-device0t64 gnome-keyring libxkbcommon-x11-0 \
  xdg-utils desktop-file-utils shared-mime-info openssh-client
cargo build --locked -p vault-desktop
```

Use an isolated app folder and a new, disposable vault. This redirects the app's files.
The OS keyring, browser registration and TPM belong to the user session. Use a test account
for manual checks. Never put a password in a command or an environment variable.

```sh
(
  export VAULT_HOME="$(mktemp -d)"
  VAULT_FILE="$VAULT_HOME/demo.vault" target/debug/vault-desktop
)
```

For a headless test, the debug-only test credential store must point to a private temporary
directory. It writes *unprotected test values*. Do not set it in a normal session.

```sh
(
  export VAULT_TEST_CREDENTIALS="$(mktemp -d)"
  export XDG_RUNTIME_DIR="$(mktemp -d)"
  cargo test --locked -p vault-platform --features linux-tpm --lib
  cargo test --locked -p vault-browser -p vault-desktop
)
sudo apt-get install swtpm tpm2-tools libtss2-tcti-swtpm0t64 dbus-daemon xvfb xauth python3-dbus python3-gi
bash tools/test-linux-tpm.sh
```

## Optional desktop backups on x64

After building the app, run `python3 tools/prepare-backup.py target/debug` and launch
`target/debug/vault-desktop --backup`. Use only test data. See [BACKUP.md](BACKUP.md)
for local package formats, the authorization agent and recovery permissions. To include
the engine and its separate launcher in an x64 Debian preview build, run
`bash apps/desktop/linux/build-deb.sh --with-backup`.

## What to test

- Create a vault, save and reopen it, edit a guarded item, lock and unlock, and sync with
  a second test device. The vault file and cryptographic format are unchanged.
- In a normal session the desktop uses Secret Service. With `/dev/tpmrm0` it uses TPM
  2.0 RSA-OAEP wrapping ([CRYPTO §2.2.1](spec/CRYPTO.md)). It requires permission to
  use that device and an accessible owner hierarchy. Do not clear or reconfigure the TPM.
  A failed chip write must not save an unwrapped replacement. Check the key status in
  Security and keep the emergency kit. A CLI built without `vault-platform/linux-tpm`
  cannot open the chip entry. Build both together to use it from both programs.
- Enable the extension in Settings. Use a native browser package and the built-in
  extension folder. Pair using the code in both windows. Test fill and save on a disposable
  site, a wrong origin, an item behind its lock, disconnection, and a locked vault. The host
  uses Chromium-family user manifests in the configuration directory and Firefox's
  `~/.mozilla/native-messaging-hosts`. Confined browser packages (including Snap and Flatpak)
  may need a portal or distribution packaging. They have not been validated.
- A normal second launch shows the first window. `vault-desktop --lock` signals it.
  Both require a private `$XDG_RUNTIME_DIR`. A launch with a file argument or `VAULT_FILE`
  deliberately has its own window. Check lock, session switch, suspend and resume with
  logind. A WSLg session is not a substitute for this test.
- Confirm clipboard clearing in the actual desktop, including a user copy made before the
  timer expires. History exclusion is a request and a clipboard manager can ignore it.

## Device PIN on Wayland

An available TPM and a native Wayland window enable **Settings → Security → Unlock with
TPM PIN**. Enter the master password and choose a unique PIN of 4 to 12 digits. This PIN
is specific to the vault and device. An encrypted item lock has its own optional TPM PIN.
Keep the original item password or item PIN for recovery. Never enter a TPM PIN on a web
page or in the extension. Where the compositor can show the secure screen (below), the PIN
is typed there, as the master password is; elsewhere the desktop asks in its own dialog and
cancels on focus loss, lock, suspend or timeout. Wrong attempts count against the computer's shared TPM limit and can
temporarily affect other apps.

The master password must open the vault once in the current run. The time limit on that
session still applies. The storage key used for the Secret Key is separate and cannot
approve an operation. See [CRYPTO §3.1.2](spec/CRYPTO.md) for key creation, integrity,
presence checks and revocation. This implementation has been tested against a software TPM.
Physical hardware and firmware, prompt spoofing, accessibility, and behavior at lockout
need independent validation. It offers no OS biometric login or assurance of equivalence
to Windows Hello. Slint normally uses XWayland in WSLg, where these prompts stay off.

## Screen privacy

With concealment on, switching away covers the window and closes revealed values.

**Settings → Security → Offer to type it on a secure screen** adds **On a secure screen**
to the unlock screen, as the secure desktop does on Windows, and it looks the same: black, a
monospaced font, the field a line of dots, the eye (or F8) to show what is typed, Caps Lock's
warning, Enter to unlock, and Esc, the Super key or two minutes to go back. It is a layer
surface on the compositor's overlay layer over every output (namespace
`vault-secure-screen`), holding the keyboard exclusively, drawn through a Wayland connection
of its own: the app's window, Slint, input methods and the accessibility tree never see the
keys, and each key goes straight into a locked buffer that is wiped. If something else takes
the keyboard (a lock screen, another program's exclusive surface), the prompt ends, keeps
nothing and says so. It never locks the session, so a crash leaves the desktop usable.

KDE Plasma, Sway, Hyprland, niri and other wlroots compositors have the layer shell
(`zwlr_layer_shell_v1`). GNOME doesn't: there the same screen is a full-screen window on each
monitor (app ID `vault-desktop`), which holds the keys while it has the focus and ends as
away when it loses it, but can't stay above what GNOME draws over full-screen windows. In
GNOME the Super key opens the overview, which takes the focus and so ends the prompt. An
X11 session can't keep other programs from the keys, so the option isn't offered there and
the unlock screen's own field stays. The compositor sees every key, as Windows sees every desktop; a privileged input
service, code in the process or a program drawing a look-alike overlay is outside what it can
stop. Other programs may capture it unless the compositor blocks that. Screen readers and
other input tools don't work on it. `tools/test-linux-secure-screen.py` runs it in
disposable niri (layer shell and window mode) and GNOME Mutter sessions: typing, F8, Enter,
Esc, Super, another program's surface taking the keyboard, and niri's capture rule.

The app uses the stable Wayland app ID `vault-desktop`. On niri, add the contents of
[`capture.kdl`](../apps/desktop/linux/capture.kdl) to your compositor configuration and
validate it with `niri validate`. Its rules cover the whole window and the secure screen,
including automatic screenshots and portal screencasts. The compositor's interactive
screenshot tool can still capture them. Elsewhere (Settings → Security says which applies):

- **Hyprland:** its `no_screen_share` effect hides a window or a layer from screen sharing
  (its documentation doesn't promise screenshots). Add a window rule for the class
  `vault-desktop` and a layer rule for the namespace `vault-secure-screen` in your version's
  syntax. With the Lua configuration of recent versions:
  `hl.window_rule({ match = { class = "vault-desktop" }, no_screen_share = true })` and
  `hl.layer_rule({ match = { namespace = "vault-secure-screen" }, no_screen_share = true })`.
  Older versions call it `noscreenshare`. Not tested here.
- **KDE Plasma:** other programs capture only through the portal's prompt, which asks first.
  Since Plasma 6.6, "Hide from Screen Capture" (window menu or a window rule for
  `vault-desktop`) keeps the window out even then. Not tested here.
- **GNOME:** other programs capture only through its sharing prompt, which asks first and
  shows that sharing is on. Nothing keeps a window out of a capture you allowed.
- **Sway and other wlroots compositors:** any program can capture the screen without
  asking (screencopy), and nothing keeps the window out.
- **X11:** any program can capture the screen and read the keyboard. See [niri's rule semantics](https://github.com/YaLTeR/niri/blob/v26.04/docs/wiki/Configuration%3A-Window-Rules.md#block-out-from).
The app does not edit your compositor configuration or assume a rule is active.
On other desktops stop sharing your screen before opening a vault.

## Desktop integration

- **Settings → Appearance** offers XDG autostart and an optional Open With entry for
  `.vault`. Neither changes system-wide defaults. Re-enable them if the executable moves.
- A StatusNotifierItem panel provides Open, Lock and Quit. If there is no panel, closing
  quits. Losing the panel while hidden brings the window back locked. Leak and update
  notifications use the freedesktop notification service and may remain in its history.
- Assign shortcuts in the desktop's keyboard settings to the absolute program path
  followed by `--search` or `--lock`. The commands use separate per-user sockets.
- Enable the SSH agent in Security. Use `export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/vault/ssh-agent.sock"`
  in the terminal for the commands that should use Entropy. Any program running as you
  can ask for a signature. Every use needs approval. No approval is remembered by program
  on Linux. Locked keys must be opened in the app first. Connect requires OpenSSH and a
  supported terminal launcher. RSA 4096 is generated in process with RustCrypto.

## Additional integration tests

Use a disposable user account. The following commands use a private D-Bus, virtual displays,
a sandboxed test browser profile and two temporary nested niri sessions.
The browser test requires the absolute executable path of a Chrome for Testing build in
`VAULT_TEST_BROWSER`. It runs the real native host, pairing and fill modules with a
synthetic form, checks the wrong origin and locks the test vault. It submits nothing.
The capture test requires niri on PATH, Bubblewrap, Python Pillow, Xvfb and a debug build.

```sh
dbus-run-session -- sh -c 'DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS" cargo test --locked -p vault-platform --features linux-tpm --test linux_session -- --ignored'
VAULT_TEST_XVFB=1 xvfb-run -a cargo test --locked -p vault-platform --features linux-tpm --lib isolated_clipboard_preserves_a_later_copy -- --ignored
VAULT_TEST_XVFB=1 xvfb-run -a dbus-run-session -- /usr/bin/python3 tools/test-linux-panel.py
cargo test --locked -p vault-desktop --test linux_extension -- --ignored
xvfb-run -a -s "-screen 0 1500x980x24" dbus-run-session -- /usr/bin/python3 tools/test-linux-capture.py
```

## Remaining work

- **Auto-type** works where the compositor lets a program list the windows and type: niri,
  Sway, Hyprland and other wlroots compositors (`zwlr_foreign_toplevel_manager_v1` and
  `zwp_virtual_keyboard_manager_v1`). The app follows which window was active before its own,
  shows its title and counts down, asks the compositor to activate it, and types the
  username, Tab and the password through a virtual keyboard made for that login, looking
  before every key that the window is still the active one. The keymap handed to the
  compositor lists the characters beyond ASCII that are typed, never their order. GNOME and
  KDE Plasma offer neither protocol (their remote-desktop portal can't say which window gets
  the keys), so auto-type isn't offered there. `tools/test-linux-autotype.py` runs it in a
  disposable niri session.
- Capture enforcement across compositors needs each compositor's own rules (above).
- Browser filling while locked stays off. There is no Linux counterpart to the Windows
  between-use key shield or the DPAPI pairing copy. The release process disables dumps.
  Typed secrets use a private anonymous mapping with best-effort memory locking, dump
  exclusion and wiping on fork. See [THREAT_MODEL §2.5](THREAT_MODEL.md).
- Full CLI and MCP delegation needs authenticated program identity beyond a same-UID
  socket. Direct browser database import, global shortcut registration through the
  desktop portal, and signed Linux distribution and updates remain open.
- Test physical TPMs, GNOME and KDE sessions, native Firefox and Edge, confined browsers,
  and recording tools before promoting this preview. Use only synthetic credentials.
