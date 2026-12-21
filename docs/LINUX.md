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

## Debian packages and release verification

The desktop preview targets Ubuntu 24.04 amd64. The two variants install the same
package. Both contain the desktop, the `entropy` command and the update service. The
`-mcp` variant adds the MCP program and the local integrations' reserved groups. Pick one. The extension ships inside the
desktop for installation from Settings. No APT repository is configured. Local builds use
the libraries on the build machine and may require a newer distribution. A local checksum
only detects accidental damage.

The command line is installed as `/usr/bin/entropy` because `/usr/bin/vault` belongs to
other software on many systems. Its subcommands are those in [CLI.md](CLI.md).

### Automatic updates

Both packages install `vault-updater.service`, enabled at the first installation. It
runs as root and uses the same rules as the Windows update service. It checks every
hour, and again when the app or `systemctl` asks. It installs only the newest
release whose `manifest.json` is signed by the pinned release keys and is newer than
the installed version. It takes only the release's own package for this architecture
and the installed variant, at the size and SHA-256 the manifest lists. It installs
once no copy of the desktop, MCP, `entropy` or the backup engine runs. The package's
control fields must also name this package, version and architecture. `apt-get`
installs it, taking dependencies from the system's own repositories.

Root never connects to the network. A child running as `nobody` fetches the release
and the package, and root checks what it hands back. The app's Settings → About
shows the service's state and offers Install now or Close and install. Only root can
change the machine-wide choices:

```sh
# Look only when asked, and install only after Install now.
printf 'CheckAutomatically=0\nInstallAutomatically=0\n' | sudo tee /etc/vault-updater.conf
sudo systemctl restart vault-updater.service
# Or turn the service off entirely (kept across upgrades).
sudo systemctl disable --now vault-updater.service
```

The service logs to the journal (`journalctl -u vault-updater`) and keeps the last
installation's output in `/var/cache/vault-updater/install.log`. See
[THREAT_MODEL §2.2](THREAT_MODEL.md) for what it trusts. Test it without changing the
computer, against GitHub's real signed releases, with
`bash tools/test-linux-updater.sh`.

The release workflow builds both variants from the same commit, includes their full
archive hashes and sizes in the signed manifest and attests their provenance. This
covers the maintainer script, KWin script and both GNOME Shell extensions. Installing a downloaded file
directly with APT or dpkg skips this verification.

For a published release obtain the selected package, `manifest.json` and
`manifest.json.minisig` together. Choose the expected version independently and
check for a newer release before installing. An old signed version can still verify.
Use a trusted verifier built separately from reviewed sources
(`cargo build --release --locked -p vault-release`) with the pinned release keys.
Never run a verifier supplied by an untrusted download as root.

The following example assumes an administrator has placed that trusted verifier at
`/usr/local/bin/vault-release`. Run from the download directory, with `VERSION`
set to the expected numeric version. For MCP replace `_amd64.deb` with
`_amd64-mcp.deb`. The verifier checks the signature, version, filename, length and
SHA-256 before writing exactly the checked bytes to a new root-owned file. Install
only that copy. A failed check stops the sequence.

```sh
(
  set -eu
  : "${VERSION:?set the expected release version first}"
  case "$VERSION" in *[!0-9.]*) exit 1 ;; esac
  file="vault-desktop-preview_${VERSION}_amd64.deb"
  stage=$(sudo mktemp -d /var/tmp/vault-install.XXXXXXXX)
  trap 'sudo rm -f -- "$stage/$file" && sudo rmdir -- "$stage"' EXIT
  sudo /usr/local/bin/vault-release verify --version "$VERSION" \
    --manifest manifest.json --deb "$file" --copy-to "$stage"
  sudo apt-get install --reinstall "$stage/$file"
)
```

For an additional provenance check use `gh attestation verify` as described in
[CODE_SIGNING.md](CODE_SIGNING.md). Restart the desktop and MCP after installation.

## Memory protection

The Linux desktop and CLI each require at least 64 KiB of lockable RAM for secrets.
Check `ulimit -l` if a program refuses to start. The desktop, CLI and MCP require
the kernel to disable dumps and restrict access to process memory, including debug builds.
The desktop and CLI encrypt retained vault keys between uses. The CLI agent ends on
observed logind lock, switch, logout and sleep events. Its idle timeout counts suspend
even without logind. See [CLI sessions](CLI.md#44-sessions-vault-unlock). These controls cannot
protect against root, an already attached tracer, code inside the application or a
compromised kernel. Keep swap and hibernation storage encrypted. See
[THREAT_MODEL §2.5](THREAT_MODEL.md) for the limits.

## Run the Linux tests

From the checkout, run the headless desktop, native host, extension, platform and MCP tests.
The script uses a private temporary app directory, runtime directory and debug credential
store. It removes them on exit. The debug store writes unprotected test values.

```sh
bash tools/test-linux.sh
```

For the Linux CI checks with a virtual display, private D-Bus and software TPM, run the
following instead. Set `VAULT_TEST_BROWSER` as described below to include a browser in
either run.

```sh
sudo apt-get install swtpm swtpm-tools tpm2-tools libtss2-tcti-swtpm0t64 dbus-daemon xvfb xauth python3-dbus python3-gi python3-pil python3-xlib
bash tools/test-linux.sh --integration
```

The extension tests use Node.js 22 or newer. Linux CI also starts the MCP binary
over standard input and output and checks that discovery works and an uninstalled
copy cannot connect.

## Optional integrations: MCP and the `entropy` command

To exercise the installed roles without making system changes, run the following as
an ordinary user with `uidmap`, util-linux, Python 3, subordinate UID and GID ranges
and permission to create user, mount, PID and network namespaces.

```sh
bash tools/test-linux-mcp.sh
```

Set `VAULT_TEST_MCP=1` to include this test in either run of `tools/test-linux.sh`.
This builds the real MCP server and a headless desktop test. A private tmpfs installation
uses a synthetic account and vault. The test compares codes, verifies denial before
approval, approves with a test master password, checks a sealed login count, locks and
disconnects. It also exercises both directions of impersonation and invalid installations.
Do not disable system security policies to make the namespace test run.

To build the optional Debian preview for a disposable test machine, run
`bash apps/desktop/linux/build-deb.sh --with-mcp`. The output ends in `-mcp.deb`.
Use a trusted local build or verify the release as above. Installing this variant creates
three dedicated empty system groups, `vault-ipc-app`, `vault-ipc-mcp` and
`vault-ipc-cli`, and sets the corresponding root-owned programs in `/usr/bin`
(`vault-desktop`, `vault-mcp`, `entropy`) to mode 2755. Their saved group
IDs authenticate the two roles. Never grant these groups access to other resources,
assign users or other executables to them, or delegate their IDs as subordinate GIDs.
The installer reserves the numbers across removals in `/var/lib/vault-desktop-preview`.
The base package does not provision these roles. Restart the programs after upgrades.

The same test also installs the debug `entropy` command and a second headless desktop.
The command reads a reference through the desktop, which shows the request and requires
the test master password. It also checks a refusal, a missing item, a locked vault and
the link turned off. A same-user impostor desktop receives the command's proof but no
request byte, and a copy of the command outside the installation never connects.

To let scripts read secrets through the open app, turn on
**Settings → Security → The vault command** (off by default; shown only with this
variant installed). Then `entropy read`, `run`, `inject` and `git-credential` ask the app
first. Each request names the items and fields and requires the master password. With the
app closed, the link off or the vault locked, the command opens the vault itself or fails.
A copy of `entropy` elsewhere in `PATH`, such as in `~/.local/bin`, never uses the link.

1. Unlock a disposable vault and enable **Settings → Security → AI agents** with
   the master password. The switch is off by default.
2. Register `/usr/bin/vault-mcp` directly as a stdio MCP server. Both programs need
   the same user and private `XDG_RUNTIME_DIR`. A copied binary, a `nosuid` mount
   or a launcher with `no_new_privs` can prevent authentication. Keep the restriction
   in place and leave delegation off in that environment.
3. Call `vault_connect`. Compare the code shown by the client with the app before
   typing the master password in the app. The agent chooses its own display name.
   Verify `vault_status`, then disconnect in Settings. For sign-ins, pair the extension
   separately. The MCP server never receives the login or password from the desktop.

See [THREAT_MODEL §2.5](THREAT_MODEL.md) for the trust assumptions, the differences
from Windows and the limitations of this preview.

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
  extension folder. The picker prefers the HTTPS handler in the user's XDG
  `mimeapps.list` when it matches an installed browser it can start.
  Pair using the code in both windows. Test fill and save on a disposable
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

## Linux password or device PIN

On Wayland, **Settings → Security** offers two independent choices. Each lists only
the methods available on this computer.

- **Item lock** has a vault-wide method and scope. For a PIN or item password,
  **On this computer** selects typing it, your Linux password or a TPM PIN.
  Each change asks for confirmation. Set the first item PIN with the master
  password. Later changes use the current item credential. Select **Change item PIN**
  to change it or use the explicit reset option when a reset key is available.
  Linux asks for the account password in the system dialog. A TPM PIN is entered
  in Entropy. These methods are local to this computer.
- **Vault unlock** has its own method and enrollment. Confirm with the item
  credential when configured, otherwise the master password.
  The master password starts a session each time Entropy starts and is required again
  when the session expires. Changing the method disables quick unlock for the open
  vault until you enable it again. It does not change the item lock.

How each method works:

- **Your Linux password** (the default where the Debian package installed its polkit action,
  `/usr/share/polkit-1/actions/org.entropy.vault.policy`). The desktop's own authentication
  agent asks for the account's password; PAM checks it in polkit's helper, outside Entropy.
  The action is `auth_self` and never kept, so each use asks. Entropy refuses it where a
  polkit rule would answer yes without asking. What it releases is a random device secret,
  kept in a file sealed with the vault key and read only after the master password opened
  the vault in this run (`quick_unlock/account.rs`). A program running as you that knows
  your Linux password could ask the same dialog to be approved, so this guards against
  someone at an unattended computer, not against malware that already has your password.
- **A TPM PIN**, below.

The Debian package also tags the TPM's resource manager (`/dev/tpmrm0`) for the signed-in
user (`70-vault-desktop-tpm.rules`, udev's `uaccess`), so the Secret Key can be kept under the
TPM without joining the `tss` group. Without that access, Settings → Security says so.

### Device PIN on Wayland

An available TPM and a native Wayland window enable **Settings → Security → Vault unlock →
Unlock this vault with a TPM PIN** when the TPM PIN is chosen. Confirm the change
and choose a unique PIN of 4 to 12 digits. This PIN is specific to the vault and device.
An encrypted item lock has its own optional TPM PIN.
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
`vault-secure-screen`), the prompt on the primary one (Plasma's output order, else the output
at the desktop's origin) and the others black, holding the keyboard exclusively, drawn through a Wayland connection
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
- **KDE Plasma 6.6+ on Wayland:** both Debian variants install the KWin script
  `vault-capture`, enabled by default. Log out and back in after installing. Check
  **Hide from Screen Capture** in the window menu and try a capture with a disposable
  vault. The script requests exclusion for the window and surfaces of the same
  process, including the secure prompt while the main window is mapped. A disabled
  or overridden script, older Plasma or another capture path may still show them.
  There is no confirmation from KWin inside the app.
- **GNOME on Wayland.** Both packages install **Entropy Screen Privacy**, an optional
  GNOME Shell extension. Log out and back in, then enable it in Extensions or run
  `gnome-extensions enable vault-capture@entropy.local` as your desktop user.
  Check `gnome-extensions info vault-capture@entropy.local` and try a full-screen,
  region and window screenshot with disposable data. The extension targets Shell
  46–51 and has been tested in virtual Shell 46 and 51 sessions. It masks the app and
  its full-screen password prompt in Shell's screenshot paths. Shell updates,
  other extensions, disabled extensions and other capture tools can bypass it.
  To turn it off run `gnome-extensions disable vault-capture@entropy.local`.
- **GNOME Wayland recording and sharing.** The packages also install **Entropy
  Recording Block**, disabled by default and independent of screenshot protection.
  **Use it only from a local session. It disconnects remote desktop and stops
  recording and sharing across the whole GNOME session, including other apps.**
  Save recordings first. After logging out and back in, enable it before opening
  Entropy with `gnome-extensions enable vault-recording@entropy.local`. Check
  `gnome-extensions info vault-recording@entropy.local` and use a disposable
  vault to verify that a running share stops and starting another fails.
  Mutter closes its ScreenCast and RemoteDesktop sessions and rejects new ones
  while any native Entropy window exists, including Rewind, the full-screen
  prompt and minimized windows. Closing the last window releases the block.
  Stopped sessions do not resume automatically. This covers PipeWire streams
  supplied by Mutter. It does not shut down PipeWire or block independent
  capture sources, X11 or XWayland. Frames already delivered cannot be recalled.
  Disable it with `gnome-extensions disable vault-recording@entropy.local`.
  Shell can also disable extensions, for example at session changes. The app
  cannot confirm protection. Stop sharing before you handle sensitive data.
- **Sway and other wlroots compositors:** any program can capture the screen without
  asking (screencopy), and nothing keeps the window out.
- **X11 and XWayland.** The vault and Rewind start behind an opaque cover. Choose
  **Show for one minute** to reveal the window. It covers itself again when it
  loses focus, after one minute or if it receives Print Screen. Focus alone never
  reveals it. A global shortcut can capture before the app receives any key.
  The cover limits accidental exposure. It cannot prevent another X11 client
  from capturing visible pixels, simulating clicks or observing keystrokes.
  Use native Wayland and stop sharing before entering sensitive data.

See [niri's rule semantics](https://github.com/YaLTeR/niri/blob/v26.04/docs/wiki/Configuration%3A-Window-Rules.md#block-out-from).
The app does not edit your compositor configuration or assume a rule is active.
On other desktops stop sharing your screen before opening a vault.

## Desktop integration

- **Settings → Appearance** offers XDG autostart and an optional Open With entry for
  `.vault` (`vault-desktop-open.desktop`, hidden from menus). Neither changes system-wide
  defaults. Re-enable them if the executable moves. Folders writable by the owner's private
  group (umask 002) are accepted; any other group or world write is refused.
- A StatusNotifierItem panel provides Open, Lock and Quit. If there is no panel, closing
  quits. Losing the panel while hidden brings the window back locked. Leak and update
  notifications use the freedesktop notification service and may remain in its history.
- Assign shortcuts in the desktop's keyboard settings to the absolute program path
  followed by `--search` or `--lock`. The commands use separate per-user sockets.
- Enable the SSH agent in Security. **Set it up for me** adds a systemd user unit
  (`~/.config/systemd/user/entropy-ssh-agent.service`) that points `SSH_AUTH_SOCK` at
  Entropy's socket at each sign-in, after the desktop's own agent; **Undo** removes it and
  restores the previous value. Or use `export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/vault/ssh-agent.sock"`
  in the terminal for the commands that should use Entropy. Any program running as you
  can ask for a signature. Every use needs approval. No approval is remembered by program
  on Linux. Locked keys must be opened in the app first. Connect requires OpenSSH and a
  supported terminal launcher. RSA 4096 is generated in process with RustCrypto.

## Additional integration tests

Use a disposable user account. The following commands use a private D-Bus, virtual displays,
a sandboxed test browser profile and two temporary nested niri sessions.
The browser test requires the absolute executable path of a Chrome for Testing build in
`VAULT_TEST_BROWSER`. A minimal test extension loads the modules installed by Settings
and uses the real native host and IndexedDB. It checks pairing, wrong-origin refusal,
filling a synthetic form, refusal while locked and reconnection after unlock. It submits nothing.
The capture test requires niri on PATH, Bubblewrap, Python Pillow, Xvfb and a debug build.

```sh
dbus-run-session -- sh -c 'DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS" cargo test --locked -p vault-platform --features linux-tpm --test linux_session -- --ignored'
VAULT_TEST_XVFB=1 xvfb-run -a cargo test --locked -p vault-platform --features linux-tpm --lib isolated_clipboard_preserves_a_later_copy -- --ignored
VAULT_TEST_XVFB=1 xvfb-run -a dbus-run-session -- /usr/bin/python3 tools/test-linux-panel.py
cargo test --locked -p vault-desktop --test linux_extension -- --ignored
xvfb-run -a -s "-screen 0 1500x980x24" dbus-run-session -- /usr/bin/python3 tools/test-linux-capture.py
```

For a real capture comparison in two private Plasma 6.6+ Wayland sessions,
install KWin, Spectacle, Python Pillow and D-Bus. The test uses a virtual output
and never captures your desktop.

```sh
cargo build --locked -p vault-desktop --bin vault-desktop --example linux_capture
python3 tools/test-linux-plasma.py
```

The X11 test runs both windows inside Xvfb and waits for the real one-minute
timeout. It is included in `--integration`. The separate GNOME test needs GNOME
Shell with headless Wayland support, D-Bus and Pillow. Its disposable extension
compares images from five Shell capture paths before, during and after protection.
Add the following packages and set `VAULT_TEST_PIPEWIRE=1` to include the recording
tests. The test starts a private PipeWire daemon and links the test consumer directly,
without a device manager. It reads real frames from three sources and checks for
termination, refusal, first-frame exposure, multiple windows and release.

```sh
python3 tools/test-linux-x11.py
sudo apt-get install pipewire-bin gstreamer1.0-pipewire gstreamer1.0-plugins-base python3-gi gir1.2-gstreamer-1.0
export VAULT_TEST_PIPEWIRE=1
cargo build --locked -p vault-platform --features linux-prompt --example secure_screen
python3 tools/test-linux-gnome.py
VAULT_TEST_REWIND=1 python3 tools/test-linux-gnome.py
python3 tools/test-linux-gnome.py target/debug/examples/secure_screen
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
- Browser filling while locked stays off. The Windows DPAPI pairing copy has no
  Linux counterpart. See [THREAT_MODEL §2.5](THREAT_MODEL.md).
- The role boundary of the MCP and command links and the root update service need
  independent review. Direct browser database import, global shortcut registration
  through the desktop portal, production signing keys for Linux packages and a signed
  APT repository remain open. The update service has been exercised against the real
  signed release list. Its installation step has only been simulated because no newer
  signed release with Debian packages exists yet.
- Test physical TPMs, GNOME and KDE sessions, native Firefox and Edge, confined browsers,
  and real recording tools on hardware before promoting this preview. Use only synthetic credentials.
