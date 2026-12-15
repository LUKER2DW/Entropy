# Entropy Rewind

The optional desktop add-on makes one independent, password-protected `.rewind` file. The archive can live on a USB stick or an external drive. Restoring does not require an existing vault on this computer. The app is in alpha. Keep another copy of important data until you have tested recovery.

## Open the tool

- **Windows x64** — choose Entropy Rewind on the installer's Add-ons page. It starts unchecked. Open it from the Start menu, from Settings → About → Open Rewind, or by opening a `.rewind` file (the installer associates them; Restore opens with that file chosen). Opening from the desktop locks that vault and hands the separate process only its file path. Run Setup again to remove the add-on. Existing archives stay in place.
- **As administrator** — Rewind runs as you. **Open as administrator** (in its rail) starts it again elevated, after Windows asks: then protected folders can be read, and Windows' shadow copy (VSS) reads files in use. Restoring never needs it.
- **Rewind on its own (one file)** — every release has `Entropy-Rewind-<version>.exe` for Windows x64 and `Entropy-Rewind-<version>-linux-x64` for Linux x64: Rewind alone, with its backup engine inside, nothing to install. Run it from anywhere (a USB stick, Downloads); a `.rewind` file dropped on it, or opened with it, opens in Restore. At its first start it writes the engine into your own app folder (`%LOCALAPPDATA%\vault\rewind` on Windows, `~/.local/share/vault/rewind` on Linux) and checks it against the pinned digest before every run; a changed copy is written again. On Windows the copy can't be changed between that check and the engine's start. It doesn't update itself: download the new file from the release. Windows' SmartScreen may warn about a downloaded program until the releases are code-signed ([CODE_SIGNING.md](CODE_SIGNING.md)).
  - **Linux:** make the file executable once, then start it: `chmod +x Entropy-Rewind-*-linux-x64 && ./Entropy-Rewind-*-linux-x64` (or a `.rewind` file after it). In a file manager: Properties → Permissions → "Allow executing file as program", then double-click or Run. It needs a graphical session (Wayland or X11) and nothing else installed; there is no "Open as administrator" on Linux.
  - Running it as administrator runs a file from a folder you can change: a program that runs as you could have replaced it. For protected folders on a computer you don't trust, prefer the installed add-on.
- **Portable zip (Windows x64)** — the engine is next to the desktop program in the zip. Run `vault-desktop.exe --backup` from that directory, or the one-file Rewind above.
- **Linux x64 preview, from source** — use the desktop build in [LINUX.md](LINUX.md), prepare the engine as below and run `target/debug/vault-desktop --backup` (or `target/debug/vault-rewind`).

## Save

1. Select the current vault, the app list, standard folders or extra files and directories. The app list stores display names. It does not contain installed application binaries, license keys, launch commands or download links. It is a checklist and may include desktop tools or miss portable programs. A folder selected separately includes its actual files.
2. Choose a new file name on a drive outside the sources. Do not include the system temporary directory. Links and junctions inside a folder (Windows' own "My Music" in Documents, say) are never followed and stay out. An emptied folder is left out. A file that can't be read (in use, no permission) doesn't stop the backup: it stays out, and the finished screen names it. Open Rewind as administrator to include those. OneDrive files are read like any other; one kept only in the cloud is downloaded to be read.
   **Add installers…** keeps a folder of installers (its `Windows/` and `Linux/`) in the backup; one named `Installers` or `Instaladores` in Documents, Downloads or your home folder is offered by itself.
3. Review the paths, total source size and app list. Use a strong new backup password and confirm. Keep that password somewhere separate. There is no password reset. Avoid disconnecting the drive before the copy has been verified.
4. Allow space for an encrypted staging repository in the system temporary directory and the final archive on the destination. The final file is published without replacing another backup. FAT32 has a per-file limit just below 4 GiB. Use a suitable filesystem for larger archives.

The vault in the archive is a byte copy of the saved encrypted file. The backup engine never exports logins. Keep your **Secret Key, master password and any keyfile** separately. These are needed on a fresh device even after opening the archive. The app never fetches a Secret Key from the credential store for a backup. Check your own extra folders for copies of kits, keyfiles or other secrets. Do not deliberately bundle recovery factors with the vault.

The desktop list covers personal folders, SSH, Git and editor preferences where detected. Windows also offers Rainmeter settings, its skin directory, PowerShell profiles, a wallpaper image and Explorer icon coordinates. Custom and portable installs may need a manual folder choice. Linux reads XDG folders and common environment settings. Wallpaper detection via GSettings depends on the desktop. The add-on does not take a disk image or capture running application state.

## Restore

Select an archive and give its backup password. The tool checks the encrypted catalogue and the repository before offering the categories. Choose the entries and confirm.

- **Known folders back in their places** (on by default): Desktop, Documents, Pictures, Downloads, SSH, Git, Visual Studio Code's settings and, on the same system, PowerShell profiles, shell startup files and Rainmeter go back to this computer's own folders. A file already there is kept as it is, never replaced; the result says how many were written and kept. A backup from the other system maps the folders it shares (Documents, SSH, Git, the editor).
- **Everything else** (the vault, the app list, icon positions, the wallpaper, what you added, installers) goes into a new private `Rewind-…` folder in a place you choose. Use a filesystem with persistent access controls on Windows, for example NTFS (a FAT or exFAT drive is refused for it). On Linux use a system that enforces Unix permissions. A drive can carry the encrypted file even when unsuitable for plaintext recovery. With installers among them, **Install apps** opens the Install tool on that folder.

Rewind writes every file itself from the engine's verified stream: each one into a temporary name next to its place, read back and compared, then named, without ever taking a name already used. A file comes back with its folder's access rights (never another computer's or a system file's), and its modification time. No path from the archive can leave the chosen folder or place (`..`, drive letters, Windows device names and links are refused).

- Open the recovered `.vault` through the vault chooser. Retain the original until you have checked the copy. A newer local revision may trigger Entropy's existing rollback checks.
- The checklist is `applications.txt`. Windows icon coordinates are `desktop-icons.json`. The files, skins and layout data are recovered for inspection. Desktop positions and wallpaper are not applied automatically. Reinstall the program before activating its settings. Shortcuts alone do not install software.
- Review SSH material before moving it. Linux directories are restricted to 0700 and files to 0600. A script may need its execute permission restored manually. Never accept another machine's authorization list blindly.
- Restored plaintext remains in the chosen directory. Protect it accordingly. Do not open unknown shortcuts or run untrusted content.

## Install local packages

Choose **Install apps → Create both folders** and select a parent folder on your drive. Place trusted standalone packages in its two subfolders. Keep these folders separate from the archive.

```text
Installers/
  Windows/
    01-browser.msi
    02-chat-setup.exe
  Linux/
    01-browser.deb
    02-music.rpm
    03-editor.pkg.tar.zst
```

Choose the parent folder, scan, review the names and SHA-256 digests, deselect anything you do not want and confirm once. Use a trusted publisher's digest to verify provenance. The tool runs the checked files in filename order, one at a time, from isolated copies. It stops at a changed digest. The results show individual failures and restart requests. **Stop after this step** does not interrupt an installer in progress.

- Windows uses the standard EXE open action with normal UAC and runs MSI packages with `/passive /norestart`. An EXE may open a wizard or return before its child process finishes. The tool does not guess silent switches or bypass system prompts. Packages needing companion files must be installed separately.
- Linux uses `/usr/bin/pkexec` and the native `dpkg --install`, `rpm -U` or `pacman -U` for DEB, RPM and Arch packages (`.pkg.tar.zst` or `.pkg.tar.xz`). Select only packages for this distribution. The authorization agent, package manager and dependencies must be available. Never run Entropy as root.
- A package may execute privileged code and access the network. Neither the inventory nor an archive can supply executable commands to this queue. No installer is run during setup of the add-on, scanning, backup or recovery.

## Format and build

The portable file is a tar of encrypted restic repository objects. A first `catalog.vaultx` entry uses the existing `vault_core::sealed_export` protection and password floor. It contains the encrypted engine key file (including the host metadata), config digest, snapshot IDs, category summaries, application names and optional icon coordinates. Each category has its own snapshot or metadata entry. Only regular files with expected object names are accepted. Recovery checks content hashes and the engine checks the repository. A fresh repository per archive deduplicates within that archive. Different portable files are independent full copies. The existing vault format and automatic rotating backups are unchanged.

The optional engine is restic 0.20.0, BSD-2-Clause. [The preparation script](../tools/prepare-backup.py) pins the package and binary hashes for each system. It downloads only during an explicit development or packaging step. The desktop verifies the sibling executable before use, fixes a local repository, clears backend environment settings and supplies the password through a private stdin pipe. The external utility manages its own memory. Store the bundled [copyright and license](../apps/desktop/installer/backup-LICENSE.txt) with any redistributed engine.

```sh
python tools/prepare-backup.py target/debug
cargo build --locked -p vault-desktop
cargo test --locked -p vault-backup -- --include-ignored
```

Use `python3` on Linux. For an installer build prepare `target/release` instead. The Windows release job does this before packaging.

The one-file Rewind is the desktop package's second program, `vault-rewind` (`apps/desktop/src/rewind.rs`). With the `rewind-engine` feature it carries the engine, whose file `VAULT_REWIND_ENGINE` names (an absolute path), and its test checks that what it carries is the pinned one:

```sh
python tools/prepare-backup.py target/release
VAULT_REWIND_ENGINE="$PWD/target/release/vault-backup-engine.exe" cargo build --release --locked -p vault-desktop --bin vault-rewind --features rewind-engine
VAULT_REWIND_ENGINE="$PWD/target/release/vault-backup-engine.exe" cargo test --release --locked -p vault-desktop --features rewind-engine --bin vault-rewind
```

Without the feature it looks for the engine beside itself, as `vault-desktop --backup` does. The Linux release job also refuses a `vault-rewind` that would need the TPM's library (`libtss2`), which the desktop app links and most computers lack. The app uses its desktop translations. Set `SHOT_BACKUP=1` when running the desktop screenshot example for the dedicated off-screen gallery. The integration test creates a temporary test vault with a disposable key, opens that recovered vault, checks selective recovery, rejects a wrong password and detects damaged data. The package queue uses a fake runner in tests.
