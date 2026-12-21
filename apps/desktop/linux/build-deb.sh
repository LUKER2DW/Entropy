#!/usr/bin/env bash
# Build a Debian preview. Official artifacts are authenticated by the release manifest.
set -euo pipefail
cd "$(dirname "$0")/../../.."
root=$PWD
profile=fast
backup=false
mcp=false
packages=(-p vault-desktop -p vault-cli -p vault-updater)
for option in "$@"; do
    case "$option" in
        --with-backup) backup=true ;;
        --with-mcp) mcp=true ;;
        --release) profile=release ;;
        *) echo "Usage: $0 [--with-backup] [--with-mcp] [--release]" >&2; exit 2 ;;
    esac
done
if $mcp; then packages+=(-p vault-mcp); fi
version=$(sed -n 's/^version = "\([0-9.]*\)"$/\1/p' < <(tr -d '\r' < apps/desktop/Cargo.toml))
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
arch=$(dpkg --print-architecture)
[[ "$arch" == amd64 || "$arch" == arm64 ]] || exit 1
export CARGO_PROFILE_FAST_INCREMENTAL=false CARGO_PROFILE_FAST_OPT_LEVEL=1
cargo build --locked --profile "$profile" "${packages[@]}"
program="$root/target/$profile/vault-desktop"
stage=$(mktemp -d)
trap 'rm -rf -- "${stage:?}"' EXIT
pkg="$stage/vault-desktop-preview"
mkdir -p "$pkg/DEBIAN" "$stage/debian" "$root/target/linux"
bin="$pkg/usr/bin/vault-desktop"
install -Dm755 "$program" "$bin"
strip --strip-unneeded "$bin"
bash apps/desktop/linux/check-elf.sh "$bin"
# The command line, as `entropy`: /usr/bin/vault belongs to other software on many systems.
cli="$pkg/usr/bin/entropy"
install -Dm755 "$root/target/$profile/vault" "$cli"
strip --strip-unneeded "$cli"
bash apps/desktop/linux/check-elf.sh "$cli"
# The update service (root, systemd) and what tells it which variant is installed.
lib="$pkg/usr/lib/vault-desktop-preview"
updater="$lib/vault-updater"
install -Dm755 "$root/target/$profile/vault-updater" "$updater"
strip --strip-unneeded "$updater"
bash apps/desktop/linux/check-elf.sh "$updater"
install -Dm644 apps/desktop/linux/updater/vault-updater.service \
    "$pkg/usr/lib/systemd/system/vault-updater.service"
# The TPM's resource manager for the signed-in user (before 73-seat-late.rules applies it).
install -Dm644 apps/desktop/linux/70-vault-desktop-tpm.rules \
    "$pkg/usr/lib/udev/rules.d/70-vault-desktop-tpm.rules"
# The account password as the presence check (quick_unlock/account.rs), asked by polkit.
install -Dm644 apps/desktop/linux/org.entropy.vault.policy \
    "$pkg/usr/share/polkit-1/actions/org.entropy.vault.policy"
for script in postinst prerm postrm; do
    install -m755 "apps/desktop/linux/updater/$script" "$pkg/DEBIAN/$script"
done
variant=base
script="$pkg/usr/share/kwin/scripts/vault-capture"
install -Dm644 apps/desktop/linux/capture/metadata.json "$script/metadata.json"
install -Dm644 apps/desktop/linux/capture/contents/code/main.js "$script/contents/code/main.js"
# GNOME requires the user to enable a Shell extension in their own session.
gnome="$pkg/usr/share/gnome-shell/extensions/vault-capture@entropy.local"
install -Dm644 apps/desktop/linux/gnome/metadata.json "$gnome/metadata.json"
install -Dm644 apps/desktop/linux/gnome/extension.js "$gnome/extension.js"
recording="$pkg/usr/share/gnome-shell/extensions/vault-recording@entropy.local"
install -Dm644 apps/desktop/linux/gnome-recording/metadata.json "$recording/metadata.json"
install -Dm644 apps/desktop/linux/gnome-recording/extension.js "$recording/extension.js"
install -Dm644 apps/desktop/linux/vault-desktop.desktop "$pkg/usr/share/applications/vault-desktop.desktop"
desktop-file-validate "$pkg/usr/share/applications/vault-desktop.desktop"
install -Dm644 apps/extension/icons/icon128.png "$pkg/usr/share/icons/hicolor/128x128/apps/vault-desktop.png"
docs="$pkg/usr/share/doc/vault-desktop-preview"
install -Dm644 LICENSE "$docs/copyright"
install -m644 docs/LINUX.md apps/desktop/linux/capture.kdl "$docs/"
elf=(-e"$bin" -e"$cli" -e"$updater")
extra=
suffix=
if $mcp; then
    addon="$pkg/usr/bin/vault-mcp"
    install -m755 "$root/target/$profile/vault-mcp" "$addon"
    strip --strip-unneeded "$addon"
    bash apps/desktop/linux/check-elf.sh "$addon"
    install -m755 apps/desktop/linux/integrations-setup "$lib/integrations-setup"
    variant=integrations
    elf+=(-e"$addon")
    extra=", adduser"
    suffix=-mcp
fi
printf '%s\n' "$variant" > "$lib/variant"
chmod 644 "$lib/variant"
if $backup; then
    [[ "$arch" == amd64 ]] || { echo "Backup currently requires x64." >&2; exit 1; }
    python3 tools/prepare-backup.py "$stage/engine" --platform linux
    install -Dm755 "$stage/engine/vault-backup-engine" "$pkg/usr/bin/vault-backup-engine"
    install -m644 apps/desktop/installer/backup-LICENSE.txt docs/BACKUP.md "$docs/"
    cat > "$pkg/usr/share/applications/entropy-rewind.desktop" <<'ENTRY'
[Desktop Entry]
Type=Application
Name=Entropy Rewind
Exec=/usr/bin/vault-desktop --backup
Icon=vault-desktop
Terminal=false
Categories=Utility;Archiving;
ENTRY
    desktop-file-validate "$pkg/usr/share/applications/entropy-rewind.desktop"
fi
# Derive the required library versions from the ELF file on this distribution.
cd "$stage"
printf '%s\n' 'Source: vault-desktop-preview' 'Section: utils' 'Priority: optional' > debian/control
dependencies=$(dpkg-shlibdeps -O "${elf[@]}")
dependencies=${dependencies#shlibs:Depends=}
[[ "$dependencies" == *libc6* && "$dependencies" == *libtss2* ]] || exit 1
cat > "$pkg/DEBIAN/control" <<CONTROL
Package: vault-desktop-preview
Version: $version~preview4
Architecture: $arch
Maintainer: Entropy developers <maintainers@example.invalid>
Section: utils
Priority: optional
Depends: $dependencies$extra, init-system-helpers, libtss2-tcti-device0t64, libwayland-client0, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libxcb1, libgl1, libegl1, xdg-utils, desktop-file-utils, shared-mime-info
Recommends: gnome-keyring | org.freedesktop.secrets, openssh-client, xdg-desktop-portal, polkitd
Description: Entropy password manager for Linux (experimental)
 A local-first desktop preview for disposable test vaults, with the entropy
 command and an update service that installs only releases signed by the
 project's release keys.
CONTROL
if [[ $profile == release ]]; then
    mkdir -p "$root/target/linux/release"
    output="$root/target/linux/release/vault-desktop-preview_${version}_${arch}${suffix}.deb"
else
    output="$root/target/linux/vault-desktop-preview_${version}_${arch}${suffix}.deb"
fi
dpkg-deb --root-owner-group -Zxz -z4 --build "$pkg" "$output"
dpkg-deb --info "$output" >/dev/null
dpkg-deb --extract "$output" "$stage/check"
cmp "$bin" "$stage/check/usr/bin/vault-desktop"
for extension in vault-capture vault-recording; do
    relative="usr/share/gnome-shell/extensions/$extension@entropy.local"
    diff -r "$pkg/$relative" "$stage/check/$relative"
done
cmp "$root"/apps/desktop/linux/org.entropy.vault.policy "$stage/check/usr/share/polkit-1/actions/org.entropy.vault.policy"
cmp "$root"/apps/desktop/linux/70-vault-desktop-tpm.rules "$stage/check/usr/lib/udev/rules.d/70-vault-desktop-tpm.rules"
cmp "$cli" "$stage/check/usr/bin/entropy"
cmp "$updater" "$stage/check/usr/lib/vault-desktop-preview/vault-updater"
[[ "$(cat "$stage/check/usr/lib/vault-desktop-preview/variant")" == "$variant" ]]
if $mcp; then cmp "$addon" "$stage/check/usr/bin/vault-mcp"; fi
cd "$(dirname "$output")"
sha256sum "$(basename "$output")" > "$(basename "$output").sha256"
sha256sum --check "$(basename "$output").sha256"
