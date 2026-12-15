#!/usr/bin/env bash
# Local Ubuntu 24.04 preview, never a signed release or an automatic update.
set -euo pipefail
cd "$(dirname "$0")/../../.."
root=$PWD
if [[ $# -gt 1 || ( $# -eq 1 && $1 != --with-backup ) ]]; then
    echo "Usage: $0 [--with-backup]" >&2
    exit 2
fi
version=$(sed -n 's/^version = "\([0-9.]*\)"$/\1/p' < <(tr -d '\r' < apps/desktop/Cargo.toml))
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
arch=$(dpkg --print-architecture)
[[ "$arch" == amd64 || "$arch" == arm64 ]] || exit 1
export CARGO_PROFILE_FAST_INCREMENTAL=false CARGO_PROFILE_FAST_OPT_LEVEL=1
cargo build --locked --profile fast -p vault-desktop
program="$root/target/fast/vault-desktop"
stage=$(mktemp -d)
trap 'rm -rf -- "${stage:?}"' EXIT
pkg="$stage/vault-desktop-preview"
mkdir -p "$pkg/DEBIAN" "$stage/debian" "$root/target/linux"
bin="$pkg/usr/bin/vault-desktop"
install -Dm755 "$program" "$bin"
strip --strip-unneeded "$bin"
# The debug test store must not be reachable from a package.
if grep -aq 'VAULT_TEST_CREDENTIALS' "$bin"; then
    echo "Refusing to package a build with the debug credential store." >&2
    exit 1
fi
install -Dm644 apps/desktop/linux/vault-desktop.desktop "$pkg/usr/share/applications/vault-desktop.desktop"
desktop-file-validate "$pkg/usr/share/applications/vault-desktop.desktop"
install -Dm644 apps/extension/icons/icon128.png "$pkg/usr/share/icons/hicolor/128x128/apps/vault-desktop.png"
docs="$pkg/usr/share/doc/vault-desktop-preview"
install -Dm644 LICENSE "$docs/copyright"
install -m644 docs/LINUX.md apps/desktop/linux/capture.kdl "$docs/"
if [[ ${1:-} == --with-backup ]]; then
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
dependencies=$(dpkg-shlibdeps -O -e"$bin")
dependencies=${dependencies#shlibs:Depends=}
[[ "$dependencies" == *libc6* && "$dependencies" == *libtss2* ]] || exit 1
cat > "$pkg/DEBIAN/control" <<CONTROL
Package: vault-desktop-preview
Version: $version~preview1
Architecture: $arch
Maintainer: Entropy developers <maintainers@example.invalid>
Section: utils
Priority: optional
Depends: $dependencies, libtss2-tcti-device0t64, libwayland-client0, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libxcb1, libgl1, libegl1, xdg-utils, desktop-file-utils, shared-mime-info
Recommends: gnome-keyring | org.freedesktop.secrets, openssh-client, xdg-desktop-portal
Description: Entropy password manager for Linux (experimental)
 A local-first desktop preview for disposable test vaults.
 No automatic desktop installation or update service.
CONTROL
output="$root/target/linux/vault-desktop-preview_${version}_${arch}.deb"
dpkg-deb --root-owner-group -Zxz -z4 --build "$pkg" "$output"
dpkg-deb --info "$output" >/dev/null
dpkg-deb --extract "$output" "$stage/check"
cmp "$bin" "$stage/check/usr/bin/vault-desktop"
cd "$root/target/linux"
sha256sum "$(basename "$output")" > "$(basename "$output").sha256"
sha256sum --check "$(basename "$output").sha256"
