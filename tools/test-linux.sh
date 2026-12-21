#!/usr/bin/env bash
# Local Linux checks for the desktop, native host, extension, MCP server and updater.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -gt 1 || ( $# -eq 1 && $1 != --integration ) ]]; then
    echo "Usage: $0 [--integration]" >&2
    exit 2
fi

scratch=$(mktemp -d)
trap 'rm -rf -- "${scratch:?}"' EXIT
mkdir -m 700 "$scratch"/{runtime,credentials,state,config,data,cache}
export VAULT_HOME="$scratch/state" VAULT_TEST_CREDENTIALS="$scratch/credentials"
export XDG_RUNTIME_DIR="$scratch/runtime" XDG_CONFIG_HOME="$scratch/config" XDG_DATA_HOME="$scratch/data"
export XDG_CACHE_HOME="$scratch/cache"
unset VAULT_FILE DISPLAY WAYLAND_DISPLAY WAYLAND_SOCKET DBUS_SESSION_BUS_ADDRESS
export SLINT_EMIT_DEBUG_INFO=1

bash tools/test-linux-elf.sh
node --test apps/extension/test/*.test.mjs
cargo test --locked -p vault-release
cargo test --locked -p vault-platform --features linux-tpm --lib --test linux_memory
cargo test --locked -p vault-desktop -p vault-browser -p vault-mcp -p vault-updater
if [[ -n ${VAULT_TEST_BROWSER:-} ]]; then
    cargo test --locked -p vault-desktop --test linux_extension -- --ignored
fi

if [[ ${VAULT_TEST_MCP:-} == 1 ]]; then
    bash tools/test-linux-mcp.sh
fi
# The update service as root of a namespace, against GitHub's real signed releases.
if [[ ${VAULT_TEST_UPDATER:-} == 1 ]]; then
    bash tools/test-linux-updater.sh
fi

if [[ ${1:-} == --integration ]]; then
    cargo test --locked -p vault-platform --test site_certificate -- --ignored
    VAULT_TEST_XVFB=1 xvfb-run -a cargo test --locked -p vault-platform --features linux-tpm \
        --lib isolated_clipboard_preserves_a_later_copy -- --ignored
    VAULT_TEST_XVFB=1 xvfb-run -a /usr/bin/python3 tools/test-linux-memory.py
    python3 tools/test-linux-x11.py
    if [[ ${VAULT_TEST_PIPEWIRE:-} == 1 ]]; then
        cargo build --locked -p vault-platform --features linux-prompt --example secure_screen
        /usr/bin/python3 tools/test-linux-gnome.py
        VAULT_TEST_REWIND=1 /usr/bin/python3 tools/test-linux-gnome.py
        /usr/bin/python3 tools/test-linux-gnome.py target/debug/examples/secure_screen
    fi
    # Expand the address inside the new session.
    # shellcheck disable=SC2016
    dbus-run-session -- sh -c 'DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS" cargo test --locked -p vault-platform --features linux-tpm --test linux_session -- --ignored'
    VAULT_TEST_XVFB=1 xvfb-run -a dbus-run-session -- /usr/bin/python3 tools/test-linux-panel.py
    cargo build --locked -p vault-cli
    dbus-run-session -- /usr/bin/python3 tools/test-linux-cli.py
    bash tools/test-linux-tpm.sh
fi
