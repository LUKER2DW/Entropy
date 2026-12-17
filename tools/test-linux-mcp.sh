#!/usr/bin/env bash
# Test the installed setgid roles (desktop, MCP, command) without changing the
# computer's groups or binaries. With no arguments, build the tests, the real MCP
# and the command. Needs uidmap, util-linux, Python 3 and a user allowed to create
# namespaces with subordinate UID/GID ranges.
set -euo pipefail
if (( $# != 0 && $# != 4 )); then
    echo "Usage: $0 [LINUX_MCP_TEST VAULT_MCP LINUX_CLI_TEST VAULT_CLI]" >&2
    exit 2
fi
if (( EUID == 0 )); then
    echo "Run this test as an ordinary user." >&2
    exit 2
fi

if (( $# == 0 )); then
    cd "$(dirname "$0")/.."
    export SLINT_EMIT_DEBUG_INFO=1
    executable() {
        python3 -c 'import json, sys
paths = [m["executable"] for m in map(json.loads, sys.stdin)
         if m.get("executable") and m["target"]["name"] == sys.argv[1]]
assert len(paths) == 1
print(paths[0])' "$1"
    }
    mcp=$(cargo build --locked -p vault-mcp --message-format=json-render-diagnostics | executable vault-mcp)
    cli=$(cargo build --locked -p vault-cli --message-format=json-render-diagnostics | executable vault)
    test_bin=$(cargo test --locked -p vault-desktop --test linux_mcp --no-run \
        --message-format=json-render-diagnostics | executable linux_mcp)
    cli_test=$(cargo test --locked -p vault-desktop --test linux_cli --no-run \
        --message-format=json-render-diagnostics | executable linux_cli)
    set -- "$test_bin" "$mcp" "$cli_test" "$cli"
fi

postinst=$(realpath "$(dirname "$0")/../apps/desktop/linux/integrations-setup")
root=$(mktemp -d)
trap 'rmdir -- "$root"' EXIT
# Nothing is installed until the mounts are private. The entire installation lives
# on tmpfs and disappears with the namespaces, including on a test failure.
unshare --user --map-auto --map-root-user --mount --propagation private \
    --pid --fork --kill-child --net \
    bash -euo pipefail -s -- "$root" "$1" "$2" "$postinst" "$3" "$4" <<'ISOLATED'
root=$1
mount -t tmpfs -o mode=0755,size=2G tmpfs "$root"
mkdir -p "$root"/{dev,etc,proc,usr/bin,usr/share}
mount -t proc -o nosuid,nodev,noexec proc "$root/proc"
for dir in usr/lib usr/lib64 etc/fonts usr/share/fonts usr/share/fontconfig; do
    if [[ -d /$dir ]]; then
        mkdir -p "$root/$dir"
        mount -o bind,ro "/$dir" "$root/$dir"
    fi
done
ln -s usr/lib "$root/lib"
ln -s usr/lib64 "$root/lib64"
for device in null urandom; do
    touch "$root/dev/$device"
    mount --bind "/dev/$device" "$root/dev/$device"
done
printf 'passwd: files\ngroup: files\n' > "$root/etc/nsswitch.conf"
printf 'test:x:1000:1000:Test:/home/test:/bin/false\n' > "$root/etc/passwd"
printf 'test:x:1000:\nvault-ipc-app:x:911:\nvault-ipc-mcp:x:912:\nvault-ipc-cli:x:913:\n' > "$root/etc/group"
install -d -o 1000 -g 1000 -m 700 "$root"/{home/test,run/test,tmp}
install -m 0755 /usr/bin/python3 "$root/usr/bin/python3"
install -m 0755 "$2" "$root/usr/bin/vault-desktop"
install -m 0755 "$3" "$root/usr/bin/vault-mcp"
install -m 0755 "$6" "$root/usr/bin/entropy"

# Exercise the packaged reconfiguration path, including its checks on
# administrators and passwords that an unprivileged process cannot read.
for tool in sh getent install awk cat stat chgrp chmod rm; do
    install -m 0755 "/usr/bin/$tool" "$root/usr/bin/$tool"
done
install -m 0755 "$4" "$root/postinst"
printf 'root:x:0:0:Root:/root:/bin/sh\n' >> "$root/etc/passwd"
printf 'root:x:0:\n' >> "$root/etc/group"
state="$root/var/lib/vault-desktop-preview"
mkdir -p "$state"
echo 911 > "$state/vault-ipc-app"
echo 912 > "$state/vault-ipc-mcp"
echo 913 > "$state/vault-ipc-cli"
configure() {
    env -i PATH=/usr/bin "$(command -v chroot)" "$root" /usr/bin/sh /postinst configure
}
for entry in 'test::' '!:test:' '!::test'; do
    printf 'vault-ipc-app:!::\nvault-ipc-mcp:%s\nvault-ipc-cli:!::\n' "$entry" > "$root/etc/gshadow"
    if configure; then
        echo "Unexpectedly accepted an unsafe shadow group" >&2
        exit 1
    fi
    [[ ! -g "$root/usr/bin/vault-mcp" && ! -g "$root/usr/bin/vault-desktop" ]]
done
printf 'vault-ipc-app:!::\nvault-ipc-mcp:*::\nvault-ipc-cli:!::\n' > "$root/etc/gshadow"
configure
configure
echo "Verified isolated role provisioning and shadow group checks."

run_test() {
    env -i PATH=/usr/bin:/bin HOME=/home/test XDG_RUNTIME_DIR=/run/test \
        VAULT_TEST_MCP=1 VAULT_HOME=/home/test/state VAULT_TEST_CREDENTIALS=/home/test/credentials \
        timeout 90 "$(command -v chroot)" --userspec=1000:1000 --groups=1000 "$root" "$@"
}

# A wrong build or an ignored test that moved must never count as a pass.
run_test /usr/bin/vault-desktop --ignored --nocapture </dev/null |
    awk '{print} /^test result: ok[.] [1-9][0-9]* passed/ {ok=1} END {exit !ok}'
# Even a server that has the right user and socket name and echoes the expected
# desktop marker must receive no request bytes without the kernel role proof.
probe() {
    run_test /usr/bin/python3 -I - "$1" <<'PY'
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys

assert os.getresuid() == os.getresgid() == (1000, 1000, 1000)
path = Path(os.environ["XDG_RUNTIME_DIR"]) / "vault/mcp.sock"
path.parent.mkdir(mode=0o700, exist_ok=True)
path.unlink(missing_ok=True)
request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "vault_connect", "arguments": {"name": "Test agent"}}}
with socket.socket(socket.AF_UNIX) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    listener.bind(str(path))
    path.chmod(0o600)
    listener.listen(1)
    listener.settimeout(5)
    if sys.argv[1] == "no-new-privileges":
        import ctypes
        assert ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) == 0  # PR_SET_NO_NEW_PRIVS
    with subprocess.Popen(["/usr/bin/vault-mcp"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as mcp:
        mcp.stdin.write((json.dumps(request) + "\n").encode())
        mcp.stdin.flush()
        if sys.argv[1] == "fake-desktop":
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(5)
                data, control, _, _ = peer.recvmsg(128, socket.CMSG_SPACE(12))
                assert data == b"M"
                assert len(control) == 1 and control[0][:2] == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS)
                assert struct.unpack("3i", control[0][2]) == (mcp.pid, 1000, 912)
                peer.sendall(b"D")
                assert not peer.recv(128), "an ordinary user received the connect request"
        output, _ = mcp.communicate(timeout=5)
        assert mcp.returncode == 0 and json.loads(output)["result"]["isError"] is True
        assert not select.select([listener], [], [], 0)[0], "unexpected connection"
path.unlink()
print("Refused", sys.argv[1])
PY
}

probe fake-desktop
probe no-new-privileges
printf 'test:912:1\n' > "$root/etc/subgid"
probe delegated-group
rm "$root/etc/subgid"
printf 'vault-ipc-mcp:x:912:test\n' >> "$root/etc/group"
probe duplicate-group
sed -i '$d' "$root/etc/group"
sed -i '/^vault-ipc-app:/s/$/test/' "$root/etc/group"
probe group-with-members
sed -i '/^vault-ipc-app:/s/:test$/:/' "$root/etc/group"
sed -i '/^vault-ipc-mcp:/s/:x:/::/' "$root/etc/group"
probe changed-group-password-field
sed -i '/^vault-ipc-mcp:/s/::/:x:/' "$root/etc/group"
ln "$root/usr/bin/vault-desktop" "$root/usr/bin/alias"
probe extra-desktop-link
rm "$root/usr/bin/alias"
ln "$root/usr/bin/vault-mcp" "$root/usr/bin/alias"
probe extra-mcp-link
rm "$root/usr/bin/alias"
chmod 2775 "$root/usr/bin/vault-desktop"
probe writable-desktop
chmod 2755 "$root/usr/bin/vault-desktop"
chmod 0755 "$root/usr/bin/vault-mcp"
probe missing-setgid
chmod 2755 "$root/usr/bin/vault-mcp"

# The command's link: the second test binary becomes the installed desktop.
install -m 0755 "$5" "$root/usr/bin/vault-desktop"
configure
[[ -g "$root/usr/bin/entropy" && -g "$root/usr/bin/vault-desktop" ]]
run_test /usr/bin/vault-desktop --ignored --nocapture </dev/null |
    awk '{print} /^test result: ok[.] [1-9][0-9]* passed/ {ok=1} END {exit !ok}'
# A desktop impostor of the same user gets the command's proof but no request byte,
# and a copy of the command outside the installation never connects at all.
cp "$root/usr/bin/entropy" "$root/home/test/entropy-copy"
chown 1000:1000 "$root/home/test/entropy-copy"
probe_cli() {
    run_test /usr/bin/python3 -I - "$1" <<'PY'
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys

assert os.getresuid() == os.getresgid() == (1000, 1000, 1000)
path = Path(os.environ["XDG_RUNTIME_DIR"]) / "vault/cli.sock"
path.parent.mkdir(mode=0o700, exist_ok=True)
path.unlink(missing_ok=True)
program = "/home/test/entropy-copy" if sys.argv[1] == "uninstalled-command" else "/usr/bin/entropy"
with socket.socket(socket.AF_UNIX) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    listener.bind(str(path))
    path.chmod(0o600)
    listener.listen(1)
    listener.settimeout(10)
    with subprocess.Popen([program, "read", "-n", "vault://Deploy/password"],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as cli:
        if sys.argv[1] == "fake-desktop":
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(5)
                data, control, _, _ = peer.recvmsg(128, socket.CMSG_SPACE(12))
                assert data == b"C"
                assert len(control) == 1 and control[0][:2] == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS)
                assert struct.unpack("3i", control[0][2]) == (cli.pid, 1000, 913)
                peer.sendall(b"D")
                assert not peer.recv(128), "an ordinary user received the command's request"
        output, _ = cli.communicate(timeout=10)
        assert cli.returncode != 0 and output == b""
        assert not select.select([listener], [], [], 0)[0], "unexpected connection"
path.unlink()
print("Refused", sys.argv[1])
PY
}
probe_cli fake-desktop
probe_cli uninstalled-command
ISOLATED
