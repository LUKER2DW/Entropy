#!/usr/bin/env bash
# Run the Linux update service as root of a private user namespace, against the
# project's real, signed releases on GitHub, without changing the computer: no
# systemd unit, no package database, nothing outside a tmpfs. It checks that the
# service drops the network fetch to nobody, verifies the release manifest with
# the pinned keys, answers on its root-only socket and refuses choice changes from
# other users, and that root itself never fetches (the look fails once nobody
# can't run the program). Needs uidmap, util-linux, Python 3, network access to GitHub and
# subordinate UID/GID ranges. With no argument the release build is made.
set -euo pipefail
if (( EUID == 0 )); then
    echo "Run this test as an ordinary user." >&2
    exit 2
fi
cd "$(dirname "$0")/.."
updater=${1:-}
if [[ -z "$updater" ]]; then
    cargo build --locked --profile fast -p vault-updater
    updater=target/fast/vault-updater
fi
updater=$(realpath "$updater")
root=$(mktemp -d)

resolv=$(mktemp)
trap 'rmdir -- "$root"; rm -f -- "$resolv"' EXIT
# The host's resolver configuration, as a file (it is often a link into /run).
cat /etc/resolv.conf > "$resolv"
unshare --user --map-auto --map-root-user --mount --propagation private --pid --fork \
    --kill-child bash -euo pipefail -s -- "$root" "$updater" "$resolv" <<'ISOLATED'
root=$1
umask 022
mount -t tmpfs -o mode=0755,size=256M tmpfs "$root"
mkdir -p "$root"/{dev,etc,proc,tmp,run,var/cache,usr/bin}
mount -t proc -o nosuid,nodev,noexec proc "$root/proc"
mount -t tmpfs -o mode=0755 tmpfs "$root/usr/bin"
mkdir -p "$root/usr/lib"
mount -t tmpfs -o mode=0755 tmpfs "$root/usr/lib"
for dir in usr/lib/x86_64-linux-gnu usr/lib/aarch64-linux-gnu usr/lib64 etc/ssl usr/share/ca-certificates; do
    if [[ -d /$dir ]]; then
        mkdir -p "$root/$dir"
        mount -o bind,ro "/$dir" "$root/$dir"
    fi
done
[[ -d "$root/usr/lib64" ]] && ln -s usr/lib64 "$root/lib64"
ln -s usr/lib "$root/lib"
for device in null urandom; do
    touch "$root/dev/$device"
    mount --bind "/dev/$device" "$root/dev/$device"
done
install -m 0644 "$3" "$root/etc/resolv.conf"
printf 'passwd: files\ngroup: files\nhosts: files dns\n' > "$root/etc/nsswitch.conf"
printf '127.0.0.1 localhost\n' > "$root/etc/hosts"
printf 'root:x:0:0::/root:/bin/false\nnobody:x:65534:65534::/nonexistent:/bin/false\nuser:x:1000:1000::/tmp:/bin/false\n' > "$root/etc/passwd"
printf 'root:x:0:\nnogroup:x:65534:\nuser:x:1000:\n' > "$root/etc/group"
lib="$root/usr/lib/vault-desktop-preview"
install -d -m 0755 "$lib" "$root/run/vault-updater"
install -m 0755 "$2" "$lib/vault-updater"
echo integrations > "$lib/variant"
chmod 0644 "$lib/variant"
install -m 0755 "$(command -v python3)" "$root/usr/bin/python3"
mkdir -p "$root/usr/lib/python3"
for dir in /usr/lib/python3.*; do
    mkdir -p "$root$dir"
    mount -o bind,ro "$dir" "$root$dir"
done
chroot "$root" /usr/lib/vault-desktop-preview/vault-updater service 2> "$root/tmp/service.log" &
service=$!
cat > "$root/tmp/ask.py" <<'PY'
import os
import socket
import struct
import sys
import time

def ask(command):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect("/run/vault-updater/control")
        pid, uid, gid = struct.unpack("3i", s.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        assert uid == 0, "the service isn't root"
        s.sendall(struct.pack("<I", len(command)) + command)
        size = struct.unpack("<I", s.recv(4))[0]
        data = b""
        while len(data) < size:
            data += s.recv(size - len(data))
        return dict(line.split("=", 1) for line in data.decode().splitlines() if "=" in line)

def wait_for(phase, seconds=60):
    status = {}
    for _ in range(seconds * 2):
        status = ask(b"status")
        if status.get("phase") == phase:
            return status
        time.sleep(0.5)
    raise AssertionError(status)

mode = sys.argv[1]
for _ in range(50):
    try:
        ask(b"status")
        break
    except OSError:
        time.sleep(0.2)
if mode == "user":
    os.setgid(1000)
    os.setuid(1000)
    status = ask(b"auto-install off")
    assert status.get("auto-install") == "1", status
    print("Refused a choice change from an ordinary user:", status)
elif mode == "nobody-proof":
    ask(b"check")
    status = wait_for("failed")
    assert status.get("failure") == "network", status
    print("No look without the unprivileged fetcher:", status)
else:
    ask(b"check")
    status = wait_for("idle")
    assert status.get("running") and status.get("failure") == "none", status
    print("A signed release read and checked; nothing newer:", status)
PY
if ! chroot "$root" /usr/bin/python3 -I /tmp/ask.py user ||
    ! chmod 0700 "$lib/vault-updater" ||
    ! chroot "$root" /usr/bin/python3 -I /tmp/ask.py nobody-proof ||
    ! chmod 0755 "$lib/vault-updater" ||
    ! chroot "$root" /usr/bin/python3 -I /tmp/ask.py root; then
    cat "$root/tmp/service.log" >&2
    exit 1
fi
kill "$service"
wait "$service" || true
cat "$root/tmp/service.log"
# The download folder is root's alone.
[[ "$(stat -c '%u %a' "$root/var/cache/vault-updater")" == "0 700" ]]
echo "Verified the Linux update service's look, socket and download folder."
ISOLATED
