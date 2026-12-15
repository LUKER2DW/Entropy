"""Prepare the optional x64 backup engine for a desktop build. No runtime downloads."""
import argparse
import bz2
import hashlib
import io
from pathlib import Path
import sys
import tempfile
import urllib.request
import zipfile

VERSION = "0.20.0"
BUILDS = {
    "windows": ("windows_amd64.zip", "bba9061c3dce081701ab353ec8cb73a78be73b71a538aad560f2d1067602b7fe",
                "2683eb2b061f11568b9132ac0242f183ba4b3a0ed7630f1186a57e889c82a0e2"),
    "linux": ("linux_amd64.bz2", "0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7",
              "c109579d3a1a4d26094bef5400ac5645fceb1043414c05f51b8fb48272001c72"),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--platform", choices=BUILDS, default="windows" if sys.platform == "win32" else "linux")
    args = parser.parse_args()
    suffix, compressed, digest = BUILDS[args.platform]
    url = f"https://github.com/restic/restic/releases/download/v{VERSION}/restic_{VERSION}_{suffix}"
    windows = args.platform == "windows"
    destination = args.directory / ("vault-backup-engine.exe" if windows else "vault-backup-engine")
    if destination.is_file() and hashlib.sha256(destination.read_bytes()).hexdigest() == digest:
        return
    with urllib.request.urlopen(url, timeout=90) as response:
        raw = response.read(16_000_000)
    if hashlib.sha256(raw).hexdigest() != compressed:
        raise SystemExit("Unexpected backup engine package digest")
    if windows:
        with zipfile.ZipFile(io.BytesIO(raw)) as package:
            binary = package.read(f"restic_{VERSION}_windows_amd64.exe")
    else:
        binary = bz2.decompress(raw)
    if hashlib.sha256(binary).hexdigest() != digest:
        raise SystemExit("Unexpected backup engine digest")
    args.directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.directory) as temporary:
        staged = Path(temporary) / destination.name
        staged.write_bytes(binary)
        staged.chmod(0o755)
        staged.replace(destination)


if __name__ == "__main__":
    main()
