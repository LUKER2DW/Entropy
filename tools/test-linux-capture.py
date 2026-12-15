"""Exercise a niri capture rule under Xvfb, with an empty, disposable desktop."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from PIL import Image


def wait_for(check, proc):
    for _ in range(150):
        if proc.poll() is not None:
            raise RuntimeError("test process exited early")
        if result := check():
            return result
        time.sleep(0.1)
    raise TimeoutError("desktop did not become ready")


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def capture(niri, program, root, rule):
    root.mkdir(mode=0o700)
    run = root / "run"
    run.mkdir(mode=0o700)
    config = root / "config.kdl"
    config.write_text("animations { off; }\n" + rule, encoding="utf-8")
    env = dict(os.environ, HOME=str(root), XDG_RUNTIME_DIR=str(run),
               XDG_CONFIG_HOME=str(root / "config"), XDG_DATA_HOME=str(root / "data"),
               VAULT_HOME=str(root / "vault"), VAULT_TEST_CREDENTIALS=str(root / "test-store"),
               XDG_SESSION_TYPE="x11", LIBGL_ALWAYS_SOFTWARE="1")
    for key in ["NIRI_SOCKET", "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "VAULT_FILE", "VAULT_ALLOW_CAPTURE"]:
        env.pop(key, None)
    compositor = subprocess.Popen([niri, "-c", config], env=env)
    try:
        socket = wait_for(lambda: next(run.glob("niri.*.sock"), None), compositor)
        display = next(path.name for path in run.glob("wayland-*") if path.is_socket())
        env.update(WAYLAND_DISPLAY=display, XDG_SESSION_TYPE="wayland", NIRI_SOCKET=str(socket),
                   SLINT_BACKEND="winit-software")
        env.pop("DISPLAY", None)

        def msg(*args):
            return subprocess.check_output([niri, "msg", *args], env=env, timeout=5)

        # Give the child only this desktop, an empty home and no network.
        # A private /run also avoids Slint's WSLg-specific X11 fallback.
        app = subprocess.Popen([
            "bwrap", "--unshare-user", "--unshare-pid", "--unshare-net", "--die-with-parent",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--ro-bind", "/etc", "/etc", "--proc", "/proc", "--dev", "/dev",
            "--tmpfs", "/run", "--tmpfs", "/tmp", "--bind", root, root,
            "--ro-bind", program, "/app/vault-desktop", "--chdir", root,
            "--", "/app/vault-desktop",
        ], env=env)
        try:
            def active_window():
                return next(iter(json.loads(msg("-j", "windows"))), None)
            window = wait_for(active_window, app)
            if window["app_id"] != "vault-desktop":
                raise RuntimeError("unexpected window identity")
            # Let the software renderer paint the empty onboarding form.
            time.sleep(1)
            shot = root / "window.png"
            msg("action", "screenshot-window", "--id", str(window["id"]), "--path", str(shot))
            wait_for(lambda: shot.exists() and shot.stat().st_size, app)
            with Image.open(shot) as image:
                rgb = image.convert("RGB")
                return rgb.size, rgb.getextrema()
        finally:
            stop(app)
    finally:
        stop(compositor)


def main():
    niri = shutil.which("niri")
    if not niri:
        raise SystemExit("niri is required on PATH")
    program = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/vault-desktop").resolve(strict=True)
    rule = Path("apps/desktop/linux/capture.kdl").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as temp:
        size, baseline = capture(niri, program, Path(temp) / "reference", "")
        blocked_size, blocked = capture(niri, program, Path(temp) / "protected", rule)
        if size != blocked_size or min(size) < 200 or max(hi - lo for lo, hi in baseline) < 100:
            raise RuntimeError(f"invalid baseline {size} {baseline}")
        if any(hi != 0 for _, hi in blocked):
            raise RuntimeError(f"visible pixels in automatic capture {blocked}")
        print(f"Verified {size} window. Baseline {baseline}, protected {blocked}.")


if __name__ == "__main__":
    main()
