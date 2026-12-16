"""Compare real Spectacle captures on a private KWin virtual output with and without the script."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import time

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]


def capture(env, output, command):
    with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL) as child:
        try:
            time.sleep(3)
            if child.poll() is not None:
                raise RuntimeError("test window exited before capture")
            subprocess.run(["spectacle", "-i", "-b", "-n", "-f", "-o", output],
                           env=env, check=True, timeout=12)
            if child.poll() is not None:
                raise RuntimeError("test window closed during capture")
        finally:
            child.kill()


def session(root, program, prompt, enabled):
    # Never inherit the real session bus, display, home or credential store.
    env = dict(os.environ, WAYLAND_DISPLAY="isolated", QT_QPA_PLATFORM="wayland",
               XDG_SESSION_TYPE="wayland", XDG_CURRENT_DESKTOP="KDE", SLINT_BACKEND="winit-software")
    with subprocess.Popen(["kwin_wayland", "--virtual", "--width", "1500", "--height", "980",
                           "--no-lockscreen", "--no-global-shortcuts", "--no-kactivities",
                           "--socket", "isolated"]) as kwin:
        try:
            for _ in range(100):
                if (root / "run/isolated").is_socket():
                    break
                if kwin.poll() is not None:
                    raise RuntimeError("KWin exited early")
                time.sleep(.1)
            time.sleep(1)
            loaded = subprocess.check_output(
                ["gdbus", "call", "--session", "--dest", "org.kde.KWin", "--object-path",
                 "/Scripting", "--method", "org.kde.kwin.Scripting.isScriptLoaded", "vault-capture"],
                text=True, timeout=8)
            if loaded.strip() != ("(true,)" if enabled else "(false,)"):
                raise RuntimeError("unexpected KWin script state")
            capture(env, root / "desktop.png", [program])
            capture(env, root / "prompt.png", [prompt])
        finally:
            kwin.terminate()
            try:
                kwin.wait(timeout=5)
            except subprocess.TimeoutExpired:
                kwin.kill()


def main():
    program = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/vault-desktop").resolve(strict=True)
    prompt = Path("target/debug/examples/linux_capture").resolve(strict=True)
    script = Path(sys.argv[2] if len(sys.argv) > 2 else "apps/desktop/linux/capture")
    with tempfile.TemporaryDirectory() as temp:
        for variant in ("reference", "protected"):
            root = Path(temp) / variant
            root.mkdir()
            (root / "run").mkdir(mode=0o700)
            (root / "config").mkdir()
            shutil.copytree(script, root / "share/kwin/scripts/vault-capture")
            if variant == "reference":
                (root / "config/kwinrc").write_text("[Plugins]\nvault-captureEnabled=false\n")
            env = dict(PATH="/usr/bin:/bin", HOME=str(root), LANG="C.UTF-8",
                       XDG_RUNTIME_DIR=str(root / "run"), XDG_CONFIG_HOME=str(root / "config"),
                       XDG_DATA_HOME=str(root / "share"), XDG_CACHE_HOME=str(root / "cache"),
                       VAULT_HOME=str(root / "state"), VAULT_TEST_CREDENTIALS=str(root / "credentials"),
                       VAULT_TEST_PLASMA="1", LIBGL_ALWAYS_SOFTWARE="1")
            subprocess.run(["dbus-run-session", "--", sys.executable, Path(__file__).resolve(),
                            "--session", root, program, prompt, variant], env=env, cwd=root,
                           timeout=55, check=True)
        for name in ("desktop.png", "prompt.png"):
            with Image.open(Path(temp) / "reference" / name) as reference, \
                    Image.open(Path(temp) / "protected" / name) as protected:
                if reference.size != protected.size or max(hi - lo for lo, hi in
                        reference.convert("RGB").getextrema()) < 100:
                    raise RuntimeError("invalid reference capture")
                if any(hi for _, hi in protected.convert("RGB").getextrema()):
                    raise RuntimeError(f"visible pixels in protected {name}")
                print(f"Verified {name} with and without exclusion at {reference.size}.")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--session"]:
        session(Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5] == "protected")
    else:
        main()
