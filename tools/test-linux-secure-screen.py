"""Exercise the Linux secure screen in disposable compositors under Xvfb: niri (the layer
shell, and the window mode forced) and GNOME's Mutter (no layer shell: the window mode).

Run from the repository root, inside an X server for the compositors' own windows:

    cargo build -p vault-platform --features linux-prompt --example secure_screen
    xvfb-run -a -s "-screen 0 1280x800x24" python3 tools/test-linux-secure-screen.py \
        target/debug/examples/secure_screen [--keep DIR]

It needs niri (on PATH or in $NIRI), mutter (skipped when missing), dbus-run-session, libX11
and libXtst (keys are sent through the X test extension to the compositor's window, which
hands them to the focused Wayland surface), and Pillow. It types only test values, and the
program never prints what was typed.

Checks: on niri the screen is an overlay layer surface with the keyboard exclusively; on
each compositor the keys typed reach it and Enter returns exactly them; the dots and F8's
characters are drawn; Esc and the Super key cancel; another program's surface taking the
keyboard ends it as "away" (or never gets the keyboard); niri's capture rule keeps it out of
screenshots. --keep copies the screenshots for review.
"""
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from PIL import Image, ImageChops, ImageGrab

NAMESPACE = "vault-secure-screen"
FONT = Path("apps/desktop/ui/fonts/JetBrainsMono-Regular.ttf")
TYPED = "test pass 42"
RULE = """
layer-rule {
    match namespace="^vault-secure-screen$"
    block-out-from "screen-capture"
}
"""


class Keyboard:
    """Key presses through XTEST on the X server niri's window is on."""

    def __init__(self):
        self.x11 = ctypes.CDLL("libX11.so.6")
        self.xtst = ctypes.CDLL("libXtst.so.6")
        self.x11.XOpenDisplay.restype = ctypes.c_void_p
        self.x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
        self.x11.XStringToKeysym.restype = ctypes.c_ulong
        self.x11.XStringToKeysym.argtypes = [ctypes.c_char_p]
        self.x11.XKeysymToKeycode.restype = ctypes.c_ubyte
        self.x11.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        self.x11.XFlush.argtypes = [ctypes.c_void_p]
        self.xtst.XTestFakeKeyEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
        self.xtst.XTestFakeMotionEvent.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_ulong]
        self.display = self.x11.XOpenDisplay(None)
        if not self.display:
            raise RuntimeError("no X display for niri's window")

    def point(self, x, y):
        """The pointer over (x, y), and the keyboard's focus on niri's window: the top
        window of the screen (there is no window manager to give it)."""
        self.xtst.XTestFakeMotionEvent(self.display, -1, x, y, 0)
        window = ctypes.c_ulong
        self.x11.XDefaultRootWindow.restype = window
        self.x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
        self.x11.XQueryTree.argtypes = [ctypes.c_void_p, window, ctypes.POINTER(window), ctypes.POINTER(window),
                                        ctypes.POINTER(ctypes.POINTER(window)), ctypes.POINTER(ctypes.c_uint)]
        self.x11.XSetInputFocus.argtypes = [ctypes.c_void_p, window, ctypes.c_int, ctypes.c_ulong]
        self.x11.XFree.argtypes = [ctypes.c_void_p]
        root, parent = window(), window()
        children = ctypes.POINTER(window)()
        count = ctypes.c_uint()
        top = self.x11.XDefaultRootWindow(self.display)
        if self.x11.XQueryTree(self.display, top, ctypes.byref(root), ctypes.byref(parent),
                               ctypes.byref(children), ctypes.byref(count)) and count.value:
            top = children[count.value - 1]
            self.x11.XFree(children)
        # RevertToParent, CurrentTime.
        self.x11.XSetInputFocus(self.display, top, 2, 0)
        self.x11.XFlush(self.display)
        time.sleep(0.1)

    def _send(self, name, down):
        code = self.x11.XKeysymToKeycode(self.display, self.x11.XStringToKeysym(name.encode()))
        if not code:
            raise RuntimeError(f"no key for {name}")
        self.xtst.XTestFakeKeyEvent(self.display, code, 1 if down else 0, 0)
        self.x11.XFlush(self.display)
        time.sleep(0.02)

    def key(self, name):
        self._send(name, True)
        self._send(name, False)
        time.sleep(0.05)

    def type(self, text):
        for c in text:
            self.key({" ": "space"}.get(c, c))


def wait_for(check, proc, what):
    for _ in range(200):
        if proc.poll() is not None:
            raise RuntimeError(f"exited early while waiting for {what}")
        if result := check():
            return result
        time.sleep(0.05)
    raise TimeoutError(what)


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


class Session:
    """A niri compositor of its own, with an empty home, in niri's X11 window. `window`: the
    screen asked to use full-screen windows (the mode for compositors without a layer shell)."""

    def __init__(self, niri, root, rule="", window=False):
        self.niri = niri
        self.window = window
        root.mkdir(mode=0o700)
        run = root / "run"
        run.mkdir(mode=0o700)
        config = root / "config.kdl"
        config.write_text("animations { off; }\nhotkey-overlay { skip-at-startup; }\n" + rule, encoding="utf-8")
        self.root = root
        self.env = dict(os.environ, HOME=str(root), XDG_RUNTIME_DIR=str(run),
                        XDG_CONFIG_HOME=str(root / "config"), XDG_DATA_HOME=str(root / "data"))
        for key in ["NIRI_SOCKET", "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "VAULT_SECURE_SCREEN"]:
            self.env.pop(key, None)
        self.compositor = subprocess.Popen([niri, "-c", str(config)], env=self.env,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        socket = wait_for(lambda: next(run.glob("niri.*.sock"), None), self.compositor, "niri's socket")
        display = wait_for(lambda: next((p.name for p in run.glob("wayland-*") if p.is_socket()), None),
                           self.compositor, "the Wayland socket")
        self.env.update(WAYLAND_DISPLAY=display, NIRI_SOCKET=str(socket))
        if window:
            self.env["VAULT_SECURE_SCREEN"] = "window"
        self.env.pop("DISPLAY", None)
        self.shots = 0

    def msg(self, *args):
        return subprocess.check_output([self.niri, "msg", *args], env=self.env, timeout=5)

    def layers(self):
        return [layer for layer in json.loads(self.msg("-j", "layers")) if layer.get("namespace") == NAMESPACE]

    def windows(self):
        return [w for w in json.loads(self.msg("-j", "windows")) if w.get("app_id") == "vault-desktop"]

    def showing(self):
        return self.windows() if self.window else self.layers()

    def prompt(self, program):
        before = len(self.showing())
        proc = start(program, self.env)
        wait_for(lambda: len(self.showing()) > before, proc, "the secure screen")
        time.sleep(0.4)
        return proc

    def shot(self, name):
        self.shots += 1
        path = self.root / f"{self.shots:02}-{name}.png"
        self.msg("action", "screenshot-screen", "--show-pointer", "false", "--path", str(path))
        for _ in range(100):
            if path.exists() and path.stat().st_size:
                break
            time.sleep(0.05)
        time.sleep(0.1)
        with Image.open(path) as image:
            return path, image.convert("RGB")

    def close(self):
        stop(self.compositor)


class Mutter:
    """GNOME's compositor nested in its own X11 window, with an empty home and its own session
    bus. It has no layer shell, so the screen shows as full-screen windows."""

    def __init__(self, root):
        root.mkdir(mode=0o700)
        run = root / "run"
        run.mkdir(mode=0o700)
        self.root = root
        self.env = dict(os.environ, HOME=str(root), XDG_RUNTIME_DIR=str(run),
                        XDG_CONFIG_HOME=str(root / "config"), XDG_DATA_HOME=str(root / "data"),
                        MUTTER_DEBUG_DUMMY_MODE_SPECS="1024x768")
        for key in ["WAYLAND_DISPLAY", "WAYLAND_SOCKET", "VAULT_SECURE_SCREEN", "DBUS_SESSION_BUS_ADDRESS"]:
            self.env.pop(key, None)
        self.compositor = subprocess.Popen(
            ["dbus-run-session", "--", "mutter", "--nested", "--wayland", "--no-x11",
             "--wayland-display", "vault-test"],
            env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_for(lambda: (run / "vault-test").is_socket(), self.compositor, "Mutter's Wayland socket")
        time.sleep(1.0)
        self.display = self.env["DISPLAY"]
        self.env["WAYLAND_DISPLAY"] = "vault-test"
        self.env.pop("DISPLAY", None)
        self.shots = 0

    def prompt(self, program):
        proc = start(program, self.env)
        time.sleep(1.5)
        if proc.poll() is not None:
            raise RuntimeError(f"the screen ended at once: {ended(proc)}")
        return proc

    def shot(self, name):
        self.shots += 1
        path = self.root / f"{self.shots:02}-{name}.png"
        image = ImageGrab.grab(xdisplay=self.display).convert("RGB")
        image.save(path)
        return path, image

    def close(self):
        stop(self.compositor)


def start(program, env):
    """The test program, once it has said the screen is available."""
    proc = subprocess.Popen([str(program), str(FONT.resolve()), TYPED], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert proc.stdout is not None and proc.stderr is not None
    line = proc.stdout.readline().strip()
    if line != "available true":
        raise RuntimeError(f"the screen isn't available: {line!r} {proc.stderr.read()}")
    return proc

def changed(before, after):
    """How many pixels differ clearly between two pictures (the cursor's blink alone is a
    bar of about 50)."""
    difference = ImageChops.difference(before, after).convert("L")
    return sum(1 for value in difference.getdata() if value > 40)  # type: ignore[union-attr]


def brightest(image):
    """The highest value of any channel in an RGB picture."""
    bands = image.getextrema()
    return max(high for _, high in bands)  # type: ignore[union-attr]


def ended(proc):
    out, err = proc.communicate(timeout=10)
    lines = out.strip().splitlines()
    if not lines:
        raise RuntimeError(f"no answer: {err}")
    return lines[-1]


FAILED = []


def check(condition, what):
    """Records a failed check and goes on, so one run shows every result."""
    print(f"{'ok ' if condition else 'FAIL'} {what}")
    if not condition:
        FAILED.append(what)


def common(session, keys, program, label):
    """Typing, F8, Enter, Esc, the Super key and another surface taking the keyboard, on one
    compositor."""
    prompt = session.prompt(program)
    keys.point(512, 384)
    _, empty = session.shot("empty")
    check(brightest(empty) > 0, f"{label}: the prompt's words are drawn")
    keys.type(TYPED)
    time.sleep(0.3)
    _, dots = session.shot("dots")
    check(changed(empty, dots) > 300, f"{label}: typing draws dots ({changed(empty, dots)} pixels)")
    keys.key("F8")
    time.sleep(0.3)
    _, shown = session.shot("shown")
    check(changed(dots, shown) > 300, f"{label}: F8 shows the characters ({changed(dots, shown)} pixels)")
    keys.key("Return")
    answer = ended(prompt)
    check(answer == f"typed match {len(TYPED)}", f"{label}: Enter returns exactly what was typed ({answer})")
    if hasattr(session, "showing"):
        check(not session.showing(), f"{label}: the screen is gone after Enter")

    prompt = session.prompt(program)
    keys.type("abc")
    keys.key("Escape")
    check(ended(prompt) == "cancelled", f"{label}: Esc cancels")

    # The Super key cancels, or the compositor keeps it for itself (GNOME: the overview,
    # which takes the focus and so ends the prompt as away; Mutter alone: nothing, and Esc
    # still cancels).
    prompt = session.prompt(program)
    keys.key("Super_L")
    time.sleep(1.0)
    if prompt.poll() is None:
        keys.key("Escape")
        answer = ended(prompt)
        check(answer == "cancelled", f"{label}: the compositor keeps the Super key, and Esc still cancels ({answer})")
    else:
        answer = ended(prompt)
        check(answer in ("cancelled", "away"), f"{label}: the Super key ends the prompt ({answer})")

    # Another program's surface: either the screen keeps the keyboard and the other gets none,
    # or the screen loses it and ends as away, keeping nothing.
    first = session.prompt(program)
    keys.type("abc")
    second = start(program, session.env)
    for _ in range(100):
        if first.poll() is not None or second.poll() is not None:
            break
        time.sleep(0.05)
    if second.poll() is not None:
        other = ended(second)
        check(other.startswith("failed"),
              f"{label}: another program's surface gets no keyboard while the screen shows ({other})")
        keys.key("Escape")
        check(ended(first) == "cancelled", f"{label}: the screen kept the keyboard and still takes Esc")
    elif first.poll() is not None:
        check(ended(first) == "away", f"{label}: the screen that lost the keyboard ends as away")
        time.sleep(0.4)
        keys.key("Escape")
        check(ended(second) == "cancelled", f"{label}: the surface that took the keyboard takes Esc")
    else:
        check(False, f"{label}: a second surface left both waiting")
        stop(first)
        stop(second)


def main():
    args = sys.argv[1:]
    keep = None
    if "--keep" in args:
        at = args.index("--keep")
        keep = Path(args[at + 1])
        del args[at:at + 2]
    program = Path(args[0] if args else "target/debug/examples/secure_screen").resolve(strict=True)
    niri = os.environ.get("NIRI") or shutil.which("niri")
    if not niri:
        raise SystemExit("niri is required (PATH or $NIRI)")
    keys = Keyboard()
    with tempfile.TemporaryDirectory() as temp:
        session = Session(niri, Path(temp) / "layer")
        try:
            prompt = session.prompt(program)
            layer = session.layers()[0]
            print("layer", json.dumps(layer))
            check(str(layer.get("layer", "")).lower() == "overlay", "niri: the screen is on the overlay layer")
            check(str(layer.get("keyboard_interactivity", "")).lower() == "exclusive",
                  "niri: the screen holds the keyboard exclusively")
            keys.point(512, 384)
            keys.key("Escape")
            ended(prompt)
            common(session, keys, program, "niri")
        finally:
            session.close()

        session = Session(niri, Path(temp) / "window", window=True)
        try:
            prompt = session.prompt(program)
            window = session.windows()[0]
            print("window", json.dumps({k: window.get(k) for k in ["title", "app_id", "is_focused"]}))
            check(window.get("is_focused") is True, "niri window mode: the full-screen window has the focus")
            keys.point(512, 384)
            keys.key("Escape")
            ended(prompt)
            common(session, keys, program, "niri window mode")
        finally:
            session.close()

        session = Session(niri, Path(temp) / "rule", RULE)
        try:
            prompt = session.prompt(program)
            keys.point(512, 384)
            keys.type("abc")
            keys.key("F8")
            time.sleep(0.3)
            _, blocked = session.shot("blocked")
            check(brightest(blocked) == 0, "niri: the capture rule keeps the screen out of screenshots")
            keys.key("Escape")
            check(ended(prompt) == "cancelled", "niri: Esc cancels under the rule")
        finally:
            session.close()

        if shutil.which("mutter") and shutil.which("dbus-run-session"):
            session = Mutter(Path(temp) / "mutter")
            try:
                common(session, keys, program, "GNOME Mutter")
            finally:
                session.close()
        else:
            print("skip GNOME Mutter: mutter or dbus-run-session missing")

        if keep:
            keep.mkdir(parents=True, exist_ok=True)
            for path in Path(temp).glob("*/*.png"):
                shutil.copy(path, keep / f"{path.parent.name}-{path.name}")
            print(f"screenshots in {keep}")
    if FAILED:
        raise SystemExit(f"{len(FAILED)} checks failed")


if __name__ == "__main__":
    main()