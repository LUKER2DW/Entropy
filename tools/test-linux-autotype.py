"""Exercise auto-type on Wayland in a disposable niri session under Xvfb.

Run from the repository root:

    cargo build -p vault-platform --features linux-autotype --example autotype
    xvfb-run -a -s "-screen 0 1280x800x24" python3 tools/test-linux-autotype.py \
        target/debug/examples/autotype

It needs niri (on PATH or in $NIRI) and Python's GTK 3 bindings (python3-gi). Two GTK windows
stand in for a program to sign in to (a username and a password field) and for the app
itself (the app's own app ID). Only test values are typed.

Checks: the window behind the app's is the one chosen, never the app's own; the username,
Tab and password land in the program's two fields; with no other window, nothing is typed.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

TARGET = r'''
import gi, json, sys
gi.require_version("Gtk", "3.0")
from gi.repository import Gdk, GLib, Gtk
GLib.set_prgname(sys.argv[1])
window = Gtk.Window(title=sys.argv[2])
box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
user, password = Gtk.Entry(), Gtk.Entry()
box.add(user); box.add(password); window.add(box)
window.connect("destroy", Gtk.main_quit)
import os
if os.environ.get("AUTOTYPE_DEBUG"):
    window.connect("key-press-event", lambda w, e: print("key", Gdk.keyval_name(e.keyval), e.hardware_keycode, file=sys.stderr) or False)
def command(source, condition):
    line = sys.stdin.readline()
    if not line or line.strip() == "dump":
        print(json.dumps({"user": user.get_text(), "password": password.get_text()}), flush=True)
        Gtk.main_quit()
        return False
    return True
GLib.io_add_watch(sys.stdin, GLib.IO_IN | GLib.IO_HUP, command)
window.show_all()
user.grab_focus()
print("ready", flush=True)
Gtk.main()
'''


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


FAILED = []


def check(condition, what):
    print(f"{'ok ' if condition else 'FAIL'} {what}")
    if not condition:
        FAILED.append(what)


def main():
    program = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/examples/autotype").resolve(strict=True)
    niri = os.environ.get("NIRI") or shutil.which("niri")
    if not niri:
        raise SystemExit("niri is required (PATH or $NIRI)")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        run = root / "run"
        run.mkdir(mode=0o700)
        config = root / "config.kdl"
        config.write_text("animations { off; }\nhotkey-overlay { skip-at-startup; }\n", encoding="utf-8")
        env = dict(os.environ, HOME=str(root), XDG_RUNTIME_DIR=str(run),
                   XDG_CONFIG_HOME=str(root / "config"), XDG_DATA_HOME=str(root / "data"),
                   GDK_BACKEND="wayland", NO_AT_BRIDGE="1")
        for key in ["NIRI_SOCKET", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"]:
            env.pop(key, None)
        niri_proc = subprocess.Popen([niri, "-c", str(config)], env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs = [niri_proc]
        try:
            wait_for(lambda: next(run.glob("niri.*.sock"), None), niri_proc, "niri's socket")
            display = wait_for(lambda: next((p.name for p in run.glob("wayland-*") if p.is_socket()), None),
                               niri_proc, "the Wayland socket")
            env["WAYLAND_DISPLAY"] = display
            env.pop("DISPLAY", None)

            def window(app_id, title):
                proc = subprocess.Popen([sys.executable, "-c", TARGET, app_id, title], env=env, text=True,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                procs.append(proc)
                line = proc.stdout.readline().strip()
                if line != "ready":
                    raise RuntimeError(f"no window: {line!r} {proc.stderr.read()}")
                time.sleep(0.5)
                return proc

            typer = subprocess.Popen([str(program)], env=env, text=True,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            procs.append(typer)
            check(typer.stdout.readline().strip() == "available true", "niri offers the window list and a virtual keyboard")

            def ask():
                typer.stdin.write("go\n")
                typer.stdin.flush()
                first = typer.stdout.readline().strip()
                if not first.startswith("target "):
                    return first, ""
                return first, typer.stdout.readline().strip()

            target = window("autotype-target", "Sign in to Example")
            own = window("vault-desktop", "Entropy")
            chosen, result = ask()
            check(chosen == "target Sign in to Example", f"the window behind the app's is chosen ({chosen})")
            check(result == "typed", f"the login is typed ({result})")
            time.sleep(0.5)
            target.stdin.write("dump\n")
            target.stdin.flush()
            fields = json.loads(target.stdout.readline())
            if os.environ.get("AUTOTYPE_DEBUG"):
                target.wait(timeout=5); print(target.stderr.read(), file=sys.stderr)
            check(fields == {"user": "test-user", "password": "test pass 42"},
                  f"the username, Tab and password land in the two fields ({'right' if fields.get('user') == 'test-user' else fields})")
            time.sleep(0.5)
            chosen, _ = ask()
            check(chosen == "no window", f"with only the app's own window, nothing is typed ({chosen})")
            own.stdin.write("dump\n")
            own.stdin.flush()
            check(json.loads(own.stdout.readline()) == {"user": "", "password": ""},
                  "nothing ever lands in the app's own window")
        finally:
            for proc in reversed(procs):
                stop(proc)
    if FAILED:
        raise SystemExit(f"{len(FAILED)} checks failed")


if __name__ == "__main__":
    main()
