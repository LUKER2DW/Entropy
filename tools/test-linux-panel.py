"""Check the StatusNotifierItem menu on a disposable Xvfb display and D-Bus."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import threading
import time

import dbus
import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib


class Panel(dbus.service.Object):
    def __init__(self, bus):
        self.registered = None
        self.owner = dbus.service.BusName("org.kde.StatusNotifierWatcher", bus, do_not_queue=True)
        super().__init__(self.owner, "/StatusNotifierWatcher")

    @dbus.service.method("org.kde.StatusNotifierWatcher", in_signature="s", out_signature="")
    def RegisterStatusNotifierItem(self, name):
        self.registered = str(name)

    @dbus.service.method("org.freedesktop.DBus.Properties", in_signature="ss", out_signature="v")
    def Get(self, interface, name):
        if interface == "org.kde.StatusNotifierWatcher" and name == "IsStatusNotifierHostRegistered":
            return dbus.Boolean(True)
        raise dbus.DBusException("Unknown property")


def main():
    if os.environ.get("VAULT_TEST_XVFB") != "1" or not os.environ.get("DBUS_SESSION_BUS_ADDRESS", "").startswith("unix:path=/tmp/"):
        raise SystemExit("Run with VAULT_TEST_XVFB=1 xvfb-run -a dbus-run-session -- /usr/bin/python3 tools/test-linux-panel.py")
    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    panel = Panel(bus)
    loop = GLib.MainLoop()
    # RegisterStatusNotifierItem is followed by property requests from ksni.
    # Keep servicing them while the client below waits for menu results.
    service = threading.Thread(target=loop.run, daemon=True)
    service.start()
    program = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/vault-desktop").resolve(strict=True)
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, HOME=home, XDG_RUNTIME_DIR=home, XDG_CONFIG_HOME=home,
                   XDG_DATA_HOME=home, VAULT_HOME=home + "/state", VAULT_LANG="en",
                   SLINT_BACKEND="winit-software", VAULT_TEST_CREDENTIALS=home + "/credentials")
        for key in ["WAYLAND_DISPLAY", "WAYLAND_SOCKET", "VAULT_FILE"]:
            env.pop(key, None)
        app = subprocess.Popen([program], env=env)
        try:
            deadline = time.monotonic() + 12
            while not panel.registered and time.monotonic() < deadline and app.poll() is None:
                time.sleep(0.02)
            if not panel.registered:
                raise RuntimeError("The desktop did not register with the panel")
            item = bus.get_object(panel.registered, "/StatusNotifierItem")
            prop = dbus.Interface(item, "org.freedesktop.DBus.Properties")
            if prop.Get("org.kde.StatusNotifierItem", "Id") != "vault-desktop":
                raise RuntimeError("Incorrect tray identity")
            menu = dbus.Interface(bus.get_object(panel.registered, "/MenuBar"), "com.canonical.dbusmenu")
            _, layout = menu.GetLayout(0, -1, ["label"])
            actions = {str(child[1]["label"]): child[0] for child in layout[2]}
            if set(actions) != {"Open Entropy", "Lock now", "Quit"}:
                raise RuntimeError("Unexpected tray actions")
            for command in ["--search", "--lock"]:
                subprocess.run([program, command], check=True, timeout=4, env=env)
            for label in ["Open Entropy", "Lock now", "Quit"]:
                menu.Event(actions[label], "clicked", dbus.Int32(0, variant_level=1), dbus.UInt32(0))
            if app.wait(timeout=6) != 0:
                raise RuntimeError("Tray quit failed")
            print("Tray registration, menu, search, lock and quit passed.")
        finally:
            loop.quit()
            service.join(timeout=3)
            if app.poll() is None:
                app.kill()
                app.wait()


if __name__ == "__main__":
    main()
