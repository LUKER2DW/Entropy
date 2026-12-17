"""Run the real CLI agent against a disposable logind and vault."""
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

SERVICE = 'org.freedesktop.login1'
ROOT = '/org/freedesktop/login1'
SESSION = ROOT + '/session/test'
CLI = Path('target/debug/vault').resolve(strict=True)


class Manager(dbus.service.Object):
    subscribed = threading.Event()

    @dbus.service.method(SERVICE + '.Manager', in_signature='u', out_signature='o')
    def GetSessionByPID(self, pid):
        return SESSION

    @dbus.service.method(SERVICE + '.Manager', in_signature='ssss', out_signature='h')
    def Inhibit(self, what, who, why, mode):
        with open('/dev/null', 'rb') as handle:
            self.subscribed.set()
            return dbus.types.UnixFd(handle.fileno())

    @dbus.service.signal(SERVICE + '.Manager', signature='b')
    def PrepareForSleep(self, sleeping):
        pass


class Session(dbus.service.Object):
    @dbus.service.signal(SERVICE + '.Session', signature='')
    def Lock(self):
        pass


def exercise(root, manager, session):
    password = (secrets.token_urlsafe(32) + '\n').encode()
    env = dict(HOME=str(root), XDG_RUNTIME_DIR=str(root), VAULT_HOME=str(root / 'state'),
               VAULT_TEST_CREDENTIALS=str(root / 'credentials'), VAULT_TEST_NO_APP='1',
               DBUS_SYSTEM_BUS_ADDRESS=os.environ['DBUS_SESSION_BUS_ADDRESS'],
               PATH='/usr/bin:/bin')

    def run(*args, stdin=b''):
        flags = ['--password-stdin'] if stdin else []
        return subprocess.run([CLI, '--vault', root / 'test.vault', *flags, *args],
                              env=env, input=stdin, stdout=subprocess.PIPE,
                              check=True, timeout=15).stdout

    limited = subprocess.run(['prlimit', '--memlock=0:0', '--', CLI, '--help'],
                             env=env, capture_output=True, timeout=5)
    if limited.returncode == 0 or b'locked memory limit' not in limited.stderr:
        raise RuntimeError('CLI ran without a key shield')
    # No session bus or keyring. Supply the disposable kit key on stdin.
    kit = run('init', '--kdf-target-ms', '50', '--kdf-memory-mib', '64', stdin=password)
    key, = [line.split(b':', 1)[1].strip() for line in kit.splitlines()
            if line.strip().startswith(b'Secret Key:')]
    for event in (session.Lock, lambda: manager.PrepareForSleep(True)):
        manager.subscribed.clear()
        run('unlock', '--read-only', stdin=key + b'\n' + password)
        if not manager.subscribed.wait(5):
            raise RuntimeError('Agent did not subscribe to logind')
        run('list')
        endpoint, = (root / 'vault').glob('agent-*.sock')
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(4)
            peer.connect(str(endpoint))
            # Start a request and keep the socket open across the lock.
            peer.sendall(b'\x10')
            time.sleep(.25)
            event()
            try:
                if peer.recv(1):
                    raise RuntimeError('Agent answered after session revocation')
            except ConnectionResetError:
                pass
            deadline = time.monotonic() + 3
            while endpoint.exists():
                if time.monotonic() > deadline:
                    raise RuntimeError('Agent survived session revocation')
                time.sleep(.05)
    print('Verified CLI memory requirement, lock and suspend with an incomplete request.')


def main():
    address = os.environ.get('DBUS_SESSION_BUS_ADDRESS', '')
    if not address.startswith(('unix:path=/tmp/', 'unix:abstract=/tmp/')):
        raise SystemExit('Use dbus-run-session on a private bus')
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    name = dbus.service.BusName(SERVICE, bus, do_not_queue=True)
    manager = Manager(name, ROOT)
    session = Session(name, SESSION)
    loop = GLib.MainLoop()
    worker = threading.Thread(target=loop.run, daemon=True)
    worker.start()
    try:
        with tempfile.TemporaryDirectory() as temp:
            exercise(Path(temp), manager, session)
    finally:
        loop.quit()
        worker.join(timeout=2)


if __name__ == '__main__':
    main()
