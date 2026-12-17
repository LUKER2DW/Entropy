"""Real Mutter sessions in the disposable display of test-linux-gnome.py only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import subprocess
import time

import dbus
import dbus.mainloop.glib
import gi
from PIL import Image, ImageChops

gi.require_version('Gst', '1.0')
from gi.repository import GLib, Gst

CAST = 'org.gnome.Mutter.ScreenCast'
REMOTE = 'org.gnome.Mutter.RemoteDesktop'
BLOCK = 'vault-recording@entropy.local'


def wait_for(predicate, label):
    context = GLib.MainContext.default()
    deadline = time.monotonic() + 5
    while not predicate():
        if time.monotonic() > deadline:
            raise RuntimeError(f'Timed out waiting for {label}')
        context.iteration(False)
        time.sleep(.01)


def interface(bus, path, name, owner=CAST):
    return dbus.Interface(bus.get_object(owner, path), name)


def create(bus):
    path = interface(bus, '/org/gnome/Mutter/ScreenCast', CAST).CreateSession({})
    return interface(bus, path, CAST + '.Session')


def stream(bus, kind):
    session = create(bus)
    closed, nodes = [], []
    session.connect_to_signal('Closed', lambda: closed.append(True))
    props = {'is-recording': dbus.Boolean(kind == 'area')}
    if kind == 'area':
        path = session.RecordArea(400, 275, 700, 430, props)
    elif kind == 'window':
        path = session.RecordWindow(props)
    else:
        path = session.RecordMonitor('', props)
    source = interface(bus, path, CAST + '.Stream')
    source.connect_to_signal('PipeWireStreamAdded', nodes.append)
    session.Start()
    wait_for(lambda: nodes, f'{kind} PipeWire node')
    return session, closed, int(nodes[0])


def remote(bus):
    manager = interface(bus, '/org/gnome/Mutter/RemoteDesktop', REMOTE, REMOTE)
    return interface(bus, manager.CreateSession(), REMOTE + '.Session', REMOTE)


def blocked(bus, factory=create):
    try:
        session = factory(bus)
    except dbus.DBusException as error:
        if 'inhibited' in str(error):
            return True
        raise
    if factory is remote:
        session.Start()
    session.Stop()
    return False


@contextmanager
def frames(node):
    # No session manager or device discovery. Link only two ports on the
    # temporary daemon, using the node ID announced by this Mutter session.
    pipe = Gst.parse_launch(f'pipewiresrc path={node} ! videoconvert ! video/x-raw,format=RGB '
                            '! appsink name=sink sync=false max-buffers=90 drop=false')
    sink = pipe.get_by_name('sink')

    def link():
        ports = [obj for obj in json.loads(subprocess.check_output(['pw-dump'], timeout=3))
                 if obj['type'] == 'PipeWire:Interface:Port']
        output = [p['id'] for p in ports if p['info']['props']['node.id'] == node]
        inputs = [p['id'] for p in ports if p['info']['props']['port.direction'] == 'in']
        if not output or not inputs:
            return False
        if len(inputs) != 1 or len(output) != 1:
            raise RuntimeError('Unexpected ports on isolated PipeWire server')
        subprocess.run(['pw-link', str(output[0]), str(inputs[0])], check=True, timeout=3)
        return True

    # Some pipewiresrc versions wait for the link in the state transition.
    with ThreadPoolExecutor(max_workers=1) as worker:
        start = worker.submit(pipe.set_state, Gst.State.PLAYING)
        try:
            wait_for(link, 'PipeWire ports')
            if start.result(timeout=5) == Gst.StateChangeReturn.FAILURE:
                raise RuntimeError('PipeWire consumer failed')
            sample = sink.emit('try-pull-sample', 4 * Gst.SECOND)
            if not sample:
                raise RuntimeError('No PipeWire frame')
            yield image(sample), sink
        finally:
            pipe.set_state(Gst.State.NULL)


def image(sample):
    caps = sample.get_caps().get_structure(0)
    size = (caps.get_value('width'), caps.get_value('height'))
    buf = sample.get_buffer()
    pixels = buf.extract_dup(0, buf.get_size())
    picture = Image.frombytes('RGB', size, pixels, 'raw', 'RGB', len(pixels) // size[1])
    if size == (1500, 980):
        return picture.crop((400, 275, 1100, 705))
    return picture


def check(child, args, env):
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    Gst.init(None)
    extensions = interface(bus, '/org/gnome/Shell', 'org.gnome.Shell.Extensions', 'org.gnome.Shell')
    sessions = [stream(bus, kind) for kind in ('monitor', 'area', 'window')]
    for _, _, node in sessions:
        with frames(node) as (reference, _):
            if max(hi - lo for lo, hi in reference.getextrema()) < 100:
                raise RuntimeError('No usable PipeWire reference')
    # Check the documented side effect using only the test compositor.
    desktop = remote(bus)
    disconnected = []
    desktop.connect_to_signal('Closed', lambda: disconnected.append(True))
    desktop.Start()
    extensions.EnableExtension(BLOCK)
    wait_for(lambda: disconnected and all(closed for _, closed, _ in sessions),
             'all active sessions to close')
    if not blocked(bus) or not blocked(bus, remote):
        raise RuntimeError('New screen capture allowed')
    print('Verified GNOME inhibition during active recording, monitor and window sharing.')
    extensions.DisableExtension(BLOCK)
    wait_for(lambda: not blocked(bus) and not blocked(bus, remote), 'release on disable')
    child.kill()
    child.wait()
    time.sleep(.6)
    extensions.EnableExtension(BLOCK)
    time.sleep(.5)
    session, closed, node = stream(bus, 'monitor')
    with frames(node) as (empty, sink):
        with subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL) as second:
            try:
                wait_for(lambda: closed, 'inhibition on window creation')
                time.sleep(.5)
                if second.poll() is not None or not blocked(bus):
                    raise RuntimeError('Missing protection after reopening')
                while sample := sink.emit('try-pull-sample', Gst.SECOND // 10):
                    if ImageChops.difference(empty, image(sample)).getbbox():
                        raise RuntimeError('Window pixels reached a running share')
                if len(args) == 1:
                    with subprocess.Popen([*args, '--backup'], env=env, stdin=subprocess.DEVNULL) as rewind:
                        try:
                            time.sleep(1.5)
                            second.kill()
                            second.wait()
                            time.sleep(.6)
                            if rewind.poll() is not None or not blocked(bus):
                                raise RuntimeError('Closing one window released another')
                        finally:
                            rewind.kill()
                    print('Verified GNOME inhibition with the vault and Rewind together.')
            finally:
                second.kill()
    wait_for(lambda: not blocked(bus), 'release after closing the window')
    session, _, node = stream(bus, 'monitor')
    with frames(node) as (restored, _):
        if ImageChops.difference(empty, restored).getbbox():
            raise RuntimeError('Window pixels persisted after the last window closed')
    session.Stop()
    print('Verified GNOME protection on launch and release on disable and close.')
