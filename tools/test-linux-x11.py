"""Check the desktop and Rewind covers on disposable Xvfb displays only."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from PIL import ImageGrab, ImageChops
from Xlib import X, XK, display
from Xlib.ext import xtest


def check(program, backup):
    server = display.Display()
    root = server.screen().root

    def frame():
        return ImageGrab.grab(xdisplay=os.environ['DISPLAY']).convert('RGB')

    def focus(window):
        window.set_input_focus(X.RevertToParent, X.CurrentTime)
        server.sync()
        time.sleep(.25)

    def wait_for(condition, message, timeout=8):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if child.poll() is not None:
                raise RuntimeError('Window exited unexpectedly')
            if condition():
                return
            time.sleep(.1)
        raise RuntimeError(message)

    args = [program] + (['--backup'] if backup else [])
    with subprocess.Popen(args, stdin=subprocess.DEVNULL) as child:
        try:
            windows = []

            def mapped():
                for window in root.query_tree().children:
                    if window.get_attributes().map_state == X.IsViewable and window.get_geometry().width > 400:
                        windows.append(window)
                        return True
                return False

            wait_for(mapped, 'No mapped window')
            window = windows[0]
            size = window.get_geometry()
            # The yellow reveal button is the only large accent below the centre.
            def button():
                image = frame().crop((0, size.height // 2, size.width, size.height))
                red, _, blue = image.split()
                box = ImageChops.subtract(red, blue).point(
                    lambda p: 255 if p > 115 else 0).getbbox()
                return box if box and box[2] - box[0] > 100 and 25 < box[3] - box[1] < 60 else None

            wait_for(button, 'Missing initial X11 cover')
            left, top, right, bottom = button()
            x, y = (left + right) // 2, size.height // 2 + (top + bottom) // 2
            # The reference is the settled cover: the pointer away from its buttons (Xvfb
            # starts it in the middle of the screen) and no hover or layout change in flight.
            xtest.fake_input(server, X.MotionNotify, x=1400, y=950)
            server.sync()
            settled = []

            def steady():
                image = frame()
                if settled and settled[-1].tobytes() == image.tobytes():
                    return True
                settled[:] = [image]
                time.sleep(.5)
                return False

            wait_for(steady, 'The X11 cover never settled')
            reference = settled[-1]
            covered = reference.tobytes()

            def hidden():
                return frame().tobytes() == covered

            def reveal():
                focus(window)
                if not hidden():
                    changed = ImageChops.difference(reference, frame()).getbbox()
                    raise RuntimeError(f'Focus alone revealed the window (changed area {changed})')
                xtest.fake_input(server, X.MotionNotify, x=x, y=y)
                xtest.fake_input(server, X.ButtonPress, 1)
                xtest.fake_input(server, X.ButtonRelease, 1)
                xtest.fake_input(server, X.MotionNotify, x=1400, y=950)
                server.sync()
                wait_for(lambda: not button() and not hidden(), 'Explicit reveal failed')

            reveal()
            focus(root)
            wait_for(hidden, 'Focus loss did not restore the cover')
            reveal()
            key = server.keysym_to_keycode(XK.XK_Print)
            xtest.fake_input(server, X.KeyPress, key)
            xtest.fake_input(server, X.KeyRelease, key)
            server.sync()
            wait_for(hidden, 'Print Screen did not restore the cover')
            if not backup:
                reveal()
                time.sleep(58)
                if hidden():
                    raise RuntimeError('Cover returned too early')
                wait_for(hidden, 'One-minute timeout did not restore the cover')
            print('Verified X11 cover for', 'Rewind' if backup else 'the vault, including the one-minute timeout')
        finally:
            child.kill()
            server.close()


if __name__ == '__main__':
    if os.getenv('VAULT_TEST_XVFB') == '1' and sys.argv[1:2] == ['--isolated']:
        check(sys.argv[2], sys.argv[3] == 'rewind')
    else:
        program = Path(sys.argv[1] if len(sys.argv) > 1 else 'target/debug/vault-desktop').resolve(strict=True)
        for mode in ('rewind', 'vault'):
            with tempfile.TemporaryDirectory() as temp:
                env = dict(PATH=os.environ['PATH'], HOME=temp, LANG='C.UTF-8', XDG_RUNTIME_DIR=temp,
                           VAULT_HOME=temp + '/state', VAULT_TEST_CREDENTIALS=temp + '/credentials',
                           VAULT_TEST_XVFB='1', SLINT_BACKEND='winit-software')
                if mode == 'rewind':
                    env['VAULT_ALLOW_CAPTURE'] = '1'
                subprocess.run(['xvfb-run', '-a', '-s', '-screen 0 1500x980x24', sys.executable,
                                Path(__file__).resolve(), '--isolated', program, mode],
                               check=True, env=env, cwd=temp, timeout=110)
