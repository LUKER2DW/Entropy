"""Exercise screenshots and optional PipeWire capture on an isolated GNOME Wayland display."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from PIL import Image, ImageChops

ROOT = Path(__file__).resolve().parents[1]
UUID = 'vault-capture@entropy.local'
PROBE = 'vault-test@entropy.local'
BLOCK = 'vault-recording@entropy.local'


def session(home, program):
    if (os.getenv('VAULT_TEST_GNOME') != '1' or os.getenv('GSETTINGS_BACKEND') != 'keyfile'
            or os.getenv('HOME') != str(home) or os.getenv('XDG_RUNTIME_DIR') != str(home / 'run')
            or 'DISPLAY' in os.environ or 'WAYLAND_DISPLAY' in os.environ):
        raise SystemExit('Run the test through its isolated session launcher')
    env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=os.environ['DBUS_SESSION_BUS_ADDRESS'])
    if os.getenv('VAULT_TEST_PIPEWIRE') == '1':
        if (os.getenv('PIPEWIRE_RUNTIME_DIR') != str(home / 'run')
                or (home / 'run/pipewire-0').exists()):
            raise SystemExit('Missing private PipeWire runtime')
        with subprocess.Popen(['pipewire'], env=env) as daemon:
            try:
                for _ in range(100):
                    if (home / 'run/pipewire-0').is_socket():
                        break
                    if daemon.poll() is not None:
                        raise RuntimeError('Private PipeWire daemon exited')
                    time.sleep(.05)
                else:
                    raise RuntimeError('Missing private PipeWire socket')
                display(home, program, env)
            finally:
                daemon.terminate()
    else:
        display(home, program, env)


def display(home, program, env):
    subprocess.run(['gsettings', 'set', 'org.gnome.shell', 'enabled-extensions', f"['{PROBE}']"],
                   env=env, check=True)
    subprocess.run(['gsettings', 'set', 'org.gnome.desktop.interface', 'enable-animations', 'false'],
                   env=env, check=True)
    with subprocess.Popen(['gnome-shell', '--wayland', '--headless', '--no-x11',
                           '--virtual-monitor', '1500x980', '--wayland-display', 'isolated'], env=env) as shell:
        try:
            for _ in range(150):
                if (home / 'run/isolated').is_socket():
                    break
                if shell.poll() is not None:
                    raise RuntimeError('Shell exited during startup')
                time.sleep(.1)
            else:
                raise RuntimeError('Missing virtual Wayland socket')
            time.sleep(4)
            env.update(WAYLAND_DISPLAY='isolated', SLINT_BACKEND='winit-software')
            args = [program]
            if os.getenv('VAULT_TEST_REWIND') == '1':
                args.append('--backup')
            if os.getenv('VAULT_TEST_PROMPT') == '1':
                args.extend([ROOT / 'apps/desktop/ui/fonts/JetBrainsMono-Regular.ttf', 'test value'])
            with subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL) as child:
                try:
                    for _ in range(250):
                        if (home / 'finished').exists():
                            break
                        if child.poll() is not None or shell.poll() is not None:
                            raise RuntimeError('Test window or compositor closed')
                        time.sleep(.1)
                    if (home / 'finished').read_text() != 'ok':
                        raise RuntimeError('Shell test failed')
                    if os.getenv('VAULT_TEST_PIPEWIRE') == '1':
                        from gnome_pipewire import check
                        check(child, args, env)
                finally:
                    child.kill()
        finally:
            shell.terminate()
            try:
                shell.wait(timeout=5)
            except subprocess.TimeoutExpired:
                shell.kill()


def main():
    program = Path(sys.argv[1] if len(sys.argv) > 1 else 'target/debug/vault-desktop').resolve(strict=True)
    script = Path(sys.argv[2] if len(sys.argv) > 2 else ROOT / 'apps/desktop/linux/gnome')
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / 'run').mkdir(mode=0o700)
        extensions = root / 'share/gnome-shell/extensions'
        shutil.copytree(script, extensions / UUID)
        if os.getenv('VAULT_TEST_PIPEWIRE') == '1':
            block = Path(sys.argv[3] if len(sys.argv) > 3 else ROOT / 'apps/desktop/linux/gnome-recording')
            shutil.copytree(block, extensions / BLOCK)
        shutil.copytree(ROOT / 'tools/linux-gnome-test', extensions / PROBE)
        metadata = json.loads((script / 'metadata.json').read_text())
        metadata.update(uuid=PROBE, name='Disposable screenshot probe')
        (extensions / PROBE / 'metadata.json').write_text(json.dumps(metadata))
        env = {k: os.environ[k] for k in ('PATH', 'GI_TYPELIB_PATH', 'LD_LIBRARY_PATH', 'XDG_DATA_DIRS',
                                         'GSETTINGS_SCHEMA_DIR', 'GNOME_SHELL_DATADIR',
                                         'LIBGWEATHER_LOCATIONS_PATH') if k in os.environ}
        env.update(HOME=temp, LANG='C.UTF-8', XDG_RUNTIME_DIR=temp + '/run',
                   XDG_CONFIG_HOME=temp + '/config', XDG_DATA_HOME=temp + '/share',
                   XDG_CACHE_HOME=temp + '/cache', GSETTINGS_BACKEND='keyfile',
                   XDG_CURRENT_DESKTOP='GNOME', XDG_SESSION_TYPE='wayland',
                   VAULT_HOME=temp + '/state', VAULT_TEST_CREDENTIALS=temp + '/credentials',
                   VAULT_TEST_GNOME='1', LIBGL_ALWAYS_SOFTWARE='1')
        if os.getenv('VAULT_TEST_PIPEWIRE') == '1':
            env.update(VAULT_TEST_PIPEWIRE='1', PIPEWIRE_RUNTIME_DIR=temp + '/run')
        if program.name == 'secure_screen':
            env.update(VAULT_TEST_PROMPT='1')
        elif os.getenv('VAULT_TEST_REWIND') == '1':
            env.update(VAULT_TEST_REWIND='1')
        subprocess.run(['dbus-run-session', '--', sys.executable, Path(__file__).resolve(),
                        '--session', root, program], env=env, cwd=root, check=True, timeout=90)
        for kind in ('stage', 'actor', 'area', 'screen', 'window'):
            def frame(mode):
                with Image.open(root / f'{mode}-{kind}.png') as image:
                    image = image.convert('RGBA')
                    if kind in ('stage', 'screen'):
                        image = image.crop((400, 275, 1100, 705))
                    return image
            before, after = frame('before'), frame('after')
            if before.size != after.size or max(hi - lo for lo, hi in before.getextrema()[:3]) < 100:
                raise RuntimeError(f'No usable reference for {kind}')
            if kind == 'actor' and program.name != 'secure_screen':
                # Both the new-vault screen and Rewind have a populated left rail.
                # The X11 cover is blank there. An excluded cover is a false positive.
                rail = before.crop((35, 90, 210, before.height - 85))
                if max(hi - lo for lo, hi in rail.getextrema()[:3]) < 100:
                    raise RuntimeError('Native Wayland content missing from the reference')
            diff = ImageChops.difference(before, after).convert('RGB').getbbox()
            # The insertion caret can blink between the two unprotected frames.
            if diff and (program.name != 'secure_screen' or diff[2] - diff[0] > 4 or diff[3] - diff[1] > 40):
                raise RuntimeError(f'Window was not restored for {kind} at {diff}')
            if kind == 'window':
                if (root / 'protected-window.png').stat().st_size:
                    raise RuntimeError('Window capture wrote data')
            else:
                hidden = frame('protected')
                if max(hi - lo for lo, hi in hidden.getextrema()[:3]) > 30:
                    raise RuntimeError(f'Unexpected visible content in {kind}: {hidden.getextrema()}')
            print(f'Verified GNOME {kind} before, during and after exclusion.')


if __name__ == '__main__':
    if sys.argv[1:2] == ['--session']:
        session(Path(sys.argv[2]), sys.argv[3])
    else:
        main()
