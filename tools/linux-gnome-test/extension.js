// Only loaded by tools/test-linux-gnome.py in a disposable headless Shell.
// Exercise the same APIs as the built-in screenshot shortcuts and D-Bus.
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Shell from 'gi://Shell';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';

const uuid = 'vault-capture@entropy.local';

function wait(ms) {
    return new Promise(resolve => GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, () => {
        resolve();
        return GLib.SOURCE_REMOVE;
    }));
}

async function save(name, draw) {
    const stream = Gio.File.new_for_path(`${GLib.get_home_dir()}/${name}.png`)
        .create(Gio.FileCreateFlags.PRIVATE, null);
    try {
        await draw(stream);
    } finally {
        stream.close(null);
    }
}

function texture(name, content) {
    return save(name, stream => Shell.Screenshot.composite_to_stream(
        content.get_texture(), 0, 0, -1, -1, 1, null, 0, 0, 1, stream));
}

async function run() {
    await wait(1000);
    const actors = global.get_window_actors().filter(a => a.meta_window.get_wm_class() === 'vault-desktop');
    const prompt = GLib.getenv('VAULT_TEST_PROMPT') === '1';
    const actor = actors.find(a => !prompt || a.meta_window.is_fullscreen());
    if (!actor)
        throw new Error('No desktop window');
    actor.meta_window.activate(global.get_current_time());
    await wait(600);
    for (const mode of ['before', 'protected', 'after']) {
        if (mode === 'protected' && !Main.extensionManager.enableExtension(uuid))
            throw new Error('Missing extension');
        if (mode === 'after')
            Main.extensionManager.disableExtension(uuid);
        await wait(600);
        if (global.display.focus_window !== actor.meta_window)
            throw new Error('Test window lost focus');
        const shot = new Shell.Screenshot();
        const [content] = await shot.screenshot_stage_to_content();
        await texture(`${mode}-stage`, content);
        await texture(`${mode}-actor`, actor.paint_to_content(null));
        await save(`${mode}-screen`, stream => shot.screenshot(false, stream));
        await save(`${mode}-area`, stream => shot.screenshot_area(400, 275, 700, 430, stream));
        try {
            await save(`${mode}-window`, stream => shot.screenshot_window(true, false, stream));
            if (mode === 'protected')
                throw new Error('Unexpected window capture');
        } catch (e) {
            if (mode !== 'protected' || e.message !== 'Window excluded from screenshots')
                throw e;
        }
    }
    GLib.file_set_contents(`${GLib.get_home_dir()}/finished`, 'ok');
}

export default class Probe extends Extension {
    enable() {
        if (GLib.getenv('VAULT_TEST_GNOME') !== '1')
            return;
        this._keyboard = (global.stage.context?.get_backend() ?? Clutter.get_default_backend()).get_default_seat()
            .create_virtual_device(Clutter.InputDeviceType.KEYBOARD_DEVICE);
        GLib.timeout_add(GLib.PRIORITY_DEFAULT, 1300, () => {
            Main.overview.hide();
            return GLib.SOURCE_REMOVE;
        });
        this._timer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 250, () => {
            if (!global.get_window_actors().some(a => a.meta_window.get_wm_class() === 'vault-desktop'))
                return GLib.SOURCE_CONTINUE;
            this._timer = 0;
            run().then(() => {
                // A static headless scene may have no damage when an older
                // PipeWire consumer finishes negotiating its first buffer.
                if (GLib.getenv('VAULT_TEST_PIPEWIRE') === '1') {
                    this._redraw = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 250, () => {
                        global.stage.queue_redraw();
                        return GLib.SOURCE_CONTINUE;
                    });
                }
            }).catch(e => {
                console.error(e);
                GLib.file_set_contents(`${GLib.get_home_dir()}/finished`, 'error');
            });
            return GLib.SOURCE_REMOVE;
        });
    }

    disable() {
        this._keyboard = null;
        if (this._timer)
            GLib.Source.remove(this._timer);
        if (this._redraw)
            GLib.Source.remove(this._redraw);
        this._redraw = 0;
    }
}
