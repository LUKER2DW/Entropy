// Separate opt-in. Mutter can copy the display framebuffer or the raw window
// texture into PipeWire without calling a Shell screenshot or paint hook.
// Its public inhibitor applies to the whole session, including remote access.
import Meta from 'gi://Meta';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

export default class RecordingBlock extends Extension {
    enable() {
        if (Meta.is_wayland_compositor?.() === false)
            throw new Error('Recording protection requires GNOME Wayland');
        this._controller = global.backend.get_remote_access_controller();
        if (!this._controller)
            throw new Error('Mutter remote access controller unavailable');

        this._actors = new Map();
        this._inhibited = false;
        this._paint = 0;
        try {
            // A Wayland client can set its app ID after creating the window.
            // Observe it before the first paint, without waiting for focus.
            this._created = global.display.connect('window-created', (_display, window) =>
                this._watch(window.get_compositor_private()));
            for (const actor of global.get_window_actors())
                this._watch(actor);
        } catch (error) {
            this.disable();
            throw error;
        }
    }

    _watch(actor) {
        const window = actor?.meta_window;
        if (!window || this._actors.has(actor) ||
            window.get_client_type() !== Meta.WindowClientType.WAYLAND)
            return;

        const entry = {window, protected: false};
        this._actors.set(actor, entry);
        const check = () => {
            if (entry.protected || window.get_wm_class() !== 'vault-desktop')
                return;
            // Keep protection through minimization, ID changes and close effects.
            entry.protected = true;
            if (!this._inhibited) {
                this._controller.inhibit_remote_access();
                this._inhibited = true;
            }
        };
        entry.changed = window.connect('notify::wm-class', check);
        entry.destroy = actor.connect('destroy', () => {
            window.disconnect(entry.changed);
            this._actors.delete(actor);
            if (entry.protected && !this._paint) {
                // Let the compositor repaint the exposed area before releasing.
                this._paint = global.stage.connect('after-paint', () => {
                    global.stage.disconnect(this._paint);
                    this._paint = 0;
                    if (![...this._actors.values()].some(item => item.protected))
                        this._release();
                });
                global.stage.queue_redraw();
            }
        });
        check();
    }

    _release() {
        if (this._inhibited) {
            this._controller.uninhibit_remote_access();
            this._inhibited = false;
        }
    }

    disable() {
        if (this._created)
            global.display.disconnect(this._created);
        this._created = 0;
        if (this._paint)
            global.stage.disconnect(this._paint);
        this._paint = 0;
        for (const [actor, entry] of this._actors ?? []) {
            actor.disconnect(entry.destroy);
            entry.window.disconnect(entry.changed);
        }
        this._actors = null;
        this._release();
        this._controller = null;
    }
}
