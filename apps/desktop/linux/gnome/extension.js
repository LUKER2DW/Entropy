// GNOME Shell's screenshot UI takes separate snapshots of each window and
// of the stage. Protect both paths without changing anyone's keybindings.
import Clutter from 'gi://Clutter';
import GObject from 'gi://GObject';
import Meta from 'gi://Meta';
import Shell from 'gi://Shell';
import {Extension, InjectionManager} from 'resource:///org/gnome/shell/extensions/extension.js';

function protectedWindow(window) {
    return window?.get_wm_class() === 'vault-desktop';
}

// Skip painting into the capture, including when Shell paints a window
// directly for its selector. Never change the window's visibility or focus.
const CaptureMask = GObject.registerClass(
class VaultCaptureMask extends Clutter.Effect {
    vfunc_paint() {}
});

function mask(actor) {
    const effect = new CaptureMask();
    actor.add_effect(effect);
    return () => {
        if (effect.get_actor())
            actor.remove_effect(effect);
    };
}

export default class ScreenPrivacy extends Extension {
    enable() {
        this._hooks = new InjectionManager();
        const screenshot = Shell.Screenshot.prototype;
        try {
            for (const method of ['screenshot_stage_to_content', 'screenshot', 'screenshot_area']) {
                this._hooks.overrideMethod(screenshot, method, original => async function (...args) {
                    const restore = [];
                    try {
                        for (const actor of global.get_window_actors()) {
                            if (protectedWindow(actor.meta_window))
                                restore.push(mask(actor));
                        }
                        return await original.apply(this, args);
                    } finally {
                        for (const remove of restore)
                            remove();
                    }
                });
            }

            // The native window API can read the raw buffer without painting.
            this._hooks.overrideMethod(screenshot, 'screenshot_window',
                original => async function (...args) {
                    if (protectedWindow(global.display.focus_window))
                        throw new Error('Window excluded from screenshots');
                    return original.apply(this, args);
                });

            this._hooks.overrideMethod(Meta.WindowActor.prototype, 'paint_to_content',
                original => function (...args) {
                    if (!protectedWindow(this.meta_window))
                        return original.apply(this, args);
                    const remove = mask(this);
                    try {
                        return original.apply(this, args);
                    } finally {
                        remove();
                    }
                });
        } catch (error) {
            this.disable();
            throw error;
        }
    }

    disable() {
        this._hooks?.clear();
        this._hooks = null;
    }
}
