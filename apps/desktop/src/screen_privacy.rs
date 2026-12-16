//! An X11 client cannot exclude its pixels from captures. Start with a cover
//! even before the backend is known and release it only for native Wayland.

use crate::ui::DesktopPlatform;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::winit_030::winit::{
    event::{ElementState, MouseButton, WindowEvent},
    keyboard::{Key, NamedKey},
};

/// Wayland only creates a native surface inside the event loop. Check its
/// actual handle before rendering, including after startup in the tray.
/// XWayland clients may have WAYLAND_DISPLAY in their environment too.
pub(crate) fn identify(window: &slint::Window, platform: DesktopPlatform<'_>, vault: bool) {
    use slint::winit_030::WinitWindowAccessor;
    if platform.get_x11_guard()
        && window.with_winit_window(|native| {
            native
                .window_handle()
                .is_ok_and(|handle| matches!(handle.as_raw(), RawWindowHandle::Wayland(_)))
        }) == Some(true)
    {
        platform.set_x11_guard(false);
        if vault {
            platform.set_desktop(vault_platform::linux_desktop::current() as i32);
            platform.set_secure_screen(vault_platform::secure_desktop::available());
            platform.set_autotype(vault_platform::autotype::start_watching());
        }
    }
}

/// Cover on focus loss regardless of the user's ordinary concealment setting.
/// A compositor may consume Print Screen before it reaches us. It is only a
/// shortcut to cover the window, never a guarantee of screenshot prevention.
pub(crate) fn filter(platform: DesktopPlatform<'_>, event: &WindowEvent) -> bool {
    if !platform.get_x11_guard() {
        return false;
    }
    let hide = matches!(
        event,
        WindowEvent::Focused(false) | WindowEvent::Occluded(true) | WindowEvent::CloseRequested
    ) || matches!(event, WindowEvent::KeyboardInput { event, .. }
        if event.state == ElementState::Pressed && event.logical_key == Key::Named(NamedKey::PrintScreen));
    if hide && platform.get_x11_visible() {
        platform.set_x11_visible(false);
        platform.invoke_x11_conceal();
    }
    // A field behind the cover can still own keyboard focus. Side buttons
    // and wheel events must not navigate the hidden window either.
    !platform.get_x11_visible()
        && matches!(
            event,
            WindowEvent::KeyboardInput { .. }
                | WindowEvent::Ime(_)
                | WindowEvent::DroppedFile(_)
                | WindowEvent::MouseWheel { .. }
                | WindowEvent::MouseInput {
                    button: MouseButton::Back | MouseButton::Forward,
                    ..
                }
        )
}
