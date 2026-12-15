//! StatusNotifierItem for Linux desktops. No vault metadata goes to the panel.
//! If the panel disappears, bring a hidden window back locked.

use crate::{
    controller::{Controller, TrayAction},
    ui::{AppWindow, Messages},
};
use ksni::{blocking::TrayMethods, menu::StandardItem};
use slint::ComponentHandle;

struct Menu {
    title: String,
    icon: ksni::Icon,
    entries: [(String, TrayAction); 3],
}

fn dispatch(action: TrayAction) {
    let _ = slint::invoke_from_event_loop(move || Controller::tray_action(action));
}

impl ksni::Tray for Menu {
    fn id(&self) -> String {
        "vault-desktop".into()
    }
    fn title(&self) -> String {
        self.title.clone()
    }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![self.icon.clone()]
    }
    fn activate(&mut self, _: i32, _: i32) {
        dispatch(TrayAction::Open);
    }
    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        self.entries
            .iter()
            .map(|(label, action)| {
                let action = *action;
                StandardItem {
                    label: label.clone(),
                    activate: Box::new(move |_| dispatch(action)),
                    ..Default::default()
                }
                .into()
            })
            .collect()
    }
    fn watcher_offline(&self, _: ksni::OfflineReason) -> bool {
        let _ = slint::invoke_from_event_loop(Controller::tray_lost);
        false
    }
}

#[allow(missing_debug_implementations)]
pub struct Tray(ksni::blocking::Handle<Menu>);

impl Drop for Tray {
    fn drop(&mut self) {
        drop(self.0.shutdown());
    }
}

pub fn install(app: &AppWindow) -> Option<Tray> {
    let messages = app.global::<Messages>();
    let picture = image::load_from_memory(include_bytes!("../../extension/icons/icon32.png"))
        .ok()?
        .into_rgba8();
    let (width, height) = picture.dimensions();
    let mut data = picture.into_vec();
    for pixel in data.as_chunks_mut::<4>().0 {
        pixel.rotate_right(1);
    }
    let menu = Menu {
        title: messages.get_tray_tooltip().into(),
        icon: ksni::Icon {
            width: width as i32,
            height: height as i32,
            data,
        },
        entries: [
            (messages.get_tray_open().into(), TrayAction::Open),
            (messages.get_tray_lock().into(), TrayAction::Lock),
            (messages.get_tray_quit().into(), TrayAction::Quit),
        ],
    };
    menu.spawn().ok().map(Tray)
}
