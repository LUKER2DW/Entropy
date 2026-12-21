//! Pointer placement in the shared desktop and Android field, in logical pixels.
use slint::{
    ComponentHandle, Model, ModelRc, VecModel,
    platform::{PointerEventButton, WindowEvent},
};
use std::{rc::Rc, time::Duration};

slint::slint! {
    #[edition = "1.19"]
    import { SecretField } from "ui/widgets.slint";
    import { Secrets, Theme, ShownChar } from "ui/theme.slint";
    export { Secrets, Theme, ShownChar }
    export component FieldTest inherits Window {
        width: 360px;
        height: 80px;
        in property <bool> eye;
        in property <length> field-width: 320px;
        public function blur() { other.focus(); }
        other := FocusScope {}
        SecretField {
            x: 16px; y: 8px; width: root.field-width;
            field: 0;
            eye: root.eye;
        }
    }
}

fn click(app: &FieldTest, x: f32) {
    drag(app, x, x);
}

fn drag(app: &FieldTest, x: f32, end: f32) {
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(700));
    let position = slint::LogicalPosition::new(16. + x, 27.);
    let window = app.window();
    window.dispatch_event(WindowEvent::PointerMoved { position });
    window.dispatch_event(WindowEvent::PointerPressed {
        position,
        button: PointerEventButton::Left,
    });
    let position = slint::LogicalPosition::new(16. + end, 27.);
    if x != end {
        window.dispatch_event(WindowEvent::PointerMoved { position });
    }
    window.dispatch_event(WindowEvent::PointerReleased {
        position,
        button: PointerEventButton::Left,
    });
}

#[test]
fn pointer_uses_the_visible_character_boundaries_in_both_apps() {
    i_slint_backend_testing::init_no_event_loop();
    for touch in [false, true] {
        for eye in [false, true] {
            let app = FieldTest::new().unwrap();
            app.set_eye(eye);
            app.global::<Theme>().set_touch(touch);
            let secrets = app.global::<Secrets>();
            let carets = Rc::new(VecModel::from(vec![12]));
            let lengths = Rc::new(VecModel::from(vec![12]));
            secrets.set_lengths(lengths.clone().into());
            secrets.set_carets(carets.clone().into());
            let moved = carets.clone();
            secrets.on_move_caret(move |_, to| moved.set_row_data(0, to));
            secrets.on_split(|text| {
                ModelRc::new(VecModel::from(
                    text.chars()
                        .map(|ch| ShownChar {
                            text: ch.to_string().into(),
                            kind: 0,
                        })
                        .collect::<Vec<_>>(),
                ))
            });
            secrets.set_system_keyboard(touch);
            let count = lengths.clone();
            secrets.on_placeholders(move |_| {
                // The IME uses stand-ins of different UTF-8 and UTF-16 widths.
                let size = count.row_data(0).unwrap() as usize;
                "\u{1}\u{80}\u{E000}\u{F0000}"
                    .chars()
                    .cycle()
                    .take(size)
                    .collect::<String>()
                    .into()
            });
            secrets.on_byte_at(|text, at| {
                text.char_indices()
                    .nth(at as usize)
                    .map_or(text.len(), |(i, _)| i) as i32
            });
            secrets.on_char_at(|text, byte| {
                text.char_indices()
                    .take_while(|(i, _)| *i < byte as usize)
                    .count() as i32
            });
            app.show().unwrap();
            for revealed in [false, true] {
                let text = if revealed { "test·文字12345" } else { "" };
                secrets.set_shown(ModelRc::new(VecModel::from(vec![text.into()])));
                let cell = match (touch, revealed) {
                    (false, false) => 11.,
                    (true, false) => 12.,
                    (false, true) => 14. * 0.6,
                    (true, true) => 16. * 0.6,
                };
                for expected in [3, 10, 0, 7, 12] {
                    click(&app, 12. + expected as f32 * cell);
                    assert_eq!(
                        carets.row_data(0),
                        Some(expected),
                        "touch={touch} eye={eye} revealed={revealed}"
                    );
                }
            }
            // End of a long field. Narrowing and widening the window must
            // both update the scroll used for the next click or selection.
            let count = 84;
            lengths.set_row_data(0, count);
            for revealed in [false, true] {
                let text = if revealed {
                    "test·文字12345".repeat(7)
                } else {
                    String::new()
                };
                secrets.set_shown(ModelRc::new(VecModel::from(vec![text.into()])));
                let cell = match (touch, revealed) {
                    (false, false) => 11.,
                    (true, false) => 12.,
                    (false, true) => 14. * 0.6,
                    (true, true) => 16. * 0.6,
                };
                let pad = if !eye {
                    12.
                } else if touch {
                    48.
                } else {
                    40.
                };
                for width in [320., 200., 300.] {
                    app.set_field_width(width);
                    carets.set_row_data(0, count);
                    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(50));
                    let last = width - pad - 2.;
                    click(&app, last - 7. * cell);
                    assert_eq!(
                        carets.row_data(0),
                        Some(count - 7),
                        "scrolled, touch={touch} eye={eye} revealed={revealed} width={width}"
                    );
                    drag(&app, last - 4. * cell, last - 9. * cell);
                    assert_eq!(carets.row_data(0), Some(count - 9), "drag endpoint");
                    app.invoke_blur();
                    // A field without focus shows its beginning again.
                    click(&app, 12. + 4. * cell);
                    assert_eq!(carets.row_data(0), Some(4), "first click after blur");
                }
            }
            app.hide().unwrap();
        }
    }
}
