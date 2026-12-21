//! The master password typed on a screen of the app's own over the whole desktop (Linux,
//! Wayland; THREAT_MODEL.md, LINUX.md): one layer surface on each output, on the overlay layer
//! of the compositor's layer shell (`zwlr_layer_shell_v1`), anchored to every edge and over
//! the panels (exclusive zone -1), holding the keyboard exclusively. It speaks to the
//! compositor through a connection of its own, made for the prompt on this thread and closed
//! after it: the app's window, its toolkit, input method and accessibility tree never see a
//! key of it. Each key goes from the keyboard's event into a [`SecretBuffer`] (the UTF-8 the
//! toolkit made of it wiped at once); the picture is `picture.rs`'s, the Windows prompt's.
//!
//! Wayland already gives a program no other program's keys or pictures, so what this adds to
//! the unlock screen's own field is the keyboard held exclusively (no other program takes the
//! focus halfway through the password), the whole screen covered (nothing drawn over or
//! beside the field), a surface of its own for the compositor's capture rules (namespace
//! [`NAMESPACE`]), and no key through the app's toolkit. The compositor itself sees every key,
//! as Windows does on its desktops.
//!
//! Getting back: the surfaces go when the prompt ends (Enter, Escape, the Super key, the time
//! limit, the keyboard taken away) and with the connection if the process dies. It never
//! locks the session (`ext-session-lock` would leave it locked when its client dies). When
//! the keyboard goes elsewhere (a lock screen, another program's exclusive surface) the prompt
//! ends as [`Prompted::SwitchedAway`] and nothing typed is kept.
//!
//! A compositor without the layer shell (GNOME's Mutter) gets the same screen as a full-screen
//! window on each output instead (`xdg_wm_base`, app ID [`APP_ID`] so the app's own capture
//! rules cover it). Wayland gives a window the keys only while it has the focus and lets no
//! other program take that focus without the compositor's leave, so the prompt holds while
//! the window keeps the focus and ends as away when it loses it; what it can't do is stay over
//! panels and notifications the compositor draws above full-screen windows.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use smithay_client_toolkit::{
    compositor::{CompositorHandler, CompositorState},
    delegate_registry,
    output::{OutputHandler, OutputState},
    reexports::{
        calloop::{EventLoop, LoopHandle},
        calloop_wayland_source::WaylandSource,
        client::{
            Connection, Dispatch, QueueHandle,
            globals::{GlobalListContents, registry_queue_init},
            protocol::{
                wl_keyboard::WlKeyboard, wl_output, wl_output::WlOutput, wl_pointer::WlPointer,
                wl_registry, wl_seat::WlSeat, wl_shm, wl_surface::WlSurface,
            },
        },
        protocols::wp::cursor_shape::v1::client::wp_cursor_shape_device_v1::{
            Shape, WpCursorShapeDeviceV1,
        },
    },
    registry::{ProvidesRegistryState, RegistryState},
    registry_handlers,
    seat::{
        Capability, SeatHandler, SeatState,
        keyboard::{KeyEvent, KeyboardHandler, Keysym, Modifiers, RawModifiers},
        pointer::{
            PointerEvent, PointerEventKind, PointerHandler, cursor_shape::CursorShapeManager,
        },
    },
    shell::{
        WaylandSurface,
        wlr_layer::{
            Anchor, KeyboardInteractivity, Layer as Level, LayerShell, LayerShellHandler,
            LayerSurface, LayerSurfaceConfigure,
        },
        xdg::{
            XdgShell,
            window::{Window, WindowConfigure, WindowDecorations, WindowHandler},
        },
    },
    shm::{
        Shm, ShmHandler,
        slot::{Buffer, SlotPool},
    },
};
use wayland_protocols_plasma::output_order::v1::client::kde_output_order_v1::{
    self, KdeOutputOrderV1,
};
use zeroize::Zeroize;

use super::picture::{Canvas, Drawn, Face, Scene, paint};
use super::{Layer, Move, PromptWords, Prompted, Prompter, Step, TIME_LIMIT, Typing};

/// The surfaces' namespace, for the compositor's rules (niri: a `layer-rule` with
/// `block-out-from "screen-capture"`, `apps/desktop/linux/capture.kdl`).
pub(super) const NAMESPACE: &str = "vault-secure-screen";

/// The full-screen window's app ID (window mode): the app's own, for its capture rules.
pub(super) const APP_ID: &str = "vault-desktop";

/// The globals the screen needs from the compositor, and one of its two shells.
const NEEDED: [&str; 3] = ["wl_compositor", "wl_shm", "wl_seat"];
const LAYER_SHELL: &str = "zwlr_layer_shell_v1";
const WINDOW_SHELL: &str = "xdg_wm_base";

/// How long the compositor has to give the prompt the keyboard.
const FOCUS_WAIT: Duration = Duration::from_secs(3);

/// How long the keyboard may be away from all of the prompt's surfaces (moving from one
/// output's to another's) before the prompt counts as left.
const FOCUS_GRACE: Duration = Duration::from_millis(300);

/// The cursor's blink (Windows' default; Wayland tells none).
const BLINK: Duration = Duration::from_millis(530);

/// The left mouse button (Linux's input event code).
const BTN_LEFT: u32 = 0x110;

pub(super) struct WaylandScreen;

impl Prompter for WaylandScreen {
    fn layer(&self) -> Layer {
        Layer::WaylandScreen
    }

    fn available(&self) -> bool {
        if super::FONT.get().is_none() {
            return false;
        }
        let offered = offered_globals();
        let has = |name: &str| offered.iter().any(|global| global == name);
        NEEDED.iter().all(|name| has(name)) && (has(LAYER_SHELL) || has(WINDOW_SHELL))
    }

    fn ask(&self, words: &PromptWords) -> Result<Prompted> {
        let font = super::FONT
            .get()
            .ok_or_else(|| anyhow!("no font for the secure screen"))?;
        prompt(words, font)
    }
}

/// A registry listener that only lists the globals.
struct Probe;

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for Probe {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

/// The globals this session's compositor offers (none without one). A connection handed to
/// the app by its parent (`WAYLAND_SOCKET`) is the app's own: the screen won't take it.
fn offered_globals() -> Vec<String> {
    if std::env::var_os("WAYLAND_SOCKET").is_some() {
        return Vec::new();
    }
    let Ok(connection) = Connection::connect_to_env() else {
        return Vec::new();
    };
    let Ok((globals, _queue)) = registry_queue_init::<Probe>(&connection) else {
        return Vec::new();
    };
    globals
        .contents()
        .with_list(|list| list.iter().map(|global| global.interface.clone()).collect())
}

/// How the prompt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    Typed,
    Cancelled,
    Away,
}

/// Where a point of a surface is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spot {
    Eye,
    Field,
    Elsewhere,
}

/// What shows the screen on an output: a layer surface, or a full-screen window where the
/// compositor has no layer shell.
enum Shell {
    Layer(LayerSurface),
    Window(Window),
}

impl Shell {
    fn wl_surface(&self) -> &WlSurface {
        match self {
            Shell::Layer(layer) => layer.wl_surface(),
            Shell::Window(window) => window.wl_surface(),
        }
    }
}

/// The screen on one output.
struct Cover {
    shell: Shell,
    output: Option<WlOutput>,
    /// The output the prompt shows on (the primary one); the others are black, as Windows'
    /// secure desktop leaves its other screens.
    main: bool,
    /// In the compositor's logical pixels.
    size: (u32, u32),
    scale: i32,
    configured: bool,
    buffer: Option<Buffer>,
    drawn: Drawn,
}

impl Cover {
    fn spot(&self, x: i32, y: i32) -> Spot {
        if self.drawn.eye.contains(x, y) {
            Spot::Eye
        } else if self.drawn.frame.contains(x, y) {
            Spot::Field
        } else {
            Spot::Elsewhere
        }
    }

    fn draw(&mut self, pool: &mut SlotPool, face: &Face, scene: &Scene) -> Result<()> {
        let scale = self.scale.max(1);
        let width = i32::try_from(self.size.0)? * scale;
        let height = i32::try_from(self.size.1)? * scale;
        if width <= 0 || height <= 0 {
            return Ok(());
        }
        let stride = width * 4;
        let fits = self
            .buffer
            .as_ref()
            .is_some_and(|b| b.height() == height && b.stride() == stride);
        if !fits {
            self.buffer = Some(
                pool.create_buffer(width, height, stride, wl_shm::Format::Xrgb8888)?
                    .0,
            );
        }
        let Some(buffer) = self.buffer.as_mut() else {
            return Ok(());
        };
        // The compositor still shows the last frame from it: draw into another.
        if pool.canvas(&*buffer).is_none() {
            *buffer = pool
                .create_buffer(width, height, stride, wl_shm::Format::Xrgb8888)?
                .0;
        }
        let Some(pixels) = pool.canvas(&*buffer) else {
            return Ok(());
        };
        let mut canvas = Canvas {
            pixels,
            width,
            height,
        };
        if self.main {
            self.drawn = paint(&mut canvas, face, 96 * scale, scene);
        } else {
            canvas.black();
            self.drawn = Drawn::default();
        }
        let surface = self.shell.wl_surface();
        surface.set_buffer_scale(scale);
        surface.damage_buffer(0, 0, width, height);
        buffer.attach_to(surface)?;
        surface.commit();
        Ok(())
    }
}

/// Everything the prompt keeps while it runs.
struct Screen {
    registry: RegistryState,
    seats: SeatState,
    outputs: OutputState,
    shm: Shm,
    compositor: CompositorState,
    /// The layer shell, or (without one) the window shell the covers are made with.
    layers: Option<LayerShell>,
    windows: Option<XdgShell>,
    shapes: Option<CursorShapeManager>,
    events: LoopHandle<'static, Screen>,
    pool: SlotPool,
    covers: Vec<Cover>,
    /// Every output there is has its cover (new ones get theirs as they come).
    covering: bool,
    /// Plasma's outputs by name, the primary first (`kde_output_order_v1`), and the list
    /// being told.
    order: Vec<String>,
    order_told: Vec<String>,
    keyboard: Option<WlKeyboard>,
    pointer: Option<WlPointer>,
    shape_device: Option<WpCursorShapeDeviceV1>,
    /// The pointer's last entry (its serial, for the cursor's shape) and the shape set.
    pointer_serial: u32,
    shape: Option<Shape>,
    face: Face<'static>,
    words: PromptWords,
    typing: Typing,
    shown: bool,
    caret_on: bool,
    next_blink: Instant,
    caps: bool,
    ctrl: bool,
    focused: Option<WlSurface>,
    ever_focused: bool,
    left_at: Option<Instant>,
    ended: Option<Ending>,
    dirty: bool,
}

impl Screen {
    fn cover_index(&self, surface: &WlSurface) -> Option<usize> {
        self.covers
            .iter()
            .position(|cover| cover.shell.wl_surface() == surface)
    }

    /// The output the prompt shows on: Plasma's primary one, else the one at the desktop's
    /// top-left corner, else the first.
    fn primary(&self, outputs: &[WlOutput]) -> Option<WlOutput> {
        let named = |name: &str| {
            outputs.iter().find(|output| {
                self.outputs
                    .info(output)
                    .is_some_and(|info| info.name.as_deref() == Some(name))
            })
        };
        self.order
            .first()
            .and_then(|name| named(name))
            .or_else(|| {
                outputs.iter().find(|output| {
                    self.outputs
                        .info(output)
                        .is_some_and(|info| info.logical_position == Some((0, 0)))
                })
            })
            .or_else(|| outputs.first())
            .cloned()
    }

    /// The prompt moves to another output when its own went away.
    fn keep_a_main(&mut self) {
        if !self.covers.is_empty() && !self.covers.iter().any(|cover| cover.main) {
            let outputs: Vec<WlOutput> = self
                .covers
                .iter()
                .filter_map(|cover| cover.output.clone())
                .collect();
            let main = self.primary(&outputs);
            let index = self
                .covers
                .iter()
                .position(|cover| cover.output.is_some() && cover.output == main)
                .unwrap_or(0);
            self.covers[index].main = true;
            self.dirty = true;
        }
    }

    /// A cover for `output` (the compositor's choice when `None`).
    fn cover(&mut self, qh: &QueueHandle<Self>, output: Option<WlOutput>, main: bool) {
        let scale = output
            .as_ref()
            .and_then(|o| self.outputs.info(o))
            .map_or(1, |info| info.scale_factor.max(1));
        let surface = self.compositor.create_surface(qh);
        let shell = if let Some(layers) = &self.layers {
            let layer = layers.create_layer_surface(
                qh,
                surface,
                Level::Overlay,
                Some(NAMESPACE),
                output.as_ref(),
            );
            layer.set_anchor(Anchor::TOP | Anchor::BOTTOM | Anchor::LEFT | Anchor::RIGHT);
            layer.set_exclusive_zone(-1);
            layer.set_keyboard_interactivity(KeyboardInteractivity::Exclusive);
            layer.set_size(0, 0);
            layer.commit();
            Shell::Layer(layer)
        } else if let Some(windows) = &self.windows {
            let window = windows.create_window(surface, WindowDecorations::None, qh);
            window.set_title(self.words.title.clone());
            window.set_app_id(APP_ID);
            window.set_fullscreen(output.as_ref());
            window.commit();
            Shell::Window(window)
        } else {
            return;
        };
        self.covers.push(Cover {
            shell,
            output,
            main,
            size: (0, 0),
            scale,
            configured: false,
            buffer: None,
            drawn: Drawn::default(),
        });
    }

    fn draw_all(&mut self) -> Result<()> {
        let Self {
            covers,
            pool,
            face,
            words,
            typing,
            shown,
            caret_on,
            caps,
            ..
        } = self;
        let scene = Scene {
            words,
            typing,
            shown: *shown,
            caret_on: *caret_on,
            caps: *caps,
        };
        for cover in covers.iter_mut().filter(|cover| cover.configured) {
            cover.draw(pool, face, &scene)?;
        }
        Ok(())
    }

    fn end(&mut self, ending: Ending) {
        self.ended.get_or_insert(ending);
    }

    /// Something typed or the cursor moved: the cursor shows at once and blinks from there.
    fn typed_now(&mut self) {
        self.caret_on = true;
        self.next_blink = Instant::now() + BLINK;
        self.dirty = true;
    }

    fn key(&mut self, event: KeyEvent, repeated: bool) {
        let KeyEvent {
            keysym, mut utf8, ..
        } = event;
        let movement = |ctrl: bool| -> Option<Move> {
            Some(match keysym {
                Keysym::Left | Keysym::KP_Left if ctrl => Move::WordLeft,
                Keysym::Right | Keysym::KP_Right if ctrl => Move::WordRight,
                Keysym::Left | Keysym::KP_Left => Move::Left,
                Keysym::Right | Keysym::KP_Right => Move::Right,
                Keysym::Home | Keysym::KP_Home => Move::Home,
                Keysym::End | Keysym::KP_End => Move::End,
                Keysym::Delete | Keysym::KP_Delete => Move::Delete,
                _ => return None,
            })
        };
        match keysym {
            Keysym::Return | Keysym::KP_Enter | Keysym::ISO_Enter => self.end(Ending::Typed),
            Keysym::Escape => self.end(Ending::Cancelled),
            // The Super key, alone or with another: back to the desktop, as Escape, so that
            // the compositor's own shortcuts act there (as the Windows key on Windows).
            Keysym::Super_L | Keysym::Super_R => self.end(Ending::Cancelled),
            Keysym::F8 => {
                if !repeated {
                    self.shown = !self.shown;
                    self.typed_now();
                }
            }
            Keysym::BackSpace => {
                if self.typing.unit(0x08) == Step::Go {
                    self.typed_now();
                }
            }
            _ => {
                if let Some(step) = movement(self.ctrl) {
                    self.typing.moved(step);
                } else if let Some(text) = utf8.as_deref() {
                    for c in text.chars() {
                        self.typing.char(c);
                    }
                }
                self.typed_now();
            }
        }
        if let Some(text) = utf8.as_mut() {
            text.zeroize();
        }
    }

    fn set_shape(&mut self, spot: Spot) {
        let shape = match spot {
            Spot::Eye => Shape::Pointer,
            Spot::Field => Shape::Text,
            Spot::Elsewhere => Shape::Default,
        };
        if self.shape == Some(shape) {
            return;
        }
        if let Some(device) = &self.shape_device {
            device.set_shape(self.pointer_serial, shape);
            self.shape = Some(shape);
        }
    }

    /// The surfaces taken away at once, then the frames that showed what was typed wiped
    /// where the compositor gave their memory back.
    fn close(&mut self, connection: &Connection, events: &mut EventLoop<'static, Screen>) {
        let mut buffers: Vec<Buffer> = self
            .covers
            .iter_mut()
            .filter_map(|cover| cover.buffer.take())
            .collect();
        self.covers.clear();
        if let Some(keyboard) = self.keyboard.take() {
            keyboard.release();
        }
        if let Some(pointer) = self.pointer.take() {
            pointer.release();
        }
        let _ = connection.flush();
        for _ in 0..3 {
            if events
                .dispatch(Some(Duration::from_millis(30)), self)
                .is_err()
            {
                break;
            }
        }
        for buffer in &mut buffers {
            if let Some(pixels) = self.pool.canvas(buffer) {
                pixels.zeroize();
            }
        }
        drop(buffers);
        let _ = connection.flush();
    }
}

/// Shows the screen on this thread until Enter, Escape, the Super key, the time limit or the
/// keyboard leaving, and returns what was typed on Enter.
fn prompt(words: &PromptWords, font: &'static [u8]) -> Result<Prompted> {
    let face = Face::new(font)?;
    let connection = Connection::connect_to_env().context("no Wayland compositor to talk to")?;
    let (globals, mut queue) = registry_queue_init::<Screen>(&connection)?;
    let qh = queue.handle();
    let mut events: EventLoop<'static, Screen> = EventLoop::try_new()?;
    let compositor = CompositorState::bind(&globals, &qh)?;
    // Plasma tells its outputs' order, the primary first; elsewhere there is none.
    let order_manager: Option<KdeOutputOrderV1> = globals.bind(&qh, 1..=1, ()).ok();
    // The layer shell where there is one, else full-screen windows (GNOME). A debug build can
    // be told to use windows anyway, for the window mode's tests on a compositor with both.
    let windows_asked = cfg!(debug_assertions)
        && std::env::var_os("VAULT_SECURE_SCREEN").is_some_and(|mode| mode == "window");
    let layers = LayerShell::bind(&globals, &qh)
        .ok()
        .filter(|_| !windows_asked);
    let windows = match layers {
        Some(_) => None,
        None => Some(
            XdgShell::bind(&globals, &qh).context("the compositor has no shell for the screen")?,
        ),
    };
    let shm = Shm::bind(&globals, &qh)?;
    let pool = SlotPool::new(1024 * 1024, &shm)?;
    let now = Instant::now();
    let mut screen = Screen {
        registry: RegistryState::new(&globals),
        seats: SeatState::new(&globals, &qh),
        outputs: OutputState::new(&globals, &qh),
        shm,
        compositor,
        layers,
        windows,
        shapes: CursorShapeManager::bind(&globals, &qh).ok(),
        events: events.handle(),
        pool,
        covers: Vec::new(),
        covering: false,
        order: Vec::new(),
        order_told: Vec::new(),
        keyboard: None,
        pointer: None,
        shape_device: None,
        pointer_serial: 0,
        shape: None,
        face,
        words: words.clone(),
        typing: Typing::default(),
        shown: false,
        caret_on: true,
        next_blink: now + BLINK,
        caps: false,
        ctrl: false,
        focused: None,
        ever_focused: false,
        left_at: None,
        ended: None,
        dirty: false,
    };
    // The outputs (their sizes and scales) and the seats' keyboards and pointers.
    queue.roundtrip(&mut screen)?;
    queue.roundtrip(&mut screen)?;
    let outputs: Vec<WlOutput> = screen.outputs.outputs().collect();
    if outputs.is_empty() {
        screen.cover(&qh, None, true);
    } else {
        let main = screen.primary(&outputs);
        for output in outputs {
            let is_main = main.as_ref() == Some(&output);
            screen.cover(&qh, Some(output), is_main);
        }
    }
    screen.covering = true;
    WaylandSource::new(connection.clone(), queue)
        .insert(events.handle())
        .map_err(|err| anyhow!("{}", err.error))?;

    let started = Instant::now();
    let deadline = started + TIME_LIMIT;
    let ended = loop {
        if let Some(ending) = screen.ended {
            break Ok(ending);
        }
        let now = Instant::now();
        if now >= deadline {
            break Ok(Ending::Cancelled);
        }
        if !screen.ever_focused && now >= started + FOCUS_WAIT {
            break Err(anyhow!("the compositor gave the secure screen no keyboard"));
        }
        if screen.focused.is_none() && screen.left_at.is_some_and(|at| now >= at + FOCUS_GRACE) {
            break Ok(Ending::Away);
        }
        if now >= screen.next_blink {
            screen.caret_on = !screen.caret_on;
            screen.next_blink = now + BLINK;
            screen.dirty = true;
        }
        if screen.dirty {
            screen.dirty = false;
            if let Err(err) = screen.draw_all() {
                break Err(err);
            }
        }
        let wait = deadline
            .min(screen.next_blink)
            .saturating_duration_since(now)
            .min(Duration::from_millis(100));
        if let Err(err) = events.dispatch(Some(wait), &mut screen) {
            break Err(anyhow!("{err}"));
        }
    };
    screen.close(&connection, &mut events);
    if let Some(order_manager) = order_manager {
        order_manager.destroy();
        let _ = connection.flush();
    }
    Ok(match ended? {
        Ending::Typed => Prompted::Typed(std::mem::take(&mut screen.typing.buffer)),
        Ending::Cancelled => Prompted::Cancelled,
        Ending::Away => Prompted::SwitchedAway,
    })
}

impl CompositorHandler for Screen {
    fn scale_factor_changed(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        surface: &WlSurface,
        factor: i32,
    ) {
        if let Some(i) = self.cover_index(surface) {
            self.covers[i].scale = factor.max(1);
            self.dirty = true;
        }
    }

    fn transform_changed(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &WlSurface,
        _: wl_output::Transform,
    ) {
    }

    fn frame(&mut self, _: &Connection, _: &QueueHandle<Self>, _: &WlSurface, _: u32) {}

    fn surface_enter(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &WlSurface,
        _: &WlOutput,
    ) {
    }

    fn surface_leave(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &WlSurface,
        _: &WlOutput,
    ) {
    }
}

impl OutputHandler for Screen {
    fn output_state(&mut self) -> &mut OutputState {
        &mut self.outputs
    }

    /// A screen plugged in while the prompt shows gets its cover too.
    fn new_output(&mut self, _: &Connection, qh: &QueueHandle<Self>, output: WlOutput) {
        if self.covering {
            self.cover(qh, Some(output), false);
            self.keep_a_main();
        }
    }

    fn update_output(&mut self, _: &Connection, _: &QueueHandle<Self>, _: WlOutput) {}

    fn output_destroyed(&mut self, _: &Connection, _: &QueueHandle<Self>, output: WlOutput) {
        self.covers
            .retain(|cover| cover.output.as_ref() != Some(&output));
        self.keep_a_main();
    }
}

impl LayerShellHandler for Screen {
    fn closed(&mut self, _: &Connection, _: &QueueHandle<Self>, layer: &LayerSurface) {
        self.covers
            .retain(|cover| cover.shell.wl_surface() != layer.wl_surface());
        // The compositor took every cover away: what shows now isn't the prompt.
        if self.covers.is_empty() {
            self.end(Ending::Away);
        }
    }

    fn configure(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        layer: &LayerSurface,
        configure: LayerSurfaceConfigure,
        _: u32,
    ) {
        let Some(i) = self.cover_index(layer.wl_surface()) else {
            return;
        };
        let logical = self.covers[i]
            .output
            .as_ref()
            .and_then(|o| self.outputs.info(o))
            .and_then(|info| info.logical_size)
            .and_then(|(w, h)| Some((u32::try_from(w).ok()?, u32::try_from(h).ok()?)));
        let (width, height) = configure.new_size;
        let cover = &mut self.covers[i];
        cover.size = if width > 0 && height > 0 {
            (width, height)
        } else {
            logical.unwrap_or((1280, 720))
        };
        cover.configured = true;
        self.dirty = true;
    }
}

impl WindowHandler for Screen {
    /// The window closed by the compositor (or the person, Alt+F4): no unlock.
    fn request_close(&mut self, _: &Connection, _: &QueueHandle<Self>, _: &Window) {
        self.end(Ending::Cancelled);
    }

    fn configure(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        window: &Window,
        configure: WindowConfigure,
        _: u32,
    ) {
        let Some(i) = self.cover_index(window.wl_surface()) else {
            return;
        };
        let logical = self.covers[i]
            .output
            .as_ref()
            .and_then(|o| self.outputs.info(o))
            .and_then(|info| info.logical_size)
            .and_then(|(w, h)| Some((u32::try_from(w).ok()?, u32::try_from(h).ok()?)));
        let cover = &mut self.covers[i];
        cover.size = match configure.new_size {
            (Some(width), Some(height)) => (width.get(), height.get()),
            _ => logical.unwrap_or((1280, 720)),
        };
        cover.configured = true;
        self.dirty = true;
    }
}

impl SeatHandler for Screen {
    fn seat_state(&mut self) -> &mut SeatState {
        &mut self.seats
    }

    fn new_seat(&mut self, _: &Connection, _: &QueueHandle<Self>, _: WlSeat) {}

    fn new_capability(
        &mut self,
        _: &Connection,
        qh: &QueueHandle<Self>,
        seat: WlSeat,
        capability: Capability,
    ) {
        if capability == Capability::Keyboard && self.keyboard.is_none() {
            let repeats = self.seats.get_keyboard_with_repeat(
                qh,
                &seat,
                None,
                self.events.clone(),
                Box::new(|screen: &mut Screen, _: &WlKeyboard, event: KeyEvent| {
                    screen.key(event, true);
                }),
            );
            self.keyboard = repeats
                .or_else(|_| self.seats.get_keyboard::<Screen>(qh, &seat, None))
                .ok();
        }
        if capability == Capability::Pointer
            && self.pointer.is_none()
            && let Ok(pointer) = self.seats.get_pointer(qh, &seat)
        {
            self.shape_device = self
                .shapes
                .as_ref()
                .map(|shapes| shapes.get_shape_device(&pointer, qh));
            self.pointer = Some(pointer);
        }
    }

    fn remove_capability(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: WlSeat,
        capability: Capability,
    ) {
        if capability == Capability::Keyboard
            && let Some(keyboard) = self.keyboard.take()
        {
            keyboard.release();
        }
        if capability == Capability::Pointer
            && let Some(pointer) = self.pointer.take()
        {
            self.shape_device = None;
            pointer.release();
        }
    }

    fn remove_seat(&mut self, _: &Connection, _: &QueueHandle<Self>, _: WlSeat) {}
}

impl KeyboardHandler for Screen {
    fn enter(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &WlKeyboard,
        surface: &WlSurface,
        _: u32,
        _: &[u32],
        _: &[Keysym],
    ) {
        if self.cover_index(surface).is_some() {
            self.focused = Some(surface.clone());
            self.ever_focused = true;
            self.left_at = None;
        }
    }

    fn leave(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &WlKeyboard,
        surface: &WlSurface,
        _: u32,
    ) {
        if self.focused.as_ref() == Some(surface) {
            self.focused = None;
            self.left_at = Some(Instant::now());
        }
    }

    fn press_key(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &WlKeyboard,
        _: u32,
        event: KeyEvent,
    ) {
        self.key(event, false);
    }

    fn repeat_key(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &WlKeyboard,
        _: u32,
        event: KeyEvent,
    ) {
        self.key(event, true);
    }

    fn release_key(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &WlKeyboard,
        _: u32,
        _: KeyEvent,
    ) {
    }

    fn update_modifiers(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &WlKeyboard,
        _: u32,
        modifiers: Modifiers,
        _: RawModifiers,
        _: u32,
    ) {
        self.ctrl = modifiers.ctrl;
        if self.caps != modifiers.caps_lock {
            self.caps = modifiers.caps_lock;
            self.dirty = true;
        }
    }
}

impl PointerHandler for Screen {
    fn pointer_frame(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &WlPointer,
        events: &[PointerEvent],
    ) {
        for event in events {
            let Some(i) = self.cover_index(&event.surface) else {
                continue;
            };
            let scale = f64::from(self.covers[i].scale.max(1));
            let (x, y) = (
                (event.position.0 * scale) as i32,
                (event.position.1 * scale) as i32,
            );
            let spot = self.covers[i].spot(x, y);
            match event.kind {
                PointerEventKind::Enter { serial } => {
                    self.pointer_serial = serial;
                    self.shape = None;
                    self.set_shape(spot);
                }
                PointerEventKind::Motion { .. } => self.set_shape(spot),
                PointerEventKind::Press {
                    button: BTN_LEFT, ..
                } => match spot {
                    Spot::Eye => {
                        self.shown = !self.shown;
                        self.typed_now();
                    }
                    // A click on the text puts the cursor in the gap nearest to it.
                    Spot::Field => {
                        let count = self.typing.buffer.char_count();
                        let at = self.covers[i].drawn.grid.place_at(x, y, count);
                        self.typing.place(at);
                        self.typed_now();
                    }
                    Spot::Elsewhere => {}
                },
                _ => {}
            }
        }
    }
}

impl ShmHandler for Screen {
    fn shm_state(&mut self) -> &mut Shm {
        &mut self.shm
    }
}

impl ProvidesRegistryState for Screen {
    fn registry(&mut self) -> &mut RegistryState {
        &mut self.registry
    }
    registry_handlers![OutputState, SeatState];
}

smithay_client_toolkit::delegate_dispatch2!(Screen);

impl Dispatch<KdeOutputOrderV1, ()> for Screen {
    fn event(
        screen: &mut Self,
        _: &KdeOutputOrderV1,
        event: kde_output_order_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            kde_output_order_v1::Event::Output { output_name } => {
                screen.order_told.push(output_name);
            }
            kde_output_order_v1::Event::Done => {
                screen.order = std::mem::take(&mut screen.order_told);
            }
            _ => {}
        }
    }
}
delegate_registry!(Screen);
