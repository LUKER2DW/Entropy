//! The secure prompt's picture drawn into pixels: the frames of the Linux screen
//! (`wayland_screen.rs`) and the screenshots' preview of it. It is the Windows prompt's
//! picture (`own_desktop.rs`, drawn there by GDI): pure black; in the middle of the screen the
//! title, what this is, the field with what is typed as dots (or the characters while the eye
//! is open), one to a cell, centred on the field and wrapped onto more lines when longer than
//! a line, the cursor where the next character goes, the eye at the field's right end, Caps
//! Lock's line while it is on, and the keys; every line in one monospaced font, the same
//! sizes and colours, placed by the same [`layout`], [`field`] and [`TextGrid`].

// Where only the preview uses it, the places it records for clicks are never read.
#![cfg_attr(
    not(all(target_os = "linux", feature = "linux-prompt")),
    allow(dead_code)
)]

use ab_glyph::{Font, FontRef, PxScale, ScaleFont, point};
use ab_glyph_rasterizer::Rasterizer;
use anyhow::{Result, anyhow};

use super::{Area, PromptWords, TYPED_LINE, TextGrid, Typing, field, layout, wrapped};

/// Pure black, light grey words, the field's line: the Windows prompt's colours.
const BACKGROUND: [u8; 3] = [0x00, 0x00, 0x00];
const INK: [u8; 3] = [0xD9, 0xD9, 0xD9];
const GRAPHITE: [u8; 3] = [0x7C, 0x7C, 0x7C];
const FRAME: [u8; 3] = [0x44, 0x44, 0x44];

/// Text sizes (the em), in pixels at 100%: the Windows prompt's.
const TITLE: i32 = 22;
const LEAD: i32 = 14;
const TYPED: i32 = 20;
const SMALL: i32 = 13;

/// A frame's pixels: 4 bytes each, blue, green, red and one left opaque (Wayland's
/// XRGB8888 as it lies in memory), row after row.
pub(super) struct Canvas<'a> {
    pub pixels: &'a mut [u8],
    pub width: i32,
    pub height: i32,
}

impl Canvas<'_> {
    fn index(&self, x: i32, y: i32) -> Option<usize> {
        if x < 0 || y < 0 || x >= self.width || y >= self.height {
            return None;
        }
        let i = usize::try_from(y * self.width + x).ok()? * 4;
        (i + 4 <= self.pixels.len()).then_some(i)
    }

    fn clear(&mut self) {
        let [r, g, b] = BACKGROUND;
        for pixel in self.pixels.as_chunks_mut::<4>().0 {
            *pixel = [b, g, r, 0xFF];
        }
    }

    /// Every pixel black: an output other than the one the prompt shows on.
    pub(super) fn black(&mut self) {
        for pixel in self.pixels.as_chunks_mut::<4>().0 {
            *pixel = [0, 0, 0, 0xFF];
        }
    }

    /// `color` laid over pixel `x`, `y` with `coverage` (0 to 1).
    fn blend(&mut self, x: i32, y: i32, color: [u8; 3], coverage: f32) {
        let Some(i) = self.index(x, y) else {
            return;
        };
        let a = coverage.clamp(0.0, 1.0);
        if a <= 0.0 {
            return;
        }
        // Memory order is blue, green, red.
        for (byte, channel) in [(i + 2, color[0]), (i + 1, color[1]), (i, color[2])] {
            let old = f32::from(self.pixels[byte]);
            let mixed = old + (f32::from(channel) - old) * a;
            self.pixels[byte] = mixed.round().clamp(0.0, 255.0) as u8;
        }
    }

    fn fill(&mut self, area: Area, color: [u8; 3]) {
        for y in area.top.max(0)..area.bottom.min(self.height) {
            for x in area.left.max(0)..area.right.min(self.width) {
                self.blend(x, y, color, 1.0);
            }
        }
    }
}

/// The font every line is drawn in.
pub(super) struct Face<'f> {
    font: FontRef<'f>,
}

impl<'f> Face<'f> {
    pub fn new(font: &'f [u8]) -> Result<Self> {
        let font = FontRef::try_from_slice(font)
            .map_err(|_| anyhow!("the prompt's font can't be read"))?;
        Ok(Self { font })
    }
}

/// How a block of text is drawn: one line in the middle of its room, or wrapped from its
/// top (words; a long run of characters breaks where the line ends).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lines {
    One,
    Wrapped,
}

/// The face at one scale (DPI, 96 = 100%), drawing into one canvas.
struct Painter<'a, 'f> {
    face: &'a Face<'f>,
    scale: i32,
}

impl Painter<'_, '_> {
    fn px(&self, n: i32) -> i32 {
        n * self.scale / 96
    }

    /// The font's scale for an em of `size` pixels at 100% (as Windows' `CreateFontW` with a
    /// negative height).
    fn size(&self, size: i32) -> PxScale {
        let font = &self.face.font;
        let em = font.units_per_em().unwrap_or(1000.0);
        PxScale::from(self.px(size) as f32 * font.height_unscaled() / em)
    }

    fn advance(&self, size: PxScale, c: char) -> f32 {
        let font = self.face.font.as_scaled(size);
        font.h_advance(font.glyph_id(c))
    }

    fn width(&self, size: PxScale, text: &str) -> f32 {
        text.chars().map(|c| self.advance(size, c)).sum()
    }

    /// Ascent, the height of a line's glyphs (ascent to descent) and a line's step.
    fn metrics(&self, size: PxScale) -> (f32, f32, f32) {
        let font = self.face.font.as_scaled(size);
        let glyphs = font.ascent() - font.descent();
        (font.ascent(), glyphs, glyphs + font.line_gap())
    }

    /// Character `c` with its left at `left` and its baseline at `baseline`.
    fn glyph(&self, canvas: &mut Canvas, c: char, size: PxScale, at: (f32, f32), color: [u8; 3]) {
        let font = &self.face.font;
        let glyph = font
            .glyph_id(c)
            .with_scale_and_position(size, point(at.0, at.1));
        if let Some(outline) = font.outline_glyph(glyph) {
            let bounds = outline.px_bounds();
            let (left, top) = (bounds.min.x as i32, bounds.min.y as i32);
            outline.draw(|x, y, coverage| {
                let (x, y) = (i32::try_from(x).unwrap_or(0), i32::try_from(y).unwrap_or(0));
                canvas.blend(left + x, top + y, color, coverage);
            });
        }
    }

    fn run(&self, canvas: &mut Canvas, text: &str, size: PxScale, at: (f32, f32), color: [u8; 3]) {
        let mut left = at.0;
        for c in text.chars() {
            self.glyph(canvas, c, size, (left, at.1), color);
            left += self.advance(size, c);
        }
    }

    /// `text` broken into lines no wider than `width`: at the last space that fits, or where
    /// the line ends when a word alone is wider; each line without its trailing spaces.
    fn wrap<'t>(&self, text: &'t str, size: PxScale, width: f32) -> Vec<&'t str> {
        let mut rows = Vec::new();
        for paragraph in text.split('\n') {
            let mut start = 0;
            let mut x = 0.0;
            let mut space = None;
            for (i, c) in paragraph.char_indices() {
                let advance = self.advance(size, c);
                if c == ' ' {
                    space = Some(i);
                } else if x + advance > width && i > start {
                    let end = space.filter(|&s| s > start).unwrap_or(i);
                    rows.push(paragraph[start..end].trim_end());
                    start = if end < i { end + 1 } else { end };
                    x = self.width(size, &paragraph[start..i]);
                    space = None;
                }
                x += advance;
            }
            rows.push(paragraph[start..].trim_end());
        }
        rows
    }

    /// `text` centred in `area`, on one line or wrapped.
    fn words(
        &self,
        canvas: &mut Canvas,
        text: &str,
        area: Area,
        size: i32,
        color: [u8; 3],
        lines: Lines,
    ) {
        if text.is_empty() {
            return;
        }
        let size = self.size(size);
        let (ascent, glyphs, step) = self.metrics(size);
        let width = (area.right - area.left) as f32;
        let rows = match lines {
            Lines::One => vec![text],
            Lines::Wrapped => self.wrap(text, size, width),
        };
        let mut top = match lines {
            Lines::One => area.top as f32 + ((area.bottom - area.top) as f32 - glyphs) / 2.0,
            Lines::Wrapped => area.top as f32,
        };
        for row in rows {
            if top >= area.bottom as f32 {
                break;
            }
            let left = area.left as f32 + (width - self.width(size, row)) / 2.0;
            self.run(canvas, row, size, (left, (top + ascent).round()), color);
            top += step;
        }
    }

    /// A shape filled by `draw`'s outline, in a box from `left`, `top`, `width` × `height`
    /// pixels (the outline's points relative to that box).
    fn shape(
        canvas: &mut Canvas,
        corner: (i32, i32),
        box_size: (i32, i32),
        color: [u8; 3],
        draw: impl FnOnce(&mut Rasterizer),
    ) {
        let (w, h) = (
            usize::try_from(box_size.0.max(1)).unwrap_or(1),
            usize::try_from(box_size.1.max(1)).unwrap_or(1),
        );
        let mut rasterizer = Rasterizer::new(w, h);
        draw(&mut rasterizer);
        rasterizer.for_each_pixel_2d(|x, y, coverage| {
            let (x, y) = (i32::try_from(x).unwrap_or(0), i32::try_from(y).unwrap_or(0));
            canvas.blend(corner.0 + x, corner.1 + y, color, coverage);
        });
    }

    /// A dot standing for a typed character, in the middle of its cell.
    fn dot(&self, canvas: &mut Canvas, centre: (f32, f32), color: [u8; 3]) {
        let radius = self.px(TYPED) as f32 * 0.22;
        let corner = (
            (centre.0 - radius).floor() as i32 - 1,
            (centre.1 - radius).floor() as i32 - 1,
        );
        let side = (radius * 2.0).ceil() as i32 + 3;
        let local = (centre.0 - corner.0 as f32, centre.1 - corner.1 as f32);
        Self::shape(canvas, corner, (side, side), color, |r| {
            circle(r, local, radius, true);
        });
    }

    /// The field's line: one pixel (at 100%) along the bottom of `area`, its whole width.
    fn frame(&self, canvas: &mut Canvas, area: Area) {
        let line = Area {
            top: area.bottom - self.px(1).max(1),
            ..area
        };
        canvas.fill(line, FRAME);
    }

    /// A straight stroke `width` wide from `from` to `to`.
    fn stroke(canvas: &mut Canvas, from: (f32, f32), to: (f32, f32), width: f32, color: [u8; 3]) {
        let (dx, dy) = (to.0 - from.0, to.1 - from.1);
        let length = dx.hypot(dy).max(f32::EPSILON);
        let (nx, ny) = (-dy / length * width / 2.0, dx / length * width / 2.0);
        let corners = [
            (from.0 + nx, from.1 + ny),
            (to.0 + nx, to.1 + ny),
            (to.0 - nx, to.1 - ny),
            (from.0 - nx, from.1 - ny),
        ];
        let left = corners.iter().map(|c| c.0).fold(f32::MAX, f32::min).floor() as i32 - 1;
        let top = corners.iter().map(|c| c.1).fold(f32::MAX, f32::min).floor() as i32 - 1;
        let right = corners.iter().map(|c| c.0).fold(f32::MIN, f32::max).ceil() as i32 + 1;
        let bottom = corners.iter().map(|c| c.1).fold(f32::MIN, f32::max).ceil() as i32 + 1;
        Self::shape(
            canvas,
            (left, top),
            (right - left, bottom - top),
            color,
            |r| {
                let at = |c: (f32, f32)| point(c.0 - left as f32, c.1 - top as f32);
                for (i, &corner) in corners.iter().enumerate() {
                    r.draw_line(at(corner), at(corners[(i + 1) % corners.len()]));
                }
            },
        );
    }

    /// The eye in the middle of `area`: an eye's outline and its pupil, with a stroke across
    /// it while what was typed shows (a gap in the background's colour first, then the line,
    /// as on Windows).
    fn eye(&self, canvas: &mut Canvas, area: Area, crossed: bool) {
        let side = self.px(20);
        let unit = side as f32 / 24.0;
        let corner = (
            (area.left + area.right) / 2 - side / 2,
            (area.top + area.bottom) / 2 - side / 2,
        );
        // On a 24-unit grid: the outline as two arcs each way (a ring 2 units wide), the
        // pupil a ring around the middle.
        Self::shape(canvas, corner, (side, side), GRAPHITE, |r| {
            let p = |x: f32, y: f32| point(x * unit, y * unit);
            r.draw_quad(p(1.0, 12.0), p(12.0, -3.3), p(23.0, 12.0));
            r.draw_quad(p(23.0, 12.0), p(12.0, 27.3), p(1.0, 12.0));
            r.draw_quad(p(3.0, 12.0), p(12.0, 23.3), p(21.0, 12.0));
            r.draw_quad(p(21.0, 12.0), p(12.0, 0.7), p(3.0, 12.0));
            let middle = (12.0 * unit, 12.0 * unit);
            circle(r, middle, 4.0 * unit, true);
            circle(r, middle, 2.0 * unit, false);
        });
        if crossed {
            let cx = ((area.left + area.right) / 2) as f32;
            let cy = ((area.top + area.bottom) / 2) as f32;
            let reach = self.px(9) as f32;
            for (color, width) in [(BACKGROUND, self.px(5)), (GRAPHITE, self.px(2))] {
                Self::stroke(
                    canvas,
                    (cx - reach, cy + reach),
                    (cx + reach, cy - reach),
                    width.max(1) as f32,
                    color,
                );
            }
        }
    }
}

/// A circle's outline of four cubic curves: clockwise on screen fills it, the other way
/// round cuts it out of a shape around it.
fn circle(r: &mut Rasterizer, centre: (f32, f32), radius: f32, clockwise: bool) {
    const K: f32 = 0.552_284_8;
    let (cx, cy) = centre;
    let k = radius * K;
    let quarters = [
        [
            (cx + radius, cy),
            (cx + radius, cy + k),
            (cx + k, cy + radius),
            (cx, cy + radius),
        ],
        [
            (cx, cy + radius),
            (cx - k, cy + radius),
            (cx - radius, cy + k),
            (cx - radius, cy),
        ],
        [
            (cx - radius, cy),
            (cx - radius, cy - k),
            (cx - k, cy - radius),
            (cx, cy - radius),
        ],
        [
            (cx, cy - radius),
            (cx + k, cy - radius),
            (cx + radius, cy - k),
            (cx + radius, cy),
        ],
    ];
    let p = |c: (f32, f32)| point(c.0, c.1);
    for [a, b, c, d] in quarters {
        if clockwise {
            r.draw_cubic(p(a), p(b), p(c), p(d));
        } else {
            r.draw_cubic(p(d), p(c), p(b), p(a));
        }
    }
}

/// What a frame shows.
pub(super) struct Scene<'a> {
    pub words: &'a PromptWords,
    pub typing: &'a Typing,
    /// The eye is open: the characters, not dots.
    pub shown: bool,
    pub caret_on: bool,
    pub caps: bool,
}

/// Where the field, its text and the eye were drawn, for clicks.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Drawn {
    pub eye: Area,
    pub frame: Area,
    pub grid: TextGrid,
}

/// One frame of the prompt over the whole canvas, at `scale` (DPI, 96 = 100%).
pub(super) fn paint(canvas: &mut Canvas, face: &Face, scale: i32, scene: &Scene) -> Drawn {
    canvas.clear();
    let painter = Painter { face, scale };
    let screen = Area {
        left: 0,
        top: 0,
        right: canvas.width,
        bottom: canvas.height,
    };
    let count = scene.typing.buffer.char_count();
    let cursor = scene.typing.cursor.min(count);
    let typed = painter.size(TYPED);
    let cell = (painter.advance(typed, '0').round() as i32).max(1);
    let line = painter.px(TYPED_LINE);
    let one = field(layout(screen, scale, 1).typed, scale);
    let per_line = usize::try_from((one.text.right - one.text.left) / cell)
        .unwrap_or(1)
        .max(1);
    let wrap = wrapped(count, cursor, per_line);
    let places = layout(screen, scale, i32::try_from(wrap.shown).unwrap_or(1));
    let parts = field(places.typed, scale);
    painter.words(
        canvas,
        &scene.words.title,
        places.title,
        TITLE,
        INK,
        Lines::Wrapped,
    );
    painter.words(
        canvas,
        &scene.words.lead,
        places.lead,
        LEAD,
        GRAPHITE,
        Lines::Wrapped,
    );
    painter.frame(canvas, parts.frame);

    let grid = TextGrid {
        text: parts.text,
        cell,
        line,
        per_line,
        first: wrap.first,
    };
    // What is typed on the lines shown: each character (from the buffer, one at a time) or a
    // dot, in the middle of its cell.
    let from = wrap.first * per_line;
    let to = ((wrap.first + wrap.shown) * per_line).min(count);
    if scene.shown {
        let (ascent, glyphs, _) = painter.metrics(typed);
        let baseline = ((line as f32 - glyphs) / 2.0 + ascent).round();
        let text = scene.typing.buffer.as_str();
        for (k, c) in text.chars().skip(from).take(to - from).enumerate() {
            let (left, top) = grid.cell_at(from + k, count);
            let inset = (cell as f32 - painter.advance(typed, c)) / 2.0;
            painter.glyph(
                canvas,
                c,
                typed,
                (left as f32 + inset, top as f32 + baseline),
                INK,
            );
        }
    } else {
        for k in 0..to - from {
            let (left, top) = grid.cell_at(from + k, count);
            let centre = (
                left as f32 + cell as f32 / 2.0,
                top as f32 + line as f32 / 2.0,
            );
            painter.dot(canvas, centre, INK);
        }
    }
    if scene.caret_on {
        let row = i32::try_from(wrap.cursor_line - wrap.first).unwrap_or(0);
        let column = i32::try_from(wrap.cursor_column).unwrap_or(0);
        let x = grid.line_left(wrap.cursor_line, count) + column * cell;
        let top = parts.text.top + row * line + painter.px(4);
        let bar = Area {
            left: x,
            top,
            right: x + painter.px(2).max(1),
            bottom: top + line - painter.px(8),
        };
        canvas.fill(bar, INK);
    }
    painter.eye(canvas, parts.eye, scene.shown);
    if scene.caps {
        painter.words(
            canvas,
            &scene.words.caps,
            places.caps,
            SMALL,
            GRAPHITE,
            Lines::One,
        );
    }
    painter.words(
        canvas,
        &scene.words.keys,
        places.keys,
        SMALL,
        GRAPHITE,
        Lines::Wrapped,
    );
    Drawn {
        eye: parts.eye,
        frame: parts.frame,
        grid,
    }
}

/// The Linux screen's picture, for the screenshots and their review: `typed` typed (shown
/// as dots, or as itself while `shown`), the cursor at its end, Caps Lock's line if `caps`,
/// `width` × `height` pixels at `scale` (DPI, 96 = 100%), in `font`. RGBA, row after row.
#[allow(clippy::too_many_arguments)]
pub fn preview(
    words: &PromptWords,
    font: &[u8],
    width: u32,
    height: u32,
    scale: i32,
    typed: &str,
    shown: bool,
    caps: bool,
) -> Result<Vec<u8>> {
    let face = Face::new(font)?;
    let mut typing = Typing::default();
    typing.buffer.push_str(typed);
    typing.cursor = typing.buffer.char_count();
    let (w, h) = (i32::try_from(width)?, i32::try_from(height)?);
    let mut pixels = vec![0u8; usize::try_from(width)? * usize::try_from(height)? * 4];
    let scene = Scene {
        words,
        typing: &typing,
        shown,
        caret_on: true,
        caps,
    };
    paint(
        &mut Canvas {
            pixels: &mut pixels,
            width: w,
            height: h,
        },
        &face,
        scale,
        &scene,
    );
    for pixel in pixels.as_chunks_mut::<4>().0 {
        pixel.swap(0, 2);
        pixel[3] = 0xFF;
    }
    Ok(pixels)
}
