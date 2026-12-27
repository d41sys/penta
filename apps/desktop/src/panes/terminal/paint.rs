//! How a screen row is drawn: the theme's ANSI palette, runs of styled mono text as wide as their
//! cells, the cursor, find matches and links laid over the text.

use std::ops::Range;

use weft::{Color, ColorExt, CopySep, El, Family, Scheme, Theme, rich, row, span};

use super::MIN_TEXT;
use super::screen::{Ink, Line, Run};
use crate::App;
use ui::{self, Tokens};

/// The 16 ANSI colours in `t`: the theme's ink and semantic colours and the system hues,
/// taken toward the strongest text until they read at 3:1 on the terminal's surface, so a
/// program's colours stay legible in the light theme and the dark one.
pub(super) fn ansi_palette(t: &Theme) -> [Color; 16] {
    use ui::color::{Hue, hue};
    let c = &t.colors;
    let dark = t.scheme == Scheme::Dark;
    let surface = ui::color::island(t);
    let legible = |color: Color| {
        let mut out = color;
        let mut step = 0.0;
        while out.contrast(surface) < 3.0 && step < 1.0 {
            step += 0.1;
            out = color.mix(c.text_strong, step);
        }
        out
    };
    let cyan = hue(t, Hue::Blue).mix(hue(t, Hue::Green), 0.5);
    let (black, white, bright_white) = if dark {
        (c.line_strong, c.text_body, c.text_strong)
    } else {
        (c.text_strong, c.text_faint, c.line_strong)
    };
    [
        black,
        legible(c.danger),
        legible(c.success),
        legible(c.warning),
        legible(hue(t, Hue::Blue)),
        legible(hue(t, Hue::Purple)),
        legible(cyan),
        white,
        c.text_muted,
        legible(hue(t, Hue::Red)),
        legible(hue(t, Hue::Green)),
        legible(hue(t, Hue::Yellow)),
        legible(hue(t, Hue::Blue).mix(bright_white, 0.25)),
        legible(hue(t, Hue::Pink)),
        legible(cyan.mix(bright_white, 0.25)),
        bright_white,
    ]
}

/// The xterm colour `i` of the 256: the 6x6x6 cube, then the grey ramp.
pub(super) fn xterm_256(i: u8) -> Color {
    const LEVEL: [u8; 6] = [0, 95, 135, 175, 215, 255];
    if i >= 232 {
        let v = 8 + 10 * (i - 232);
        return Color::rgba8(v, v, v, 255);
    }
    let n = usize::from(i.saturating_sub(16));
    Color::rgba8(LEVEL[n / 36], LEVEL[(n / 6) % 6], LEVEL[n % 6], 255)
}

/// `ink`, moved toward black or white (the one further from `on`) until it contrasts with
/// `on` at least `ratio` to one.
fn readable(ink: Color, on: Color, ratio: f32) -> Color {
    let (black, white) = (Color::rgba8(0, 0, 0, 255), Color::rgba8(255, 255, 255, 255));
    let end = if on.contrast(black) > on.contrast(white) {
        black
    } else {
        white
    };
    let mut out = ink;
    let mut step = 0.0;
    while out.contrast(on) < ratio && step < 1.0 {
        step += 0.1;
        out = ink.mix(end, step);
    }
    out
}

/// How the cursor is drawn.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CursorLook {
    /// A program holds the keys: a filled block.
    Block,
    /// The terminal does not have the focus: an outline.
    Outline,
}

/// The terminal's text size and line height: the interface's small text `delta` px larger or
/// smaller (Settings › Terminal › Text size), its line keeping that text's proportion.
pub(crate) fn text_metrics(tk: &Tokens, delta: i8) -> (f32, f32) {
    let small = tk.text.label;
    let size = (small.size + f32::from(delta)).max(MIN_TEXT);
    (size, (size * small.line / small.size).round())
}

/// What every cell of a screen is drawn with, worked out once per view.
#[derive(Clone, Copy)]
pub(super) struct Paint {
    pub cell_w: f32,
    pub line_h: f32,
    pub size: f32,
    pub palette: [Color; 16],
    pub fg: Color,
    /// The solid colour under the text: what inverse video turns into ink.
    bg: Color,
    cursor_fill: Color,
    cursor_line: Color,
    cursor: Option<CursorLook>,
    /// The tints of a find match and of the current one.
    find: (Color, Color),
    /// The grid's width: a scrollback row from a wider grid is drawn cut at it, as the
    /// screen's own rows are.
    pub cols: u16,
}

impl Paint {
    pub fn of(t: &Theme, tk: &Tokens, cursor: Option<CursorLook>, cols: u16, delta: i8) -> Paint {
        let (size, line_h) = text_metrics(tk, delta);
        Paint {
            cols,
            cell_w: ui::data_w(size, "0000000000") / 10.0,
            line_h,
            size,
            palette: ansi_palette(t),
            fg: t.colors.text_body,
            bg: ui::color::island(t),
            cursor_fill: t.colors.text_strong,
            cursor_line: t.colors.text_muted,
            cursor,
            find: (ui::color::find_mark(t), ui::color::find_current(t)),
        }
    }

    fn ink(&self, ink: Ink) -> Option<Color> {
        match ink {
            Ink::Default => None,
            Ink::Index(i) if i < 16 => Some(self.palette[usize::from(i)]),
            Ink::Index(i) => Some(xterm_256(i)),
            Ink::Rgb(r, g, b) => Some(Color::rgba8(r, g, b, 255)),
        }
    }

    /// One run: a text element as wide as its cells, so the grid stays aligned whatever the
    /// font does with a wide character.
    fn run(&self, run: &Run, key: String, tint: Tint) -> El<App> {
        let s = run.style;
        let mut fg = self.ink(s.fg).unwrap_or(self.fg);
        let mut bg = self.ink(s.bg);
        if s.inverse {
            (fg, bg) = (bg.unwrap_or(self.bg), Some(fg));
        }
        // A program picks its colours for a black screen. On a background it set, and for the
        // 256 colours, which no theme maps, the ink is moved until it reads.
        match bg {
            Some(on) if on != fg => fg = readable(fg, on, 4.5),
            None if matches!(s.fg, Ink::Index(16..)) => fg = readable(fg, self.bg, 3.0),
            _ => {}
        }
        if s.dim {
            fg = fg.with_alpha(fg.a * 0.6);
        }
        let look = self.cursor.filter(|_| run.cursor);
        if look == Some(CursorLook::Block) {
            (fg, bg) = (bg.unwrap_or(self.bg), Some(self.cursor_fill));
        } else if let Some(current) = tint.mark {
            bg = Some(if current { self.find.1 } else { self.find.0 });
        }
        let mut words = span(ui::text::sanitize_display(run.text.as_str()))
            .color(fg)
            .weight(if s.bold {
                ui::tokens::SEMIBOLD
            } else {
                ui::tokens::REGULAR
            });
        if s.italic {
            words = words.italic();
        }
        if s.underline || tint.link {
            words = words.underline();
        }
        let mut el = rich([words])
            .key(key)
            .family(Family::Mono)
            .font_size(self.size)
            .line_height(self.line_h)
            .max_lines(1)
            .w(f32::from(run.cells) * self.cell_w)
            .h(self.line_h)
            .shrink(0.0)
            .copy_after(CopySep::None);
        if let Some(bg) = bg {
            el = el.fill(bg);
        }
        if look == Some(CursorLook::Outline) {
            el = el.border(1.0, self.cursor_line);
        }
        el
    }

    /// A row of runs keyed `key`, its runs `key:<i>`; a copy ends it with a line break.
    pub fn line(&self, line: &Line, key: String, decor: &Decor) -> El<App> {
        let mut room = self.cols;
        let mut pieces = pieces(line, decor);
        if let Some((glyph, ink)) = decor.glyph
            && let Some((first, tint)) = pieces.first().cloned()
            && first.text.starts_with(' ')
        {
            let mut style = first.style;
            style.fg = ink;
            style.bold = true;
            let head = Run {
                text: glyph.to_string(),
                cells: 1,
                style,
                cursor: false,
            };
            pieces[0].0.text.remove(0);
            pieces[0].0.cells -= 1;
            if pieces[0].0.cells == 0 || pieces[0].0.text.is_empty() {
                pieces.remove(0);
            }
            pieces.insert(0, (head, tint));
        }
        let mut runs: Vec<El<App>> = Vec::with_capacity(pieces.len());
        for (i, (run, tint)) in pieces.iter().enumerate() {
            let key = format!("{key}:{i}");
            if run.cells <= room {
                runs.push(self.run(run, key, *tint));
                room -= run.cells;
                continue;
            }
            // A run of one-cell characters is cut to the room left; a run with a wide character
            // that does not fit is left out.
            if room > 0 && run.text.chars().count() == usize::from(run.cells) {
                let cut = Run {
                    text: run.text.chars().take(usize::from(room)).collect(),
                    cells: room,
                    ..run.clone()
                };
                runs.push(self.run(&cut, key, *tint));
            }
            break;
        }
        row()
            .key(key)
            .w_full()
            .h(self.line_h)
            .copy_after(CopySep::Line)
            .children(runs)
    }
}

/// What is laid over a row's text: find matches (byte ranges of the row's text, the current
/// one marked) and links.
#[derive(Clone, Default)]
pub(super) struct Decor {
    pub marks: Vec<(Range<usize>, bool)>,
    pub links: Vec<Range<usize>>,
    /// The native prompt's character, drawn in the first of the two blank cells the shell
    /// leaves at the start of the command line.
    pub glyph: Option<(char, Ink)>,
}

impl Decor {
    pub fn is_empty(&self) -> bool {
        self.marks.is_empty() && self.links.is_empty()
    }
}

/// How one piece of a row is tinted.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) struct Tint {
    /// A find match; `true` for the current one.
    pub mark: Option<bool>,
    pub link: bool,
}

/// The runs of `line` cut where a mark or link starts or ends, each with its tint. A run with
/// a wide character is not cut: it takes the tint of what it overlaps.
pub(super) fn pieces(line: &Line, decor: &Decor) -> Vec<(Run, Tint)> {
    if decor.is_empty() {
        return line.iter().map(|r| (r.clone(), Tint::default())).collect();
    }
    let tint_of = |from: usize, to: usize| Tint {
        mark: decor
            .marks
            .iter()
            .rev()
            .find(|(r, _)| r.start < to && from < r.end)
            .map(|(_, current)| *current),
        link: decor.links.iter().any(|r| r.start < to && from < r.end),
    };
    let mut out = Vec::with_capacity(line.len() + 4);
    let mut at = 0;
    for run in line {
        let end = at + run.text.len();
        let narrow = run.text.chars().count() == usize::from(run.cells);
        let mut cuts: Vec<usize> = Vec::new();
        if narrow {
            let edges = decor
                .marks
                .iter()
                .map(|(r, _)| r)
                .chain(decor.links.iter())
                .flat_map(|r| [r.start, r.end]);
            cuts.extend(
                edges.filter(|e| *e > at && *e < end && run.text.is_char_boundary(*e - at)),
            );
            cuts.sort_unstable();
            cuts.dedup();
        }
        let mut from = at;
        for to in cuts.into_iter().chain([end]) {
            let text = &run.text[from - at..to - at];
            let cells = if narrow {
                text.chars().count() as u16
            } else {
                run.cells
            };
            out.push((
                Run {
                    text: text.to_string(),
                    cells,
                    style: run.style,
                    cursor: run.cursor && from == at,
                },
                tint_of(from, to),
            ));
            from = to;
        }
        at = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_on_a_colour_is_moved_until_it_reads() {
        let green = Color::rgba8(20, 110, 40, 255);
        let black = Color::rgba8(20, 20, 20, 255);
        assert!(black.contrast(green) < 4.5);
        assert!(readable(black, green, 4.5).contrast(green) >= 4.5);
        let white = Color::rgba8(255, 255, 255, 255);
        assert_eq!(
            readable(white, black, 4.5),
            white,
            "what reads is left alone"
        );
    }
}
