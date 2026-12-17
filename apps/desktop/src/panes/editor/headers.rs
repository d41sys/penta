//! The headers table: one look for every name and value list of a message, read-only in the
//! viewer's Headers view and editable in the Inspector.
//!
//! A row is the name (mono, the key colour, in a column as wide as the longest name so a name
//! is never cut) and the value (mono, the body colour, taking the rest). Read-only, a value is
//! cut with an ellipsis and a tooltip, or wraps when the viewer wraps. Editable, the name and
//! value are the same words in cells that look like text until the pointer is over them: no
//! box per cell. [`head`] is the muted column header over the rows.

use std::rc::Rc;

use weft::{Act, Align, Color, Cx, El, Family, Theme, col, el, row, text, text_field};

use crate::App;
use crate::theme::{self, Syntax};
use crate::ui::{self, Tokens, color, space};

/// The name column's least and greatest width. A name wider than the greatest wraps.
const NAME_MIN: f32 = 96.0;
const NAME_MAX: f32 = 260.0;

/// Room each side of a cell's words: the same read-only and editable, so the words do not move
/// when a row becomes a field.
const CELL_X: f32 = space::SM;

/// The colours and metrics the table draws with, copied out of the theme so a `memo` can own
/// them.
#[derive(Clone, Copy)]
pub struct Look {
    pub size: f32,
    pub line_h: f32,
    pub name: Color,
    pub value: Color,
    pub muted: Color,
    pub line: Color,
    /// The header row's fill.
    pub head: Color,
    pub inset: f32,
    pub gap: f32,
    /// A row's height: the grid's, which is a control's, so a cell is a control high.
    pub row_h: f32,
}

impl Look {
    pub fn of(t: &Theme) -> Look {
        let tk = Tokens::of(t);
        Look {
            size: tk.text.label.size,
            line_h: tk.text.label.line,
            name: theme::syntax_color(t, Syntax::Key),
            value: t.colors.text_body,
            muted: t.colors.text_muted,
            line: color::hairline(t),
            head: color::head(t),
            // A table in a well starts clear of the well's own inset and line.
            inset: tk.inset + space::SM,
            gap: tk.gap,
            row_h: tk.row_h,
        }
    }

    /// The same table with no inset of its own, for one that sits in a padded region (the
    /// Inspector's sections): its words line up with the region's.
    pub fn flush(self) -> Look {
        Look {
            inset: CELL_X,
            ..self
        }
    }

    /// The room above and below a line of words in a row.
    fn lead(&self) -> f32 {
        (self.row_h - self.line_h) / 2.0
    }

    fn mono(&self, e: El<App>) -> El<App> {
        e.family(Family::Mono)
            .font_size(self.size)
            .line_height(self.line_h)
    }
}

/// The name column's width for `names`: the longest, between [`NAME_MIN`] and [`NAME_MAX`].
pub fn name_w<'a>(look: &Look, names: impl IntoIterator<Item = &'a str>) -> f32 {
    let widest = names
        .into_iter()
        .map(|n| ui::data_w(look.size, n))
        .fold(0.0, f32::max);
    (widest + 2.0 * CELL_X).clamp(NAME_MIN, NAME_MAX)
}

/// How a row is as high as its words: exactly one line (`Fixed`), or as many as its cells
/// take from the top (`Wrapped`), or at least one line with its cells centred (`Grown`, where a
/// control taller than a line ends the row).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Height {
    Fixed,
    Wrapped,
    Grown,
}

fn frame(look: &Look, name_w: f32, height: Height, name: El<App>, value: El<App>) -> El<App> {
    let base = match height {
        Height::Fixed => row().h(look.row_h),
        Height::Wrapped | Height::Grown => row().min_h(look.row_h),
    };
    // No shrink: a list squeezes its rows to the heights it last measured.
    base.w_full()
        .shrink(0.0)
        .align(if height == Height::Wrapped {
            Align::Start
        } else {
            Align::Center
        })
        .pad_xy(look.inset - CELL_X, 0.0)
        .gap(look.gap)
        .children((height != Height::Grown).then(|| {
            el().absolute()
                .left(0.0)
                .right(0.0)
                .bottom(0.0)
                .h(1.0)
                .fill(look.line)
        }))
        .child(name.w(name_w).shrink(0.0))
        .child(value.w(0.0).grow(1.0))
}

fn height_of(wrap: bool) -> Height {
    if wrap { Height::Wrapped } else { Height::Fixed }
}

/// The column header over the rows: Name and Value, muted. Its texts are `<key>-n` and
/// `<key>-v`.
pub fn head(look: &Look, key: &str, name_w: f32, wrap: bool) -> El<App> {
    let word = |s: &str, k: String| {
        text(s.to_string())
            .font_size(look.size)
            .line_height(look.line_h)
            .color(look.muted)
            .max_lines(1)
            .pad_xy(CELL_X, 0.0)
            .key(k)
    };
    frame(
        look,
        name_w,
        height_of(wrap),
        word("Name", format!("{key}-n")),
        word("Value", format!("{key}-v")),
    )
    .fill(look.head)
}

/// A read-only row. `name` takes `name_color` (the key colour for a header, the start line's
/// own for the start line). `key` names the row's two texts `<key>-n` and `<key>-v`.
pub fn read_row(
    look: &Look,
    key: &str,
    name_w: f32,
    wrap: bool,
    (name, value): (&str, &str),
    name_color: Color,
) -> El<App> {
    let name = look
        .mono(text(name.to_string()))
        .color(name_color)
        .pad_xy(CELL_X, 0.0)
        .key(format!("{key}-n"));
    let value_el = look
        .mono(text(value.to_string()))
        .color(look.value)
        .pad_xy(CELL_X, 0.0)
        .key(format!("{key}-v"));
    // A value that is cut says all of itself in a tooltip; one that wraps shows it all.
    let value_el = if wrap {
        value_el
    } else {
        value_el.max_lines(1).tooltip(value.to_string())
    };
    frame(look, name_w, height_of(wrap), name, value_el)
}

/// An editable cell: the words of a read-only cell, in a field that shows its frame and fill
/// only while it has the focus. The cell is keyed `<key>` and its field `<key>:input`, as a
/// text input's are.
/// What a cell does with its text, and with Return.
pub type Change = Box<dyn Fn(&mut App, &mut Act, &str)>;
pub type Submit = Rc<dyn Fn(&mut App, &mut Act)>;

pub struct Cell<'a> {
    key: &'a str,
    label: &'a str,
    value: &'a str,
    ink: Color,
    placeholder: Option<&'a str>,
    on_change: Change,
    on_submit: Option<Submit>,
}

pub fn cell<'a>(
    key: &'a str,
    label: &'a str,
    value: &'a str,
    ink: Color,
    on_change: impl Fn(&mut App, &mut Act, &str) + 'static,
) -> Cell<'a> {
    Cell {
        key,
        label,
        value,
        ink,
        placeholder: None,
        on_change: Box::new(on_change),
        on_submit: None,
    }
}

impl Cell<'_> {
    pub fn placeholder(mut self, words: &'static str) -> Self {
        self.placeholder = Some(words);
        self
    }

    /// Return in the cell.
    pub fn on_submit(mut self, f: impl Fn(&mut App, &mut Act) + 'static) -> Self {
        self.on_submit = Some(Rc::new(f));
        self
    }

    pub fn build(self, cx: &Cx) -> El<App> {
        let field_key = format!("{}:input", self.key);
        let t = cx.theme();
        let look = Look::of(t);
        let tk = Tokens::of(t);
        let focused = cx.is_focused(&field_key);
        let edge = |on: bool, c: Color| if on { c } else { Color::TRANSPARENT };
        let mut field = look
            .mono(text_field(field_key))
            .label(self.label)
            .value(&ui::text::sanitize_display(self.value))
            .color(self.ink)
            .spellcheck(false)
            .w_full()
            .h(look.row_h)
            .pad_xy(CELL_X, look.lead())
            .radius(tk.radius.control)
            .fill(edge(focused, color::well(t)))
            .border(1.0, edge(focused, color::field_focus(t)))
            .focus_ring(Color::TRANSPARENT)
            .hover_fill(color::hover(t));
        if let Some(words) = self.placeholder {
            field = field.placeholder(words);
        }
        let on_change = self.on_change;
        field = field.on_change(move |s: &mut App, a, v: &str| on_change(s, a, v));
        if let Some(f) = self.on_submit {
            field = field.on_submit(move |s: &mut App, a| f(s, a));
        }
        col().key(self.key.to_string()).child(field)
    }
}

/// An editable row: `name` and `value` are cells (or, with no name cell, a read-only name),
/// then the control that removes it (`remove`) or adds it, at the row's end.
pub fn edit_row(
    look: &Look,
    name_w: f32,
    name: El<App>,
    value: El<App>,
    end: Option<El<App>>,
) -> El<App> {
    let r = frame(look, name_w, Height::Grown, name, value);
    match end {
        Some(end) => r.child(end.shrink(0.0)),
        None => r,
    }
}

/// A read-only name in an editable row (the request line's parts): the words of a name cell.
pub fn fixed_name(look: &Look, name: &str) -> El<App> {
    look.mono(text(name.to_string()))
        .color(look.muted)
        .max_lines(1)
        .pad_xy(CELL_X, 0.0)
}

/// A read-only value in an editable row.
pub fn fixed_value(look: &Look, value: &str) -> El<App> {
    look.mono(text(ui::text::sanitize_display(value)))
        .color(look.value)
        .max_lines(1)
        .pad_xy(CELL_X, 0.0)
}
