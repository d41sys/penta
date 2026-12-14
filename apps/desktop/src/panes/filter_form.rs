//! The building blocks of a filter panel (History, Logger): a form of label and controls, the
//! label in a fixed column on the left (over its controls in a narrow panel). On/off options that
//! stand alone are checkboxes; sets (status classes, methods, tools, colours) are chips on a grid
//! of equal columns, every one outlined and the selected ones filled.

use weft::kit::ButtonVariant;
use weft::{Align, Cx, El, col, el, row};

use crate::App;
use crate::ui::{self, Kind, Tokens, space};

/// The label column's width beside its controls.
const LABEL_W: f32 = 104.0;
/// Under this panel width the label stacks over its controls.
const STACK_BELOW: f32 = 560.0;
/// The panel's own 1 px border, each side.
const BORDER: f32 = 1.0;

/// Where the controls of a row get their width.
#[derive(Clone, Copy)]
pub struct Form {
    stacked: bool,
    /// The width the controls of a row have.
    pub w: f32,
}

impl Form {
    /// The form of a panel `panel_w` wide.
    pub fn of(cx: &Cx, panel_w: f32) -> Form {
        let tk = Tokens::of(cx.theme());
        let stacked = panel_w < STACK_BELOW;
        let inner = panel_w - 2.0 * tk.inset - 2.0 * BORDER;
        Form {
            stacked,
            w: if stacked {
                inner
            } else {
                inner - LABEL_W - tk.block
            },
        }
    }
}

/// A row of the form: `name` in the label column, `control` beside it (under it when stacked).
pub fn line(cx: &Cx, form: Form, key: &str, name: &str, control: El<App>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let label = || ui::text::body(t, name).color(t.colors.text_muted);
    if form.stacked {
        return col()
            .key(key)
            .w_full()
            .gap(space::XS)
            .child(label())
            .child(control);
    }
    row()
        .key(key)
        .w_full()
        .gap(tk.block)
        .align(Align::Start)
        .child(
            row()
                .w(LABEL_W)
                .shrink(0.0)
                .h(tk.control_h)
                .align(Align::Center)
                .child(label()),
        )
        .child(col().grow(1.0).min_w(0.0).child(control))
}

/// `items` on a grid of equal columns that fill `w`: as many columns as fit items `min_w`
/// wide, then as few as keep the same rows, so no line is left with one item.
pub fn grid(cx: &Cx, w: f32, min_w: f32, row_gap: f32, items: Vec<El<App>>) -> El<App> {
    let gap = Tokens::of(cx.theme()).gap;
    let n = items.len().max(1);
    let fit = (((w + gap) / (min_w + gap)).floor() as usize).clamp(1, n);
    let cols = n.div_ceil(n.div_ceil(fit));
    let cell = ((w - gap * (cols - 1) as f32) / cols as f32).floor();
    let mut out = col().w_full().gap(row_gap);
    let mut items = items.into_iter().peekable();
    while items.peek().is_some() {
        let mut line = row().w_full().gap(gap).align(Align::Center);
        for item in items.by_ref().take(cols) {
            line = line.child(row().w(cell).shrink(0.0).child(item));
        }
        out = out.child(line);
    }
    out
}

/// A checkbox of the form, on its own 32 px line.
pub fn check(cx: &Cx, key: &str, label: &str, on: bool, f: impl Fn(&mut App) + 'static) -> El<App> {
    row()
        .w_full()
        .h(Tokens::of(cx.theme()).control_h)
        .align(Align::Center)
        .child(
            ui::checkbox(key, label)
                .state(on)
                .on_change(move |s: &mut App, _, _| f(s))
                .build(cx),
        )
}

/// A chip of a set: outlined, filled while on, as wide as its grid cell.
pub fn chip(
    cx: &Cx,
    key: String,
    label: &str,
    swatch: Option<weft::Color>,
    on: bool,
    f: impl Fn(&mut App) + 'static,
) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let mut b = ui::button(cx, &key, label, Kind::Quiet)
        .variant(ButtonVariant::Outline)
        .selected(on)
        .on_press(move |s: &mut App, _| f(s));
    if let Some(c) = swatch {
        let side = tk.icon * 0.75;
        b = b.lead(el().size(side, side).radius(tk.radius.tag).fill(c));
    }
    b.build(cx).w_full()
}

/// How wide a chip with `label` needs to be.
pub fn chip_w(cx: &Cx, label: &str, swatch: bool) -> f32 {
    let tk = Tokens::of(cx.theme());
    ui::text_w(tk.text.body.size, label)
        + 2.0 * tk.block
        + tk.gap
        + if swatch { tk.icon + tk.gap } else { 0.0 }
}

/// How wide a checkbox with `label` needs to be.
pub fn check_w(cx: &Cx, label: &str) -> f32 {
    let tk = Tokens::of(cx.theme());
    ui::text_w(tk.text.body.size, label) + tk.icon + 2.0 * tk.block
}

/// Chips, each with the width it needs, on a grid of equal columns.
pub fn chips(cx: &Cx, form: Form, items: Vec<(El<App>, f32)>) -> El<App> {
    let min = items.iter().map(|i| i.1).fold(0.0, f32::max);
    grid(
        cx,
        form.w,
        min,
        Tokens::of(cx.theme()).gap,
        items.into_iter().map(|i| i.0).collect(),
    )
}

/// Checkboxes on a grid of `columns` columns at most (one takes the whole line).
pub fn checks(cx: &Cx, form: Form, items: Vec<(El<App>, f32)>, columns: usize) -> El<App> {
    let gap = Tokens::of(cx.theme()).gap;
    let widest = items.iter().map(|i| i.1).fold(0.0, f32::max);
    let min = widest.max((form.w - gap * (columns - 1) as f32) / columns as f32);
    grid(
        cx,
        form.w,
        min,
        space::XXS,
        items.into_iter().map(|i| i.0).collect(),
    )
}

/// `words` with its first letter capital.
pub fn sentence(words: &str) -> String {
    let mut chars = words.chars();
    chars
        .next()
        .map_or_else(String::new, |c| c.to_uppercase().chain(chars).collect())
}
