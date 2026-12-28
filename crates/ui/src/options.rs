//! [`option_list`]: a group of on/off options read as a list, not a wall of boxes. Each row is
//! a checkbox with a title and a one-line description; the rows run in one
//! column, or two where the region is wide enough. The header names the group, counts what is
//! on (`3 of 12`) and has All and None. Tab reaches every box; Space toggles it.

use std::rc::Rc;

use weft::{Act, Align, Cx, El, col, el, row};

use super::checks::checkbox;
use super::controls::{Kind, button};
use super::text;
use super::tokens::{Tokens, space};

/// One option: its control's key, title, description and state.
pub struct Opt {
    key: String,
    title: String,
    description: String,
    on: bool,
}

type Toggle<S> = Rc<dyn Fn(&mut S, &mut Act, usize, bool)>;
type All<S> = Rc<dyn Fn(&mut S, &mut Act, bool)>;

/// A titled list of options; see the module.
pub struct OptionList<S> {
    key: String,
    title: String,
    options: Vec<Opt>,
    columns: usize,
    on_toggle: Option<Toggle<S>>,
    on_all: Option<All<S>>,
}

/// Options named `title`; All is `<key>-all` and None `<key>-none`.
pub fn option_list<S: 'static>(key: &str, title: &str) -> OptionList<S> {
    OptionList {
        key: key.to_string(),
        title: title.to_string(),
        options: Vec::new(),
        columns: 1,
        on_toggle: None,
        on_all: None,
    }
}

impl<S: 'static> OptionList<S> {
    /// An option keyed `key` (its checkbox), with a one-line `description` (empty for none).
    pub fn option(
        mut self,
        key: impl Into<String>,
        title: impl Into<String>,
        description: impl Into<String>,
        on: bool,
    ) -> Self {
        self.options.push(Opt {
            key: key.into(),
            title: title.into(),
            description: description.into(),
            on,
        });
        self
    }

    /// Two columns instead of one: in a wide region (`Size::Wide`).
    pub fn two_columns(mut self, on: bool) -> Self {
        self.columns = if on { 2 } else { 1 };
        self
    }

    /// Option `i` turned on or off.
    pub fn on_toggle(mut self, f: impl Fn(&mut S, &mut Act, usize, bool) + 'static) -> Self {
        self.on_toggle = Some(Rc::new(f));
        self
    }

    /// All (`true`) or None (`false`); without it the header has no buttons.
    pub fn on_all(mut self, f: impl Fn(&mut S, &mut Act, bool) + 'static) -> Self {
        self.on_all = Some(Rc::new(f));
        self
    }

    pub fn build(self, cx: &Cx) -> El<S> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let total = self.options.len();
        let on = self.options.iter().filter(|o| o.on).count();
        let mut head = row()
            .key(format!("{}-head", self.key))
            .w_full()
            .h(tk.control_h)
            .gap(tk.gap)
            .align(Align::Center)
            .child(text::body_strong(t, self.title.as_str()))
            .child(
                text::label(
                    t,
                    cx.format("ui.of_total", &[("on", &on), ("total", &total)]),
                )
                .key(format!("{}-count", self.key))
                .tabular_nums(),
            )
            .child(el().grow(1.0));
        if let Some(all) = &self.on_all {
            let (a, b) = (Rc::clone(all), Rc::clone(all));
            head = head
                .child(
                    button(
                        cx,
                        &format!("{}-all", self.key),
                        cx.text("ui.all"),
                        Kind::Ghost,
                    )
                    .disabled(on == total)
                    .on_press(move |s: &mut S, act| a(s, act, true))
                    .build(cx),
                )
                .child(
                    button(
                        cx,
                        &format!("{}-none", self.key),
                        cx.text("ui.none"),
                        Kind::Ghost,
                    )
                    .disabled(on == 0)
                    .on_press(move |s: &mut S, act| b(s, act, false))
                    .build(cx),
                );
        }
        let columns = self.columns;
        let per = total.div_ceil(columns);
        let mut cols = row().w_full().gap(tk.inset).align(Align::Start);
        let mut items = self.options.into_iter().enumerate();
        for _ in 0..columns {
            let mut c = col().w(0.0).grow(1.0).min_w(0.0);
            for _ in 0..per {
                let Some((i, o)) = items.next() else { break };
                c = c.child(option_row(cx, i, o, self.on_toggle.clone()));
            }
            cols = cols.child(c);
        }
        col()
            .key(self.key)
            .w_full()
            .gap(space::XS)
            .child(head)
            .child(cols)
    }
}

/// One option: the box, then its title over its description, the whole row a target.
fn option_row<S: 'static>(cx: &Cx, i: usize, o: Opt, f: Option<Toggle<S>>) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let on = o.on;
    let control = {
        let f = f.clone();
        checkbox(o.key.as_str(), o.title.as_str())
            .state(on)
            .hide_label()
            .on_change(move |s: &mut S, a, c| {
                if let Some(f) = &f {
                    f(s, a, i, c.is_on());
                }
            })
            .build(cx)
    };
    let mut words = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(space::XXS)
        .child(text::body(t, o.title.as_str()).max_lines(1));
    if !o.description.is_empty() {
        words = words.child(text::label(t, o.description.as_str()).tooltip(o.description.clone()));
    }
    let press = f;
    row()
        .key(format!("{}-row", o.key))
        .w_full()
        .min_h(tk.control_h)
        .pad_xy(0.0, space::XS)
        .gap(tk.gap)
        .align(Align::Center)
        .cursor(weft::Cursor::Pointer)
        .child(control)
        .child(words)
        .on_press_with(move |s: &mut S, a| {
            if let Some(f) = &press {
                f(s, a, i, !on);
            }
        })
}
