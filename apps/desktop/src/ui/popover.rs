//! [`popover_panel`]: the panel a toolbar button opens (Filter, Table settings): a title row,
//! a body that scrolls when the window is short, and a footer with Reset and Done. It hangs
//! under its trigger, its end on the trigger's end, flips above when there is no room under
//! it, and stays inside the window (Weft's placement).
//!
//! [`table_settings`] is the body of a Table settings panel: the columns, shown or hidden.

use std::rc::Rc;

use weft::motion::{Motion, Transition};
use weft::{Act, Align, Cross, Cx, El, Placement, Role, Side, col, el, overlay, row};

use super::checks::checkbox;
use super::controls::{Kind, button};
use super::scroll::{FadeScroll, Surface};
use super::text;
use super::tokens::{Tokens, space};
use crate::App;

/// A panel's width unless it asks for another.
pub const PANEL_W: f32 = 360.0;
/// The room kept between a panel and the window's edge.
const WINDOW_MARGIN: f32 = space::SM;

type Press = Rc<dyn Fn(&mut App, &mut Act)>;

/// A panel hung under `anchor`; see the module.
pub struct PopoverPanel {
    key: String,
    anchor: String,
    title: String,
    width: f32,
    body: Vec<El<App>>,
    foot: Vec<El<App>>,
    reset: Option<(bool, Press)>,
    close: Option<Press>,
}

/// A panel keyed `key` (its body `<key>-body`, Reset `<key>-reset`, Done `<key>-done`) under
/// the element keyed `anchor`.
pub fn popover_panel(key: &str, anchor: &str, title: &str) -> PopoverPanel {
    PopoverPanel {
        key: key.to_string(),
        anchor: anchor.to_string(),
        title: title.to_string(),
        width: PANEL_W,
        body: Vec::new(),
        foot: Vec::new(),
        reset: None,
        close: None,
    }
}

impl PopoverPanel {
    pub fn width(mut self, px: f32) -> Self {
        self.width = px;
        self
    }

    pub fn child(mut self, el: El<App>) -> Self {
        self.body.push(el);
        self
    }

    /// Something in the footer, after Reset and before Done (a count, an extra action).
    pub fn foot(mut self, el: El<App>) -> Self {
        self.foot.push(el);
        self
    }

    /// Reset in the footer, enabled while `enabled` (something differs from the default).
    pub fn on_reset(mut self, enabled: bool, f: impl Fn(&mut App, &mut Act) + 'static) -> Self {
        self.reset = Some((enabled, Rc::new(f)));
        self
    }

    /// Done, Escape and a press outside: the panel closes.
    pub fn on_close(mut self, f: impl Fn(&mut App, &mut Act) + 'static) -> Self {
        self.close = Some(Rc::new(f));
        self
    }

    pub fn build(self, cx: &Cx) -> El<App> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let key = self.key;
        let head = row()
            .key(format!("{key}-head"))
            .w_full()
            .h(tk.control_h + 2.0 * space::XS)
            .pad_xy(tk.inset, 0.0)
            .align(Align::Center)
            .child(
                text::body_strong(t, self.title.as_str())
                    .key(format!("{key}-title"))
                    .role(Role::Heading),
            );
        let body = col()
            .w_full()
            .shrink(1.0)
            .min_h(0.0)
            .pad_xy(tk.inset, tk.block)
            .gap(tk.block)
            .fade_scroll_y(cx, &format!("{key}-body"), Surface::Raised)
            .children(self.body);
        let mut foot = row()
            .key(format!("{key}-foot"))
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, tk.gap)
            .gap(tk.gap)
            .align(Align::Center);
        if let Some((enabled, f)) = self.reset {
            foot = foot.child(
                button(cx, &format!("{key}-reset"), "Reset", Kind::Ghost)
                    .disabled(!enabled)
                    .on_press(move |s: &mut App, a| f(s, a))
                    .build(cx),
            );
        }
        foot = foot.children(self.foot).child(el().grow(1.0));
        let mut panel = overlay()
            .key(key.as_str())
            .role(Role::Dialog)
            .label(self.title)
            .labelled_by(format!("{key}-title"))
            .anchor(self.anchor)
            .placement(
                Placement::default()
                    .side(Side::Bottom)
                    .cross(Cross::End)
                    .gap(space::XS)
                    .margin(WINDOW_MARGIN),
            )
            .w(self.width)
            .radius(tk.radius.island)
            .fill(t.colors.raised)
            .shadow(t.shadows.high)
            .clip()
            // A press on another control closes the panel and reaches the control.
            .press_through(true)
            .enter(Transition::fade(Motion::ease(t.motion.fast)).scale(0.97))
            .exit(Transition::fade(Motion::ease(t.motion.fast)));
        if let Some(close) = self.close {
            let done = Rc::clone(&close);
            foot = foot.child(
                button(cx, &format!("{key}-done"), "Done", Kind::Quiet)
                    .on_press(move |s: &mut App, a| done(s, a))
                    .build(cx),
            );
            panel = panel.on_dismiss_with(move |s: &mut App, a| close(s, a));
        }
        // The foot is parted from the body by a rule only while the body runs under it.
        let scrolls = super::overflows_y(&format!("{key}-body"));
        panel.child(
            col()
                .w_full()
                .shrink(1.0)
                .min_h(0.0)
                .child(head)
                .child(body)
                .children(scrolls.then(|| super::divider(t)))
                .child(foot),
        )
    }
}

/// A column of a table, for [`table_settings`].
pub struct Column<'a> {
    pub id: &'a str,
    pub title: &'a str,
    pub shown: bool,
}

/// A Table settings body: one checkbox per column, in the table's order, keyed `<key>-<id>`.
pub fn table_settings(
    cx: &Cx,
    key: &str,
    columns: &[Column<'_>],
    on_toggle: impl Fn(&mut App, &mut Act, usize) + 'static,
) -> El<App> {
    let t = cx.theme();
    let toggle = Rc::new(on_toggle);
    let mut rows = col().w_full();
    for (i, c) in columns.iter().enumerate() {
        let f = Rc::clone(&toggle);
        rows = rows.child(
            checkbox(format!("{key}-{}", c.id), c.title)
                .state(c.shown)
                .dense()
                .on_change(move |s: &mut App, a, _| f(s, a, i))
                .build(cx)
                .w_full(),
        );
    }
    col()
        .key(key)
        .w_full()
        .gap(space::XS)
        .child(text::label(t, "Columns"))
        .child(rows)
}
