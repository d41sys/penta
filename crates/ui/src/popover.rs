//! [`popover_panel`]: the panel a toolbar button opens (Filter, Table settings): a title row,
//! a body that scrolls when the window is short, and a footer with Reset and Done. It hangs
//! under its trigger, its end on the trigger's end, flips above when there is no room under
//! it, and stays inside the window (Weft's placement).
//!
//! [`table_settings`] is the body of a Table settings panel: the columns, shown or hidden.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use weft::kit::Dropdown;
use weft::motion::{Motion, Transition};
use weft::{Act, Align, Cross, Cx, El, Placement, Role, Side, col, el, overlay, row};

use super::checks::checkbox;
use super::controls::{Kind, button};
use super::scroll::{FadeScroll, Surface};
use super::text;
use super::tokens::{Tokens, space};

/// A panel's width unless it asks for another.
pub const PANEL_W: f32 = 360.0;
/// The room kept between a panel and the window's edge.
const WINDOW_MARGIN: f32 = space::LG;

/// The margin of a list that can open low in the window: the top bar's height, so one that
/// flips upward never covers it. Weft keeps one margin for every edge, so a narrow window,
/// where that would cut the list's words, keeps the kit's own (`None`).
pub(super) fn popup_margin(tk: &Tokens, window_w: f32) -> Option<f32> {
    (window_w >= 600.0).then_some(tk.bar_h + space::XS)
}

type Press<S> = Rc<dyn Fn(&mut S, &mut Act)>;

/// Runs of the view, a short step apart, a resize asks for under an open panel.
const SETTLE_RUNS: u8 = 4;
const SETTLE_STEP: f32 = 0.05;
/// Runs after a menu opens: the trigger's spring back from its press is settled by then.
const OPEN_RUNS: u8 = 12;

/// A panel's last build: the window size, and the runs it still asks for.
type Built = ((f32, f32), u8);

thread_local! {
    /// Each panel's last build: the window size, and the runs it still asks for.
    static BUILT: RefCell<HashMap<String, Built>> = RefCell::new(HashMap::new());
}

/// Asks for more runs of the view while the anchor of the panel `key` is settling after a
/// resize. Weft places a panel against its anchor while the resize is still moving the anchor,
/// and places it again only when something runs the view: `Cx::phase` wakes the window for a
/// few more runs, a step apart, and the last of them finds the anchor where it stays.
fn settle_after_resize(cx: &Cx, key: &str) {
    let size = cx.size();
    let again = BUILT.with(|built| {
        let mut built = built.borrow_mut();
        let left = match built.get(key) {
            Some(&(was, _)) if was != size => SETTLE_RUNS,
            Some(&(_, left)) => left.saturating_sub(1),
            None => 0,
        };
        built.insert(key.to_string(), (size, left));
        left > 0
    });
    if again {
        let _ = cx.phase(SETTLE_STEP);
    }
}

thread_local! {
    /// Each menu's last build: whether it was open, and the runs it still asks for.
    static OPENED: RefCell<HashMap<String, (bool, u8)>> = RefCell::new(HashMap::new());
}

/// Asks for more runs of the view just after the menu or list `key` opens. Weft places the
/// list against its trigger as it is drawn in the frame the press lands in: still sunk, so a
/// fraction of a pixel up and to the left of where the trigger rests a moment later. Weft
/// places it again only when something runs the view, which until now was the first hover of
/// the pointer on the list, and the rows stepped under it. A few runs a step apart, the last
/// after the trigger is back, place it where it stays. Call it from the build of every menu or
/// list with its `key` and whether it is `open`.
pub(super) fn settle_open(cx: &Cx, key: &str, open: bool) {
    let again = OPENED.with(|seen| {
        let mut seen = seen.borrow_mut();
        let was = seen.get(key).copied().unwrap_or((false, 0));
        let left = match (open, was) {
            (false, _) => 0,
            (true, (false, _)) => OPEN_RUNS,
            (true, (true, left)) => left.saturating_sub(1),
        };
        seen.insert(key.to_string(), (open, left));
        left > 0
    });
    if again {
        let _ = cx.phase(SETTLE_STEP);
    }
}

/// A [`Dropdown`] whose trigger is the app's own element `trigger`, named `label` for tools,
/// `open` or not: the one way to build one outside the kit, which asks for the runs of the view
/// that place it where it stays ([`settle_open`]).
pub fn dropdown<S: 'static>(
    cx: &Cx,
    key: &str,
    label: impl Into<String>,
    trigger: El<S>,
    open: bool,
) -> Dropdown<S> {
    settle_open(cx, key, open);
    Dropdown::custom(key, label, trigger).open(open)
}

/// The surface of everything that floats over a pane (a panel, a select's list): raised, one
/// line round it, the popup corner, the high shadow, clipped so nothing inside is drawn
/// outside it, fading in and out.
pub(super) fn floating<S: 'static>(t: &weft::Theme, el: El<S>) -> El<S> {
    el.radius(Tokens::of(t).radius.popup)
        .fill(t.colors.raised)
        .border(1.0, t.colors.line)
        .shadow(t.shadows.high)
        .clip()
        .enter(Transition::fade(Motion::ease(t.motion.fast)).scale(0.97))
        .exit(Transition::fade(Motion::ease(t.motion.fast)))
}

/// A panel hung under `anchor`; see the module.
pub struct PopoverPanel<S> {
    key: String,
    anchor: String,
    title: String,
    width: f32,
    body: Vec<El<S>>,
    foot: Vec<El<S>>,
    primary: Option<(String, String, Press<S>)>,
    reset: Option<(bool, Press<S>)>,
    close: Option<Press<S>>,
}

/// A panel keyed `key` (its body `<key>-body`, Reset `<key>-reset`, Done `<key>-done`) under
/// the element keyed `anchor`.
pub fn popover_panel<S: 'static>(key: &str, anchor: &str, title: &str) -> PopoverPanel<S> {
    PopoverPanel {
        key: key.to_string(),
        anchor: anchor.to_string(),
        title: title.to_string(),
        width: PANEL_W,
        body: Vec::new(),
        foot: Vec::new(),
        primary: None,
        reset: None,
        close: None,
    }
}

impl<S: 'static> PopoverPanel<S> {
    pub fn width(mut self, px: f32) -> Self {
        self.width = px;
        self
    }

    pub fn child(mut self, el: El<S>) -> Self {
        self.body.push(el);
        self
    }

    /// Something in the footer, after Reset and before Done (a count, an extra action).
    pub fn foot(mut self, el: El<S>) -> Self {
        self.foot.push(el);
        self
    }

    /// Reset in the footer, enabled while `enabled` (something differs from the default).
    pub fn on_reset(mut self, enabled: bool, f: impl Fn(&mut S, &mut Act) + 'static) -> Self {
        self.reset = Some((enabled, Rc::new(f)));
        self
    }

    /// What the panel is for, when it is a form ("Stash", "Apply"): the last button of the
    /// footer, keyed `key`, in view however long the body is. Done is then Cancel.
    pub fn primary(
        mut self,
        key: impl Into<String>,
        label: impl Into<String>,
        f: impl Fn(&mut S, &mut Act) + 'static,
    ) -> Self {
        self.primary = Some((key.into(), label.into(), Rc::new(f)));
        self
    }

    /// Done, Escape and a press outside: the panel closes.
    pub fn on_close(mut self, f: impl Fn(&mut S, &mut Act) + 'static) -> Self {
        self.close = Some(Rc::new(f));
        self
    }

    pub fn build(self, cx: &Cx) -> El<S> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let key = self.key;
        settle_after_resize(cx, &key);
        let head = row()
            .key(format!("{key}-head"))
            .w_full()
            .h(tk.control_h + 2.0 * space::XS)
            .shrink(0.0)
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
                button(
                    cx,
                    &format!("{key}-reset"),
                    cx.text("ui.reset"),
                    Kind::Ghost,
                )
                .disabled(!enabled)
                .on_press(move |s: &mut S, a| f(s, a))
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
            .press_through(true);
        panel = floating(t, panel);
        if let Some(close) = self.close {
            let done = Rc::clone(&close);
            let (label, kind) = match self.primary {
                Some(_) => ("ui.cancel", Kind::Quiet),
                None => ("ui.done", Kind::Primary),
            };
            foot = foot.child(
                button(cx, &format!("{key}-done"), cx.text(label), kind)
                    .on_press(move |s: &mut S, a| done(s, a))
                    .build(cx),
            );
            panel = panel.on_dismiss_with(move |s: &mut S, a| close(s, a));
        }
        if let Some((key, label, press)) = self.primary {
            foot = foot.child(
                button(cx, &key, &label, Kind::Primary)
                    .on_press(move |s: &mut S, a| press(s, a))
                    .build(cx),
            );
        }
        // While the body runs under the foot its fade parts them; a rule there would double
        // the row rules of the body that scroll up to it.
        panel.child(
            col()
                .w_full()
                .shrink(1.0)
                .min_h(0.0)
                .child(head)
                .child(body)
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
pub fn table_settings<S: 'static>(
    cx: &Cx,
    key: &str,
    columns: &[Column<'_>],
    on_toggle: impl Fn(&mut S, &mut Act, usize) + 'static,
) -> El<S> {
    let t = cx.theme();
    let toggle = Rc::new(on_toggle);
    let mut rows = col().w_full();
    for (i, c) in columns.iter().enumerate() {
        let f = Rc::clone(&toggle);
        rows = rows.child(
            checkbox(format!("{key}-{}", c.id), c.title)
                .state(c.shown)
                .dense()
                .on_change(move |s: &mut S, a, _| f(s, a, i))
                .build(cx)
                .w_full(),
        );
    }
    col()
        .key(key)
        .w_full()
        .gap(space::XS)
        .child(text::label(t, cx.text("ui.columns")))
        .child(rows)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use weft::Runtime;

    use super::*;
    use crate::testing::Demo;
    use crate::theme::{Look, penta_pair};

    const SIZE: (f32, f32) = (1280.0, 800.0);

    fn view(_: &Demo, cx: &Cx) -> El<Demo> {
        let tall = col()
            .w_full()
            .gap(space::SM)
            .children((0..60).map(|i| text::body(cx.theme(), format!("row {i}"))));
        col()
            .w_full()
            .h_full()
            .child(
                row()
                    .w_full()
                    .h(40.0)
                    .pad_xy(16.0, 0.0)
                    .child(el().grow(1.0))
                    .child(
                        super::super::icon_button(cx, "pop-anchor", "Open", weft::Builtin::Sliders)
                            .build(cx),
                    ),
            )
            .child(
                popover_panel("pop-panel", "pop-anchor", "Panel")
                    .width(PANEL_W)
                    .child(tall)
                    .on_close(|_, _| {})
                    .build(cx),
            )
    }

    fn window(dark: bool) -> Runtime<Demo> {
        let mut rt = Runtime::new(Demo::default(), view, SIZE, 1.0, false);
        crate::testing::english(&mut rt);
        rt.set_fonts(crate::fonts());
        let (light, dark_t) = penta_pair(Look::default());
        rt.set_themes(light, dark_t);
        let _ = dark;
        rt.advance(0.5);
        rt.frame();
        rt
    }

    #[test]
    fn a_panel_hangs_from_its_anchors_end_and_stays_clear_of_the_window_bottom() {
        let mut rt = window(true);
        rt.advance(0.5);
        let anchor = rt.rect_of("pop-anchor").expect("the anchor");
        let panel = rt.rect_of("pop-panel").expect("the panel");
        assert!(
            (panel.x + panel.w - (anchor.x + anchor.w)).abs() < 1.0,
            "panel {panel:?} ends where its anchor {anchor:?} ends"
        );
        assert!(panel.y >= anchor.y + anchor.h, "under the anchor");
        assert!(
            panel.y + panel.h <= SIZE.1 - WINDOW_MARGIN,
            "panel {panel:?} leaves a margin above the window bottom"
        );
        assert!(
            rt.rect_of("pop-panel-done").is_some(),
            "the foot stays on screen"
        );
    }

    fn form(_: &Demo, cx: &Cx) -> El<Demo> {
        col()
            .size(600.0, 400.0)
            .child(
                super::super::icon_button(cx, "form-anchor", "Open", weft::Builtin::Sliders)
                    .build(cx),
            )
            .child(
                popover_panel("form-panel", "form-anchor", "Form")
                    .child(text::body(cx.theme(), "Words."))
                    .primary("form-save", "Stash", |_, _| {})
                    .on_close(|_, _| {})
                    .build(cx),
            )
    }

    #[test]
    fn a_form_panel_ends_with_cancel_and_its_action() {
        let mut rt = crate::testing::window(form, (600.0, 400.0), true, crate::Parts::Lines);
        rt.advance(0.5);
        rt.frame();
        let cancel = crate::testing::node(&mut rt, "form-panel-done").expect("Cancel");
        assert!(cancel.to_string().contains("Cancel"), "{cancel}");
        let cancel = rt.rect_of("form-panel-done").unwrap();
        let action = rt.rect_of("form-save").expect("the action");
        assert!(action.x >= cancel.x + cancel.w, "{cancel:?} {action:?}");
        assert!((action.y - cancel.y).abs() < 0.5, "{cancel:?} {action:?}");
    }

    #[test]
    fn an_open_panel_follows_its_anchor_when_the_window_is_resized() {
        let mut rt = window(true);
        for size in [(1512.0, 949.0), (900.0, 600.0), (1280.0, 800.0)] {
            rt.resize(size, 1.0);
            for _ in 0..6 {
                rt.advance(0.1);
                rt.frame();
            }

            let anchor = rt.rect_of("pop-anchor").expect("the anchor");
            let panel = rt.rect_of("pop-panel").expect("the panel");
            assert!(
                (panel.x + panel.w - (anchor.x + anchor.w)).abs() <= 8.0,
                "at {size:?} panel {panel:?} hangs from its anchor {anchor:?}"
            );
            assert!(
                panel.x >= 0.0 && panel.y + panel.h <= size.1,
                "at {size:?} panel {panel:?} is inside the window"
            );
        }
    }
}
