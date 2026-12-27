//! The list column of a pane and what goes with it: [`master_detail`] (a darker rail beside the
//! detail), [`rail_list`] (its rows, nested when they are a tree), [`rail_head`] (its title),
//! [`action_bar`] (the actions under a form) and [`info`] (help behind an icon).

use std::rc::Rc;

use weft::{Act, Align, Builtin, Cursor, Cx, Edges, El, Nav, Role, col, el, icon, row};

use super::scroll::{FadeScroll, Surface};
use super::split::{SplitState, split};
use super::text;
use super::tokens::{Tokens, color, space};

/// The width under which the two columns become two rows, the rail first.
const STACK_UNDER: f32 = 560.0;
/// The rail's width until its edge is dragged, and what it and the detail keep at least.
const RAIL_W: f32 = 280.0;
const RAIL_MIN: f32 = 220.0;
const RAIL_MAX: f32 = 400.0;
const DETAIL_MIN: f32 = 360.0;
/// One level of nesting.
const LEVEL: f32 = 16.0;

/// A rail beside its detail: see [`master_detail`].
pub struct MasterDetail {
    key: String,
    label: String,
    state: SplitState,
    size: (f32, f32),
}

/// A list column from the header to the foot, filled with [`color::rail`], beside a detail of
/// the same height whose top left corner is rounded with the rail showing behind it. `size` is
/// the box it fills; under the compact width the two are rows, the rail over the detail. The
/// rail's edge drags (`<key>:divider`, named `label`). Both fill their column's height, whatever
/// the pane set on them.
pub fn master_detail(
    key: impl Into<String>,
    label: &str,
    state: &SplitState,
    size: (f32, f32),
) -> MasterDetail {
    MasterDetail {
        key: key.into(),
        label: label.to_string(),
        state: *state,
        size,
    }
}

impl MasterDetail {
    fn split(&self, fill: weft::Color) -> super::split::Split {
        let stacked = self.size.0 < STACK_UNDER;
        let s = split(self.key.clone(), &self.label, &self.state, self.size)
            .bare(fill)
            .stack(stacked);
        if stacked {
            s.initial(0.35)
        } else {
            s.min(RAIL_MIN, DETAIL_MIN)
                .max_first(RAIL_MAX)
                .initial_px(RAIL_W)
        }
    }

    /// The boxes the two get, (width, height): lay each out for its own.
    pub fn layout(&self) -> super::split::SplitLayout {
        self.split(weft::Color::TRANSPARENT).layout()
    }

    pub fn build<S: 'static>(
        self,
        cx: &Cx,
        rail: El<S>,
        detail: El<S>,
        get: fn(&mut S) -> &mut SplitState,
    ) -> El<S> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let (rail_key, detail_key) = (format!("{}-rail", self.key), format!("{}-detail", self.key));
        let split = self.split(color::rail(t));
        let stacked = split.layout().stacked;
        let r = if stacked { 0.0 } else { tk.radius.island };
        let rail = col()
            .key(rail_key)
            .w_full()
            .h_full()
            .min_h(0.0)
            .fill(color::rail(t))
            .child(rail.w_full().grow(1.0).min_h(0.0));
        let detail = col()
            .key(detail_key)
            .w_full()
            .h_full()
            .min_h(0.0)
            .fill(color::rail(t))
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .fill(Surface::Island.color(t))
                    .radius_corners([r, 0.0, 0.0, 0.0])
                    .clip()
                    .child(detail.w_full().grow(1.0).min_h(0.0)),
            );
        split.build(cx, rail, detail, get)
    }
}

/// A rail's title row, as high as a bar: `title` on the rows' words and `trailing` icons on the
/// trailing line.
pub fn rail_head<S: 'static>(
    cx: &Cx,
    key: &str,
    title: &str,
    trailing: impl IntoIterator<Item = El<S>>,
) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(key)
        .w_full()
        .shrink(0.0)
        .h(tk.bar_h)
        .pad_edges(Edges {
            top: 0.0,
            right: space::SM,
            bottom: 0.0,
            left: tk.inset,
        })
        .gap(space::XS)
        .align(Align::Center)
        .child(
            text::body_strong(t, title)
                .role(Role::Heading)
                .grow(1.0)
                .min_w(0.0),
        )
        .children(trailing)
}

type Press<S> = Rc<dyn Fn(&mut S, &mut Act)>;

/// One row of a [`rail_list`]: see [`rail_row`].
pub struct RailRow<S> {
    key: String,
    name: String,
    detail: Option<String>,
    lead: Option<El<S>>,
    trail: Option<El<S>>,
    selected: bool,
    dim: bool,
    wrap: bool,
    level: u8,
    open: Option<bool>,
    wide: bool,
    press: Option<Press<S>>,
}

/// A row keyed `key` naming `name`: one line, or two with [`RailRow::detail`].
pub fn rail_row<S: 'static>(key: impl Into<String>, name: impl Into<String>) -> RailRow<S> {
    RailRow {
        key: key.into(),
        name: name.into(),
        detail: None,
        lead: None,
        trail: None,
        selected: false,
        dim: false,
        wrap: false,
        level: 0,
        open: None,
        wide: false,
        press: None,
    }
}

impl<S: 'static> RailRow<S> {
    /// A muted second line (nothing when empty).
    pub fn detail(mut self, words: impl Into<String>) -> Self {
        let words = words.into();
        self.detail = (!words.is_empty()).then_some(words);
        self
    }

    /// An icon or a switch before the words.
    pub fn lead(mut self, el: El<S>) -> Self {
        self.lead = Some(el);
        self
    }

    /// A count or a tag at the end.
    pub fn trail(mut self, el: El<S>) -> Self {
        self.trail = Some(el);
        self
    }

    pub fn selected(mut self, on: bool) -> Self {
        self.selected = on;
        self
    }

    /// Muted words, for something off.
    pub fn dim(mut self, on: bool) -> Self {
        self.dim = on;
        self
    }

    /// Lets the name, and the line under it, run to two lines.
    pub fn wrap_name(mut self) -> Self {
        self.wrap = true;
        self
    }

    /// How deep in a tree, 16 px a level.
    pub fn level(mut self, level: u8) -> Self {
        self.level = level;
        self
    }

    /// A row with rows under it: a chevron, down while `open`.
    pub fn expanded(mut self, open: bool) -> Self {
        self.open = Some(open);
        self
    }

    /// For a row with no [`rail_list`] round it (a virtual list): it reaches the rail's edges
    /// and keeps its words on the rail title's line itself.
    pub fn edge_to_edge(mut self) -> Self {
        self.wide = true;
        self
    }

    pub fn on_press(mut self, f: impl Fn(&mut S, &mut Act) + 'static) -> Self {
        self.press = Some(Rc::new(f));
        self
    }

    /// The row alone, for a rail that builds only the rows in sight; [`rail_list`] does it for
    /// a rail that holds them all.
    pub fn build(self, cx: &Cx) -> El<S> {
        let t = cx.theme();
        let tk = Tokens::of(t);
        let mut name = text::body(t, self.name.as_str())
            .max_lines(if self.wrap { 2 } else { 1 })
            .tooltip(self.name.as_str());
        if self.dim {
            name = name.color(t.colors.text_muted);
        }
        let mut words = col().grow(1.0).min_w(0.0).child(name);
        if let Some(d) = self.detail.as_deref() {
            words = words.child(
                text::label(t, d)
                    .color(t.colors.text_muted)
                    .max_lines(if self.wrap { 2 } else { 1 })
                    .tooltip(d),
            );
        }
        let chevron = self.open.map(|open| {
            icon(if open {
                Builtin::ChevronDown
            } else {
                Builtin::ChevronRight
            })
            .size(tk.icon)
            .color(t.colors.text_muted)
            .el()
        });
        // A child without a chevron keeps the room of its parent's, so its words start one
        // level right of the parent's.
        let under = if self.level > 0 && self.open.is_none() && self.lead.is_none() {
            tk.icon + tk.gap
        } else {
            0.0
        };
        let mut r = row()
            .key(self.key.as_str())
            .role(Role::Row)
            .label(self.name.as_str())
            .selected(self.selected)
            .w_full()
            .shrink(0.0)
            .min_h(tk.control_h)
            .pad_edges(Edges {
                top: space::XS,
                right: if self.wide { tk.inset } else { space::SM },
                bottom: space::XS,
                left: if self.wide { tk.inset } else { space::SM }
                    + under
                    + LEVEL * f32::from(self.level),
            })
            .gap(tk.gap)
            .align(Align::Center)
            .radius(tk.radius.control)
            .cursor(Cursor::Pointer)
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .children(chevron)
            .children(self.lead)
            .child(words)
            .children(self.trail);
        r = if self.selected {
            r.fill(color::selection(t))
        } else {
            r.hover_fill(color::hover(t))
        };
        if let Some(open) = self.open {
            r = r.expanded(open);
        }
        if let Some(press) = self.press {
            r = r.on_press_with(move |s: &mut S, a| press(s, a));
        }
        r
    }
}

/// The rows of a rail named `label`, scrolling under their fades: rounded rows 8 px in from the
/// column's sides, so their words line up with the rail's title; the arrow keys move between
/// them.
pub fn rail_list<S: 'static>(
    cx: &Cx,
    key: &str,
    label: &str,
    rows: impl IntoIterator<Item = RailRow<S>>,
) -> El<S> {
    let mut list = col()
        .w_full()
        .gap(space::XXS)
        .pad_xy(space::SM, space::XS)
        .role(Role::List)
        .label(label)
        .arrow_nav(Nav::Vertical);
    for r in rows {
        list = list.child(r.build(cx));
    }
    el().key(key)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .min_h(0.0)
        .fade_scroll_y(cx, &format!("{key}-scroll"), Surface::Rail)
        .child(list)
}

/// How high [`action_bar`] stands: the toasts stay above it.
pub fn action_bar_h(t: &weft::Theme) -> f32 {
    let tk = Tokens::of(t);
    tk.control_h + 2.0 * tk.block
}

/// The bar of a form's actions: its own fill, equal room over, under and at the sides.
/// `start` acts on what is shown (Delete, Move), `end` ends the edit, the primary last.
pub fn action_bar<S: 'static>(
    cx: &Cx,
    key: &str,
    start: impl IntoIterator<Item = El<S>>,
    end: impl IntoIterator<Item = El<S>>,
) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(key)
        .role(Role::Toolbar)
        .w_full()
        .shrink(0.0)
        .h(action_bar_h(t))
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .align(Align::Center)
        .fill(color::action_bar(t))
        .children(start)
        .child(el().grow(1.0))
        .children(end)
}

/// Help behind an icon: hover or focus shows `words`, a screen reader reads them.
pub fn info<S: 'static>(cx: &Cx, key: &str, words: impl Into<String>) -> El<S> {
    let t = cx.theme();
    let words = words.into();
    el().key(key)
        .role(Role::Image)
        .label(words.clone())
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .size(20.0, 20.0)
        .shrink(0.0)
        .radius(10.0)
        .center()
        .tooltip(words)
        .child(
            icon(Builtin::Info)
                .size(14.0)
                .color(t.colors.text_muted)
                .el(),
        )
}

#[cfg(test)]
mod tests {
    use weft::Runtime;

    use super::*;

    fn view(_: &SplitState, cx: &Cx) -> El<SplitState> {
        let side = |key: &str| col().key(key).child(el().w_full().grow(1.0));
        master_detail("s", "Resize", &SplitState::default(), (1000.0, 400.0)).build(
            cx,
            side("list"),
            side("page"),
            |s| s,
        )
    }

    #[test]
    fn both_sides_fill_the_height_without_asking_for_it() {
        let mut rt = Runtime::new(SplitState::default(), view, (1000.0, 400.0), 1.0, false);
        crate::testing::english(&mut rt);
        let at = |rt: &mut Runtime<SplitState>, k: &str| rt.rect_of(k).unwrap_or_default();
        for (side, key) in [("s-rail", "list"), ("s-detail", "page")] {
            let (outer, inner) = (at(&mut rt, side), at(&mut rt, key));
            assert!(outer.h > 390.0, "{side} is {} high", outer.h);
            assert_eq!((inner.w, inner.h), (outer.w, outer.h), "{key} in {side}");
        }
    }
}
