//! Two regions with a divider the operator drags: [`split`]. The share is a ratio kept in the
//! pane's state ([`SplitState`]); each side is given its size from the split's own span, so a
//! long line on one side never takes the other side's room, and the divider follows the
//! pointer across that span.

use std::collections::HashMap;
use std::rc::Rc;

use weft::motion::Motion;
use weft::{Act, Adjust, Cursor, Cx, DragPhase, Edges, El, KeyEvent, Role, col, el, row};

use super::Size;
use super::tokens::{Parts, Tokens, color};
use crate::App;

/// How thick the divider is in Surfaces, the gap between two surfaces.
pub const DIVIDER: f32 = 10.0;

/// How thick the divider is where it is laid out, in the look of the theme the view is built
/// with: the hairline alone in Lines, the gap in Surfaces. The two sides share what it leaves.
fn gutter() -> f32 {
    match Tokens::look() {
        Parts::Lines => RULE,
        Parts::Surfaces => DIVIDER,
    }
}

/// How thick the divider is in Lines: the hairline alone. The pointer takes hold of it
/// [`GRAB`] px either side, over the neighbours.
const RULE: f32 = 1.0;

/// How far from the hairline a pointer takes hold of the divider in Lines.
const GRAB: f32 = 4.0;

/// The ratio a split may move in unless [`Split::bounds`] says otherwise.
const BOUNDS: (f32, f32) = (0.15, 0.85);

/// How far an arrow key moves the divider (Shift moves it 2.5 times as far).
const STEP: f32 = 0.04;

/// A split's share, kept in pane state: the ratio the first side takes once the operator has
/// moved the divider (until then the split's [`Split::initial`]), and the ratio a drag started
/// from.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SplitState {
    ratio: Option<f32>,
    from: Option<f32>,
}

impl SplitState {
    /// A split whose first side takes `ratio` of the span until it is moved.
    pub const fn new(ratio: f32) -> SplitState {
        SplitState {
            ratio: Some(ratio),
            from: None,
        }
    }

    /// The first side's share, or `initial` while the divider has not been moved.
    pub fn ratio_or(&self, initial: f32) -> f32 {
        self.ratio.unwrap_or(initial)
    }

    /// Puts the divider at `ratio` (it is clamped to the split's bounds when laid out).
    pub fn set_ratio(&mut self, ratio: f32) {
        if ratio.is_finite() {
            self.ratio = Some(ratio);
        }
    }
}

/// The [`SplitState`]s of a pane with many splits, by split key.
#[derive(Clone, Debug, Default)]
pub struct Splits(HashMap<&'static str, SplitState>);

impl Splits {
    /// Split `key`'s state (not moved yet when it has none).
    pub fn get(&self, key: &str) -> SplitState {
        self.0.get(key).copied().unwrap_or_default()
    }

    /// Split `key`'s state, to change.
    pub fn at(&mut self, key: &'static str) -> &mut SplitState {
        self.0.entry(key).or_default()
    }
}

/// Which way a split lays its sides out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Axis {
    /// Side by side, the divider a vertical line.
    #[default]
    Horizontal,
    /// One over the other, the divider a horizontal line.
    Vertical,
}

/// Where a split puts its sides, from [`Split::layout`]: whether it stacked them, and each
/// side's width and height.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SplitLayout {
    pub stacked: bool,
    pub first: (f32, f32),
    pub second: (f32, f32),
}

/// A split being built: see [`split`].
pub struct Split {
    key: String,
    label: String,
    state: SplitState,
    span: (f32, f32),
    axis: Axis,
    min: (f32, f32),
    max_first: f32,
    bounds: (f32, f32),
    initial: Initial,
    stack: bool,
    /// The room beyond the two least widths a side-by-side split needs, or it stacks (the
    /// gutter unless set).
    slack: Option<f32>,
}

/// Where an unmoved divider sits.
#[derive(Clone, Copy)]
enum Initial {
    Ratio(f32),
    Px(f32),
}

/// How a split lays out this frame.
struct Resolved {
    stacked: bool,
    /// The room the sides share along the split.
    free: f32,
    lo: f32,
    hi: f32,
    ratio: f32,
    initial: f32,
}

/// A split keyed `key` (its divider `<key>:divider`, named `label` for tools) filling a box
/// `span` (width, height) px, its share `state`. Side by side unless [`Split::axis`] says
/// otherwise; a side-by-side split stacks when [`Split::stack`] asks (a compact pane) or when
/// its two [`Split::min`] widths do not fit beside the divider.
pub fn split(key: impl Into<String>, label: &str, state: &SplitState, span: (f32, f32)) -> Split {
    Split {
        key: key.into(),
        label: label.to_string(),
        state: *state,
        span,
        axis: Axis::Horizontal,
        min: (0.0, 0.0),
        max_first: f32::INFINITY,
        bounds: BOUNDS,
        initial: Initial::Ratio(0.5),
        stack: false,
        slack: None,
    }
}

/// The least a list-and-detail split's detail keeps beside its list.
const MIN_DETAIL: f32 = 280.0;

impl Split {
    /// Side by side (the default) or one over the other at every width.
    pub fn axis(mut self, axis: Axis) -> Split {
        self.axis = axis;
        self
    }

    /// The least each side may be along the split's axis, px. A side-by-side split that stacks
    /// drops them.
    pub fn min(mut self, first: f32, second: f32) -> Split {
        self.min = (first.max(0.0), second.max(0.0));
        self
    }

    /// The most the first side may be along the split's axis, px (dropped as [`Split::min`]).
    pub fn max_first(mut self, px: f32) -> Split {
        self.max_first = px.max(0.0);
        self
    }

    /// The least and most share the first side may take.
    pub fn bounds(mut self, min: f32, max: f32) -> Split {
        let min = min.clamp(0.05, 0.9);
        self.bounds = (min, max.clamp(min, 0.95));
        self
    }

    /// The first side's share until the divider is moved, and what a double press or Enter
    /// puts back (half by default).
    pub fn initial(mut self, ratio: f32) -> Split {
        if ratio.is_finite() {
            self.initial = Initial::Ratio(ratio);
        }
        self
    }

    /// The first side's size until the divider is moved, px along the split (as
    /// [`Split::initial`]).
    pub fn initial_px(mut self, px: f32) -> Split {
        if px.is_finite() {
            self.initial = Initial::Px(px);
        }
        self
    }

    /// Stacks a side-by-side split when `on` (a compact pane).
    pub fn stack(mut self, on: bool) -> Split {
        self.stack = on;
        self
    }

    /// A list beside its detail: the list starts at 42% of the span (340 to 480 px) and keeps
    /// `min_list`, the detail keeps `min_detail` (280 at least), each side a fifth of the span
    /// at least. Side by side only while both least widths fit with the island's inset to
    /// spare.
    pub fn list_detail(mut self, min_list: f32, min_detail: f32) -> Split {
        let start = (self.span.0 * 0.42).clamp(340.0, 480.0).max(min_list);
        self.slack = Some(48.0);
        self.min(min_list, min_detail.max(MIN_DETAIL))
            .initial_px(start)
            .bounds(0.2, 0.8)
    }

    /// A master list beside its detail in a pane of `size`: the list 340 px wide (440 in a
    /// wide pane) until the divider is moved; in a compact pane the list over the detail,
    /// with 40% of the height.
    pub fn master(self, size: Size) -> Split {
        match size {
            Size::Compact => self.stack(true).initial(0.4),
            Size::Regular => self.initial_px(340.0),
            Size::Wide => self.initial_px(440.0),
        }
    }

    /// A table over its detail at every width, the table `share` of the height until the
    /// divider is moved, each side a fifth at least.
    pub fn over(self, share: f32) -> Split {
        self.axis(Axis::Vertical).initial(share).bounds(0.2, 0.8)
    }

    fn resolve(&self) -> Resolved {
        let along = self.axis == Axis::Horizontal;
        let folded = along
            && (self.stack
                || self.span.0 < self.min.0 + self.min.1 + self.slack.unwrap_or_else(gutter));
        let stacked = !along || folded;
        let span = if stacked { self.span.1 } else { self.span.0 };
        let free = (span - gutter()).max(0.0);
        let (mut lo, mut hi) = self.bounds;
        if !folded && free > 0.0 {
            lo = lo.max(self.min.0 / free).min(0.95);
            hi = hi
                .min(1.0 - self.min.1 / free)
                .min(self.max_first / free)
                .max(lo);
        }
        let initial = match self.initial {
            Initial::Ratio(r) => r,
            Initial::Px(px) if free > 0.0 => px / free,
            Initial::Px(_) => 0.5,
        }
        .clamp(lo, hi);
        let r = self.state.ratio_or(initial);
        let ratio = if r.is_finite() { r } else { initial }.clamp(lo, hi);
        Resolved {
            stacked,
            free,
            lo,
            hi,
            ratio,
            initial,
        }
    }

    /// Where the sides go: lay each side out for its size before handing it to [`Split::build`].
    pub fn layout(&self) -> SplitLayout {
        let r = self.resolve();
        // As `build` shares it.
        let a = (r.free * r.ratio).floor();
        let b = r.free - a;
        let (w, h) = self.span;
        if r.stacked {
            SplitLayout {
                stacked: true,
                first: (w, a),
                second: (w, b),
            }
        } else {
            SplitLayout {
                stacked: false,
                first: (a, h),
                second: (b, h),
            }
        }
    }

    /// The split with `first` and `second` in it. `get` finds its [`SplitState`] in the app,
    /// which the divider moves.
    pub fn build(
        self,
        cx: &Cx,
        first: El<App>,
        second: El<App>,
        get: impl Fn(&mut App) -> &mut SplitState + 'static,
    ) -> El<App> {
        let t = cx.theme();
        let lines = Tokens::of(t).parts == Parts::Lines;
        let Resolved {
            stacked,
            free,
            lo,
            hi,
            ratio,
            initial,
        } = self.resolve();
        let divider_key = format!("{}:divider", self.key);
        let active = self.state.from.is_some() || cx.is_focused(&divider_key);
        let get: Rc<dyn Fn(&mut App) -> &mut SplitState> = Rc::new(get);

        // Each side is sized by its share alone (from nothing, whatever its content asks).
        let side = |inner: El<App>, share: f32| {
            let b = col().grow(share).min_w(0.0).min_h(0.0).clip();
            let b = if stacked {
                b.h(0.0).w_full()
            } else {
                b.w(0.0).h_full()
            };
            b.child(inner.w_full().h_full())
        };
        let a = (free * ratio).floor();
        let (ga, gb) = if free > 0.0 {
            (a.max(0.01), (free - a).max(0.01))
        } else {
            (ratio, 1.0 - ratio)
        };
        let first = side(first, ga);
        let second = side(second, gb);
        // Lines: the divider is the hairline alone, so the second side takes the rest of the
        // span (the first keeps its share's size), directly under the rule.
        let (first, second) = if lines {
            let fixed = |s: El<App>| {
                if stacked {
                    s.h(a).grow(0.0)
                } else {
                    s.w(a).grow(0.0)
                }
            };
            let second = second.grow(1.0);
            // The detail beside a list is a panel with its top-left corner rounded; its first
            // row of pixels is the outline's top line, drawn under it (see `outline`).
            let second = if stacked {
                second
            } else {
                second
                    .radius_corners([Tokens::of(t).radius.panel, 0.0, 0.0, 0.0])
                    .pad_edges(Edges {
                        top: RULE,
                        ..Edges::default()
                    })
            };
            (fixed(first), second)
        } else {
            (first, second)
        };

        let set = {
            let get = Rc::clone(&get);
            move |s: &mut App, r: f32| get(s).set_ratio(r.clamp(lo, hi))
        };
        let set = Rc::new(set);
        let (gw, gh) = match (stacked, active) {
            (true, true) => (36.0, 4.0),
            (true, false) => (28.0, 3.0),
            (false, true) => (4.0, 36.0),
            (false, false) => (3.0, 28.0),
        };
        let c = &t.colors;
        // Lines: a 1 px hairline down the middle of the gutter, always. Surfaces: no line, the
        // gutter is the gap between two surfaces. The grip shows while the pointer or the
        // keyboard focus is on the bar, and stays while it is dragged.
        let mut grip = el()
            .size(gw, gh)
            .radius(t.radii.pill)
            .fill(if active { c.accent } else { c.line_strong })
            .hover_fill(c.text_muted)
            .animate(Motion::ease(t.motion.fast));
        if !active {
            grip = grip.show_on_hover();
        }
        let bar = el()
            .key(divider_key)
            .role(Role::Splitter)
            .label(self.label)
            .range(
                f64::from(ratio),
                f64::from(lo),
                f64::from(hi),
                f64::from(STEP),
            )
            .value_text(format!("{:.0}%", ratio * 100.0))
            .vertical(!stacked)
            .shrink(0.0)
            .focusable()
            .focus_ring(weft::Color::TRANSPARENT)
            .center()
            .cursor(if stacked {
                Cursor::ResizeY
            } else {
                Cursor::ResizeX
            });
        // Lines: the bar is the hairline itself; Surfaces: the gap between two surfaces.
        let thick = gutter();
        let bar = if stacked { bar.h(thick) } else { bar.w(thick) };
        // Side by side in Lines, the outline below draws the line; stacked, the bar is it.
        let corner = lines && !stacked;
        let bar = if lines && !corner {
            bar.fill(color::hairline(t))
        } else {
            bar
        };
        let drag = {
            let get = Rc::clone(&get);
            let set = Rc::clone(&set);
            move |s: &mut App, _: &mut Act, ev: weft::DragEvent| {
                // The divider moves as far as the pointer has since it took hold.
                let moved = if stacked {
                    ev.dy
                } else if ev.rtl {
                    -ev.dx
                } else {
                    ev.dx
                };
                match ev.phase {
                    DragPhase::Start => get(s).from = Some(ratio),
                    DragPhase::Move => {
                        let from = get(s).from.unwrap_or(ratio);
                        if free > 0.0 && moved.is_finite() {
                            set(s, from + moved / free);
                        }
                    }
                    DragPhase::End => get(s).from = None,
                }
            }
        };
        let reset = {
            let set = Rc::clone(&set);
            move |s: &mut App, _: &mut Act| set(s, initial)
        };
        let keys = {
            let set = Rc::clone(&set);
            move |s: &mut App, a: &mut Act, ev: &KeyEvent| {
                let m = ev.mods;
                if m.cmd || m.ctrl || m.alt {
                    return false;
                }
                let (less, more) = if stacked {
                    ("ArrowUp", "ArrowDown")
                } else if a.rtl() {
                    ("ArrowRight", "ArrowLeft")
                } else {
                    ("ArrowLeft", "ArrowRight")
                };
                let jump = if m.shift { STEP * 2.5 } else { STEP };
                let next = match ev.key.as_str() {
                    k if k == less => ratio - jump,
                    k if k == more => ratio + jump,
                    "Home" => lo,
                    "End" => hi,
                    "Enter" => initial,
                    _ => return false,
                };
                set(s, next);
                true
            }
        };
        let adjust = move |s: &mut App, _: &mut Act, adjust: Adjust| match adjust {
            Adjust::Increment => set(s, ratio + STEP),
            Adjust::Decrement => set(s, ratio - STEP),
            Adjust::Set(v) if v.is_finite() => set(s, v as f32),
            Adjust::Set(_) => {}
        };
        let drag = Rc::new(drag);
        let reset = Rc::new(reset);
        // Lines: the hit area over the neighbours, on top of them and taking no room; a press
        // on it is the bar's.
        let grab = lines.then(|| {
            let (drag, reset) = (Rc::clone(&drag), Rc::clone(&reset));
            let zone = el()
                .key(format!("{}:grab", self.key))
                .absolute()
                .a11y_hidden(true)
                .cursor(if stacked {
                    Cursor::ResizeY
                } else {
                    Cursor::ResizeX
                })
                .on_drag_with(move |s: &mut App, a: &mut Act, ev: weft::DragEvent| drag(s, a, ev))
                .on_double_click_with(move |s: &mut App, a: &mut Act| reset(s, a));
            if stacked {
                zone.left(0.0).right(0.0).top(a - GRAB).h(RULE + 2.0 * GRAB)
            } else {
                zone.top(0.0)
                    .bottom(0.0)
                    .left(a - GRAB)
                    .w(RULE + 2.0 * GRAB)
            }
        });
        let bar = bar
            .on_drag_with({
                let drag = Rc::clone(&drag);
                move |s: &mut App, a: &mut Act, ev: weft::DragEvent| drag(s, a, ev)
            })
            .on_double_click_with(move |s: &mut App, a: &mut Act| reset(s, a))
            .on_key_with(keys)
            .on_adjust_with(adjust)
            .child(grip);

        // The panel's outline: the divider turns the corner and runs along the panel's top
        // edge. Its right and bottom edges lie outside the split and are clipped. It is under
        // its siblings (the pointer finds the panel's content first and the outline last), and
        // the panel leaves its top row free for the line to show.
        let outline = corner.then(|| {
            el().key(format!("{}:corner", self.key))
                .absolute()
                .a11y_hidden(true)
                .z_index(-1)
                .left(a)
                .top(0.0)
                .right(-2.0)
                .bottom(-2.0)
                .border(RULE, color::hairline(t))
                .radius_corners([Tokens::of(t).radius.panel, 0.0, 0.0, 0.0])
        });
        let root = if stacked { col() } else { row() };
        let root = if corner { root.clip() } else { root };
        root.key(self.key)
            .w_full()
            .h_full()
            .child(first)
            .child(bar)
            .child(second)
            .children(outline)
            .children(grab)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sides_share_the_span_less_the_divider_and_keep_their_least() {
        let st = SplitState::new(0.1);
        let l = split("s", "Resize", &st, (1010.0, 400.0))
            .min(300.0, 200.0)
            .layout();
        assert!(!l.stacked);
        assert_eq!(
            l.first,
            (300.0, 400.0),
            "the first side keeps its least width"
        );
        assert_eq!(l.second, (710.0 - gutter(), 400.0));
    }

    #[test]
    fn a_split_stacks_when_compact_or_when_its_sides_do_not_fit() {
        let st = SplitState::default();
        let l = split("s", "Resize", &st, (500.0, 410.0))
            .min(300.0, 300.0)
            .layout();
        assert!(l.stacked, "300 + 300 + the divider is more than 500");
        let first = ((410.0 - gutter()) / 2.0).floor();
        assert_eq!(l.first, (500.0, first));
        assert_eq!(l.second, (500.0, 410.0 - gutter() - first));
        let l = split("s", "Resize", &st, (2000.0, 410.0))
            .stack(true)
            .layout();
        assert!(l.stacked);
    }

    #[test]
    fn an_unmoved_split_takes_its_initial_share() {
        let st = SplitState::default();
        let l = split("s", "Resize", &st, (100.0 + gutter(), 50.0))
            .initial(0.3)
            .layout();
        assert_eq!(l.first.0, 30.0);
        let mut st = st;
        st.set_ratio(0.6);
        let l = split("s", "Resize", &st, (100.0 + gutter(), 50.0))
            .initial(0.3)
            .layout();
        assert_eq!(l.first.0, 60.0);
    }
}
