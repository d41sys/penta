//! The one way a region scrolls: no bar, and the content fades out at an edge only while more
//! of it lies beyond that edge (Tern's `more-start` / `more-end`). The wheel, a trackpad, the
//! keys and `Act::scroll_into_view` scroll it as they scroll any Weft scroll view.
//!
//! ```ignore
//! col()
//!     .key("notes-files-list")
//!     .grow(1.0)
//!     .h(0.0)
//!     .fade_scroll_y(cx, "notes-files-list", Surface::Island)
//!     .children(rows)
//! ```
//!
//! Fades are drawn inside the scroll tree, above its rows and within its ancestor clips.
//! They are keyed `<key>-fade-top`, `-fade-bottom`, `-fade-start` and `-fade-end`.

use std::cell::RefCell;
use std::collections::HashMap;

use weft::{Act, Color, Cx, El, Path, Point, ScrollState, Theme, WheelSettings, el, path};

use super::tokens::color;

/// How deep a fade is on a list that scrolls up and down (Tern: long lists, 22 px).
pub const FADE_Y: f32 = 22.0;
/// How deep a fade is on a strip that scrolls sideways (Tern: the tab strip, 36 px).
pub const FADE_X: f32 = 36.0;

/// The surface a scroll view's content sits on, which its fades dissolve into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    /// A pane's body: the island.
    Island,
    /// An editor's or a message's tinted well, on the island.
    Well,
    /// A popover, a menu or a dialog.
    Raised,
    /// The window behind the islands.
    Page,
    /// The list column of a master and detail.
    Rail,
}

impl Surface {
    /// The opaque colour of the surface: a fade of a translucent well would not hide anything.
    pub fn color(self, t: &Theme) -> Color {
        // A pane's body is the island's canvas in Lines and a part's surface in Surfaces.
        let canvas = match super::tokens::Parts::of(t) {
            super::tokens::Parts::Lines => color::island(t),
            super::tokens::Parts::Surfaces => color::surface(t),
        };
        match self {
            Surface::Island => canvas,
            Surface::Well => over(color::well(t), canvas),
            Surface::Raised => t.colors.raised,
            Surface::Page => t.colors.page,
            Surface::Rail => color::rail(t),
        }
    }
}

/// `top` laid over the opaque `under`.
pub(crate) fn over(top: Color, under: Color) -> Color {
    let a = top.a;
    Color::new(
        top.r * a + under.r * (1.0 - a),
        top.g * a + under.g * (1.0 - a),
        top.b * a + under.b * (1.0 - a),
        1.0,
    )
}

/// Whether there is more of the content before and after the view along one axis.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct More {
    before: bool,
    after: bool,
}

/// What lies beyond each edge of a view at `offset` of `viewport` over `content` (px, one axis).
fn more(offset: f32, viewport: f32, content: f32) -> More {
    let max = content - viewport;
    More {
        before: max > 0.5 && offset > 0.5,
        after: max > 0.5 && offset < max - 0.5,
    }
}

/// What lies beyond each edge of a scroll view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Edges {
    x: More,
    y: More,
}

impl Edges {
    fn of(st: &ScrollState) -> Edges {
        Edges {
            x: more(st.offset.x, st.viewport.w, st.content.w),
            y: more(st.offset.y, st.viewport.h, st.content.h),
        }
    }
}

/// How the wheel scrolls everywhere (`Runtime::set_wheel`): a notch of a mouse wheel moves
/// three rows of a table, whatever the system says its lines are worth, and does not glide. A
/// trackpad reports pixels, which Weft passes through as they come, so the OS's own momentum
/// is the only easing there is.
/// Wheel settings scaled by [`settings::rendering::RenderingPrefs`].
pub fn wheel_for(scroll_speed_pct: u16, smooth_scrolling: bool) -> WheelSettings {
    let pct = scroll_speed_pct.clamp(
        settings::rendering::SCROLL_SPEED_PCT_RANGE.0,
        settings::rendering::SCROLL_SPEED_PCT_RANGE.1,
    );
    WheelSettings {
        notch: Some(WHEEL_NOTCH * (f32::from(pct) / 100.0)),
        glide: smooth_scrolling,
    }
}

/// Three rows of 32 px.
const WHEEL_NOTCH: f32 = 96.0;

/// A scroll view with no bar, faded at an edge with more beyond it.
///
/// What a fade draws from (which edges have more beyond them, how big the view is) is kept
/// by [`track`], which the view's `on_scroll` calls: asking the window for the whole scroll
/// state (`Cx::scroll`) would run the app's view on every frame of every scroll. A view that
/// sets its own `on_scroll` after these must call [`track`] in it and run the view when it
/// says so (see its doc).
pub trait FadeScroll: Sized {
    /// Scrolls up and down; `key` names it (and is set on it), `on` is what it sits on.
    fn fade_scroll_y(self, cx: &Cx, key: &str, on: Surface) -> Self;
    /// Scrolls sideways.
    fn fade_scroll_x(self, cx: &Cx, key: &str, on: Surface) -> Self;
    /// Scrolls both ways: a message whose long lines run past its width.
    fn fade_scroll(self, cx: &Cx, key: &str, on: Surface) -> Self;
}

impl<S: 'static> FadeScroll for El<S> {
    fn fade_scroll_y(self, cx: &Cx, key: &str, on: Surface) -> Self {
        faded(self.scroll_y().hide_bar_y(), cx, key, on, (false, true))
    }

    fn fade_scroll_x(self, cx: &Cx, key: &str, on: Surface) -> Self {
        faded(self.scroll_x().hide_bar_x(), cx, key, on, (true, false))
    }

    fn fade_scroll(self, cx: &Cx, key: &str, on: Surface) -> Self {
        let view = self.scroll_x().scroll_y().hide_bar_x().hide_bar_y();
        faded(view, cx, key, on, (true, true))
    }
}

/// What a scroll view's fades are drawn from: the edges with more beyond them and the size of
/// the view. Moving the offset within them changes nothing that is drawn.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Drawn {
    edges: Edges,
    viewport: (f32, f32),
}

thread_local! {
    /// What each fading view showed when it last said so, by key. The UI is one thread; the
    /// view reads this instead of asking the window for the scroll state, which would run the
    /// view for every pixel scrolled.
    static SEEN: RefCell<HashMap<String, Drawn>> = RefCell::new(HashMap::new());
}

/// Records what the scroll view `key` shows now. True when its fades are no longer what is
/// drawn, so the app's view must run again; false when only the offset moved within the same
/// edges, and the handler should say `Act::view_unchanged()` unless it changed other state:
///
/// ```ignore
/// .fade_scroll_y(cx, KEY, Surface::Island)
/// .on_scroll_with(|s: &mut App, a: &mut Act, st: ScrollState| {
///     let fades = ui::track(KEY, &st);
///     if !load_more(s, &st) && !fades { a.view_unchanged(); }
/// })
/// ```
///
/// `fade_scroll_*` and the grids lay the fades over (`fades_over`) set a handler that calls
/// this; a view that replaces it with its own `on_scroll` must call it too.
pub fn track(key: &str, st: &ScrollState) -> bool {
    let now = Drawn {
        edges: Edges::of(st),
        // Whole pixels: a view whose width changes by a fraction (a count's digits arriving in
        // a header beside it) is not resized, so it does not run the view again.
        viewport: (st.viewport.w.round(), st.viewport.h.round()),
    };
    SEEN.with(|seen| {
        let mut seen = seen.borrow_mut();
        match seen.get_mut(key) {
            Some(was) if *was == now => false,
            Some(was) => {
                // The fades are drawn from the viewport only where an edge has more beyond
                // it: a view that shows everything it has, resized, draws the same.
                let drawn_same = was.edges == now.edges && now.edges == Edges::default();
                *was = now;
                !drawn_same
            }
            None => {
                seen.insert(key.to_string(), now);
                true
            }
        }
    })
}

/// An empty view laid over its parent, which says how large the parent was drawn: put it first
/// in the parent, so that it is under what takes a press, and read [`probed`] in the next view.
pub fn probe<S: 'static>(key: &str) -> El<S> {
    let name = key.to_string();
    weft::el()
        .key(key)
        .absolute()
        .left(0.0)
        .top(0.0)
        .w_full()
        .h_full()
        .scroll_y()
        // A resize runs the view again, which [`track`] alone leaves out for a view that
        // shows everything it has.
        .on_scroll_with(move |_: &mut S, act: &mut Act, st: ScrollState| {
            let was = viewport(&name);
            track(&name, &st);
            if viewport(&name) == was {
                act.view_unchanged();
            }
        })
}

/// The size of the box the [`probe`] keyed `key` fills, one frame late (`None` before that).
pub fn probed(cx: &Cx, key: &str) -> Option<(f32, f32)> {
    cx.scroll(key).map(|s| (s.viewport.w, s.viewport.h))
}

/// The size of the scroll view `key` as it last said so (`None` before it has): what a key
/// handler needs to move by a page, since it has no `Cx`.
pub fn viewport(key: &str) -> Option<(f32, f32)> {
    drawn(key).map(|d| d.viewport)
}

fn drawn(key: &str) -> Option<Drawn> {
    SEEN.with(|seen| seen.borrow().get(key).copied())
}

/// The handler of a fading view that has no work of its own.
fn tracker<S: 'static>(view: El<S>, key: &str) -> El<S> {
    let key = key.to_string();
    view.on_scroll_with(move |_: &mut S, act: &mut Act, st: ScrollState| {
        if !track(&key, &st) {
            act.view_unchanged();
        }
    })
}

/// The fades ride a zero-size holder pinned to the top of the view (`sticky_top`: the runtime
/// carries it as the content scrolls, with no view run), so only an edge that comes or goes,
/// or a view that is resized, builds them again. A view that scrolls sideways asks for its
/// horizontal offset, which has no sticky: it runs the view as it scrolls sideways.
fn faded<S: 'static>(view: El<S>, cx: &Cx, key: &str, on: Surface, axes: (bool, bool)) -> El<S> {
    let view = tracker(view.key(key), key);
    let Some(seen) = drawn(key) else {
        return view;
    };
    // The offset is asked only where a fade is to be drawn: a view with nothing beyond its
    // edges is not run again for a width that changes.
    let ox = if axes.0 && seen.edges != Edges::default() {
        cx.horizontal_viewport(key).map_or(0.0, |(x, _)| x)
    } else {
        0.0
    };
    let nodes = edge_nodes(cx, key, on, axes, &seen, 0.0);
    if nodes.is_empty() {
        return view;
    }
    view.child(
        el().key(format!("{key}-fades"))
            .absolute()
            .left(ox)
            .top(0.0)
            .w(0.0)
            .h(0.0)
            .z_index(1)
            .sticky_top()
            .a11y_hidden(true)
            .children(nodes),
    )
}

/// The fades of `key`, a scroll view that builds its own content (a virtual grid with a sticky
/// header `header` px high, which its top fade starts under), positioned in a box laid exactly
/// over it: `col().child(grid).children(ui::fades_over(..))`. The grid's `on_scroll` must call
/// [`track`].
pub fn fades_over<S: 'static>(cx: &Cx, key: &str, on: Surface, header: f32) -> Vec<El<S>> {
    match drawn(key) {
        Some(seen) => edge_nodes(cx, key, on, (true, true), &seen, header),
        None => Vec::new(),
    }
}

fn edge_nodes<S: 'static>(
    cx: &Cx,
    key: &str,
    on: Surface,
    (x, y): (bool, bool),
    seen: &Drawn,
    header: f32,
) -> Vec<El<S>> {
    let base = on.color(cx.theme());
    let (vw, vh) = seen.viewport;
    let height = (vh - header).max(0.0);
    let dy = FADE_Y.min(height / 2.0);
    let dx = FADE_X.min(vw / 2.0);
    fades(&seen.edges, x, y)
        .into_iter()
        .filter_map(|edge| {
            let (left, top, w, h) = match edge {
                Edge::Top => (0.0, header, vw, dy),
                Edge::Bottom => (0.0, vh - dy, vw, dy),
                Edge::Start => (0.0, header, dx, height),
                Edge::End => (vw - dx, header, dx, height),
            };
            (w > 0.0 && h > 0.0).then(|| edge.paint(key, base, (left, top, w, h), cx.scale()))
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edge {
    Top,
    Bottom,
    Start,
    End,
}

impl Edge {
    /// Weft hits an ordinary box even without handlers; only its lifted overlays are
    /// pointer-transparent. Paint the ramp with stroked lines: each layout box is empty
    /// in one axis, but the stroke has area and stays inside the scroll tree's clip.
    fn paint<S: 'static>(
        self,
        key: &str,
        base: Color,
        (left, top, w, h): (f32, f32, f32, f32),
        scale: f32,
    ) -> El<S> {
        let (name, horizontal, reverse) = match self {
            Edge::Top => ("top", true, false),
            Edge::Bottom => ("bottom", true, true),
            Edge::Start => ("start", false, false),
            Edge::End => ("end", false, true),
        };
        let (width, height) = if horizontal { (w, 0.0) } else { (0.0, h) };
        let depth = if horizontal { h } else { w };
        let strips = depth.ceil() as usize;
        let step = depth / strips as f32;
        let mut line = Path::new();
        line.move_to(Point::new(0.0, 0.0));
        line.line_to(Point::new(width, height));
        let line = std::sync::Arc::new(line);
        el().key(format!("{key}-fade-{name}"))
            .absolute()
            .left(left)
            .top(top)
            .w(0.0)
            .h(0.0)
            .z_index(1)
            .a11y_hidden(true)
            .children((0..strips).map(|i| {
                let at = (i as f32 + 0.5) * step;
                let strength = if reverse {
                    at / depth
                } else {
                    1.0 - at / depth
                };
                let (x, y) = if horizontal { (0.0, at) } else { (at, 0.0) };
                path(line.clone())
                    .absolute()
                    .left(x)
                    .top(y)
                    .w(width)
                    .h(height)
                    .path_stroke(base.with_alpha(base.a * strength), step + 0.5 / scale)
            }))
    }
}

/// The edges of a view that fade: those with more beyond them, on the axes it scrolls.
fn fades(edges: &Edges, x: bool, y: bool) -> Vec<Edge> {
    let mut out = Vec::new();
    if y {
        if edges.y.before {
            out.push(Edge::Top);
        }
        if edges.y.after {
            out.push(Edge::Bottom);
        }
    }
    if x {
        if edges.x.before {
            out.push(Edge::Start);
        }
        if edges.x.after {
            out.push(Edge::End);
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use weft::{Runtime, col, el};

    use super::*;

    #[test]
    fn an_edge_fades_only_while_more_lies_beyond_it() {
        assert_eq!(more(0.0, 100.0, 100.0), More::default());
        assert_eq!(more(0.0, 100.0, 80.0), More::default());
        assert_eq!(
            more(0.0, 100.0, 300.0),
            More {
                before: false,
                after: true
            }
        );
        assert_eq!(
            more(100.0, 100.0, 300.0),
            More {
                before: true,
                after: true
            }
        );
        assert_eq!(
            more(200.0, 100.0, 300.0),
            More {
                before: true,
                after: false
            }
        );
    }

    struct Rows(usize, Option<usize>);

    fn view(s: &Rows, cx: &Cx) -> El<Rows> {
        let list = col()
            .w_full()
            .h(100.0)
            .fade_scroll_y(cx, "list", Surface::Island)
            .children((0..s.0).map(|i| {
                el().key(format!("row-{i}"))
                    .w_full()
                    .h(20.0)
                    .shrink(0.0)
                    .on_press(move |s: &mut Rows| s.1 = Some(i))
            }));
        col().w(200.0).h(300.0).child(list)
    }

    fn settle(rt: &mut Runtime<Rows>) {
        for _ in 0..4 {
            rt.advance(0.1);
        }
    }

    #[test]
    fn a_list_fades_at_the_bottom_on_overflow_and_not_at_its_end() {
        // Short: nothing to fade.
        let mut rt = Runtime::new(Rows(3, None), view, (200.0, 300.0), 1.0, false);
        crate::testing::english(&mut rt);
        settle(&mut rt);
        assert!(rt.rect_of("list-fade-top").is_none());
        assert!(rt.rect_of("list-fade-bottom").is_none());

        // Long, at the top: the bottom fades, over the view's last 22 px.
        let mut rt = Runtime::new(Rows(20, None), view, (200.0, 300.0), 1.0, false);
        crate::testing::english(&mut rt);
        settle(&mut rt);
        assert!(rt.rect_of("list-fade-top").is_none());
        let list = rt.rect_of("list").expect("the list is laid out");
        let fade = rt.rect_of("list-fade-bottom").expect("the bottom fades");
        assert!((fade.y + FADE_Y - (list.y + list.h)).abs() < 0.5);
        // A press on the faded row reaches the row (row 4 is under the fade, 80 to 100 px).
        rt.pointer_down(list.x + 10.0, list.y + list.h - 5.0);
        rt.pointer_up(list.x + 10.0, list.y + list.h - 5.0);
        assert_eq!(rt.state().1, Some(4));

        // Midway: both edges fade, still inside the view.
        rt.scroll_by("list", 0.0, 100.0);
        settle(&mut rt);
        let top = rt.rect_of("list-fade-top").expect("the top fades");
        assert!((top.y - list.y).abs() < 0.5);
        assert!(rt.rect_of("list-fade-bottom").is_some());

        // At the end: only the top.
        rt.scroll_to_end("list");
        settle(&mut rt);
        assert!(rt.rect_of("list-fade-top").is_some());
        assert!(rt.rect_of("list-fade-bottom").is_none());
    }

    #[test]
    fn scrolling_between_the_same_edges_runs_no_view_and_the_fades_stay_on_the_edges() {
        let mut rt = Runtime::new(Rows(20, None), view, (200.0, 300.0), 1.0, false);
        crate::testing::english(&mut rt);
        settle(&mut rt);
        rt.scroll_by("list", 0.0, 40.0);
        settle(&mut rt);
        let list = rt.rect_of("list").expect("the list is laid out");
        assert!(rt.rect_of("list-fade-top").is_some());
        assert!(rt.rect_of("list-fade-bottom").is_some());
        let views = rt.stats().views_run;
        for _ in 0..5 {
            rt.scroll_by("list", 0.0, 20.0);
            settle(&mut rt);
        }
        assert_eq!(rt.stats().views_run, views, "the offset is not state");
        let top = rt.rect_of("list-fade-top").expect("the top fades");
        let bottom = rt.rect_of("list-fade-bottom").expect("the bottom fades");
        assert!((top.y - list.y).abs() < 0.5, "the top fade rides the top");
        assert!(
            (bottom.y + FADE_Y - (list.y + list.h)).abs() < 0.5,
            "the bottom fade rides the bottom"
        );
    }
}
