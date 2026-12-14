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

use weft::{Color, Cx, El, Path, Point, ScrollState, Theme, el, path};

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
}

impl Surface {
    /// The opaque colour of the surface: a fade of a translucent well would not hide anything.
    pub fn color(self, t: &Theme) -> Color {
        match self {
            Surface::Island => color::island(t),
            Surface::Well => over(color::well(t), color::island(t)),
            Surface::Raised => t.colors.raised,
            Surface::Page => t.colors.page,
        }
    }
}

/// `top` laid over the opaque `under`.
fn over(top: Color, under: Color) -> Color {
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
pub struct More {
    pub before: bool,
    pub after: bool,
}

/// What lies beyond each edge of a view at `offset` of `viewport` over `content` (px, one axis).
pub fn more(offset: f32, viewport: f32, content: f32) -> More {
    let max = content - viewport;
    More {
        before: max > 0.5 && offset > 0.5,
        after: max > 0.5 && offset < max - 0.5,
    }
}

/// What lies beyond each edge of a scroll view. A scroll handler that skips the view
/// (`Act::view_unchanged`) must not skip it when this changes, or the fades go stale:
/// `if std::mem::replace(&mut s.edges, Edges::of(&st)) == Edges::of(&st) { a.view_unchanged() }`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Edges {
    pub x: More,
    pub y: More,
}

impl Edges {
    pub fn of(st: &ScrollState) -> Edges {
        Edges {
            x: more(st.offset.x, st.viewport.w, st.content.w),
            y: more(st.offset.y, st.viewport.h, st.content.h),
        }
    }
}

/// A scroll view with no bar, faded at an edge with more beyond it.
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

/// Absolute children are positioned in the content's coordinates. Adding the scroll offset
/// keeps them at the viewport edge; z-order puts them above rows without lifting them out
/// of the scroll view's clip.
fn faded<S: 'static>(view: El<S>, cx: &Cx, key: &str, on: Surface, axes: (bool, bool)) -> El<S> {
    let view = view.key(key);
    match cx.scroll(key) {
        Some(st) => view.children(edge_nodes(
            cx,
            key,
            on,
            axes,
            &st,
            (st.offset.x, st.offset.y),
            0.0,
        )),
        None => view,
    }
}

/// The fades of `key`, a scroll view that builds its own content (a virtual grid with a sticky
/// header `header` px high, which its top fade starts under), positioned in a box laid exactly
/// over it: `col().child(grid).children(ui::fades_over(..))`.
pub fn fades_over<S: 'static>(cx: &Cx, key: &str, on: Surface, header: f32) -> Vec<El<S>> {
    match cx.scroll(key) {
        Some(st) => edge_nodes(cx, key, on, (true, true), &st, (0.0, 0.0), header),
        None => Vec::new(),
    }
}

fn edge_nodes<S: 'static>(
    cx: &Cx,
    key: &str,
    on: Surface,
    (x, y): (bool, bool),
    st: &ScrollState,
    (ox, oy): (f32, f32),
    header: f32,
) -> Vec<El<S>> {
    let base = on.color(cx.theme());
    let (vw, vh) = (st.viewport.w, st.viewport.h);
    let height = (vh - header).max(0.0);
    let dy = FADE_Y.min(height / 2.0);
    let dx = FADE_X.min(vw / 2.0);
    fades(st, x, y)
        .into_iter()
        .filter_map(|edge| {
            let (left, top, w, h) = match edge {
                Edge::Top => (ox, oy + header, vw, dy),
                Edge::Bottom => (ox, oy + vh - dy, vw, dy),
                Edge::Start => (ox, oy + header, dx, height),
                Edge::End => (ox + vw - dx, oy + header, dx, height),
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
fn fades(st: &ScrollState, x: bool, y: bool) -> Vec<Edge> {
    let mut out = Vec::new();
    if y {
        let m = more(st.offset.y, st.viewport.h, st.content.h);
        if m.before {
            out.push(Edge::Top);
        }
        if m.after {
            out.push(Edge::Bottom);
        }
    }
    if x {
        let m = more(st.offset.x, st.viewport.w, st.content.w);
        if m.before {
            out.push(Edge::Start);
        }
        if m.after {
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
        settle(&mut rt);
        assert!(rt.rect_of("list-fade-top").is_none());
        assert!(rt.rect_of("list-fade-bottom").is_none());

        // Long, at the top: the bottom fades, over the view's last 22 px.
        let mut rt = Runtime::new(Rows(20, None), view, (200.0, 300.0), 1.0, false);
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
}
