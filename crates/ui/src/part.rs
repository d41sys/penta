//! A part of a pane: the one component that draws a title strip, a body, a well and what
//! separates a part from its neighbour. A pane composes parts; it never draws its own strip,
//! its own grey fill, a radius or a split line.
//!
//! Two looks ([`Parts`], Settings › Appearance › Parts) come from the theme, so a part needs no
//! argument for them:
//!
//! - **Lines** (the default): one canvas, no cards. A part has a tinted title strip; what a part
//!   holds in an editor, a viewer or a list is a well: the grey fill, flush with the part, no
//!   radius, no line; adjacent parts are told apart by a hairline (a split's bar).
//! - **Surfaces** (bento): each part is a filled, radiused surface and its well a radiused
//!   inset in it. Adjacent parts have a gap between them and nothing is outlined.
//!
//! Every part is keyed `<key>`, its strip `<key>-strip`, its body `<key>-body` and a well in it
//! `<key>-well`; a split's bar is `<key>:divider`: the 1 px hairline itself in Lines, the gap in Surfaces.
//! The layout lint reads those keys.

use weft::kit::Tone;
use weft::{Align, Color, Edges, El, Role, Theme, col, el, row};

use super::layout::text_w;
use super::text;
use super::tokens::{Parts, Tokens, color, space};

/// The width a strip's title keeps beside its actions in either half of a split at the smallest
/// window.
const TITLE_ROOM: f32 = super::layout::MIN_WINDOW.0 / 4.0;

/// A part being built: see [`part`].
pub struct Part<S> {
    key: String,
    title: Option<String>,
    actions: Vec<El<S>>,
    /// A strip somebody else built (a tool's input bar); it replaces the title and actions.
    bar: Option<El<S>>,
    body: Vec<El<S>>,
    well: bool,
}

/// A part keyed `key`. Chain [`Part::title`],
/// [`Part::actions`], then [`Part::body`] (plain content) or [`Part::well`] (an editor, a
/// viewer, a list on the grey fill), then [`Part::build`].
pub fn part<S: 'static>(key: impl Into<String>) -> Part<S> {
    Part {
        key: key.into(),
        title: None,
        actions: Vec::new(),
        bar: None,
        body: Vec::new(),
        well: false,
    }
}

impl<S: 'static> Part<S> {
    /// The strip's title (13/600), at its start.
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// The strip's actions at its end (28 px buttons, view tabs).
    pub fn actions(mut self, actions: impl IntoIterator<Item = El<S>>) -> Self {
        self.actions.extend(actions);
        self
    }

    /// A strip built by [`title_strip`] or [`super::section_header`] in place of the title and
    /// actions (it can carry a count and a status).
    pub fn bar(mut self, bar: El<S>) -> Self {
        self.bar = Some(bar);
        self
    }

    /// The part's content, as it is. Several elements are laid out one under the other.
    pub fn body(mut self, body: impl IntoIterator<Item = El<S>>) -> Self {
        self.body.extend(body);
        self
    }

    /// The part's content as a well: the grey fill. In Lines it runs edge to edge under the
    /// strip; in Surfaces it has the control radius and is held in by the inset. `content`
    /// fills it; it clips to the corners.
    pub fn well(mut self, content: El<S>) -> Self {
        self.body.push(content);
        self.well = true;
        self
    }

    pub fn build(self, t: &Theme) -> El<S> {
        let tk = Tokens::of(t);
        let mut root = col().key(self.key.as_str()).min_w(0.0);
        if tk.parts == Parts::Surfaces {
            root = root
                .fill(color::surface(t))
                .radius(tk.radius.control)
                .clip();
        }
        let strip_key = format!("{}-strip", self.key);
        let bar = match self.bar {
            Some(bar) => Some(bar),
            None if self.title.is_some() || !self.actions.is_empty() => Some(title_strip(
                t,
                &strip_key,
                self.title.as_deref(),
                None,
                None,
                self.actions,
            )),
            None => None,
        };
        // A well in Surfaces under a strip keeps a gap from it; one at the top of a part, the
        // inset. In Lines it is flush.
        let top = if bar.is_some() { tk.gap } else { tk.inset };
        let held = if tk.parts == Parts::Surfaces {
            Edges {
                top,
                right: tk.inset,
                bottom: tk.inset,
                left: tk.inset,
            }
        } else {
            Edges::default()
        };
        root = root.children(bar);
        let body = if self.well {
            let key = format!("{}-well", self.key);
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .pad_edges(held)
                .child(well(t, &key, self.body))
        } else {
            col().w_full().grow(1.0).min_h(0.0).children(self.body)
        };
        root.child(body.key(format!("{}-body", self.key)))
    }
}

/// A title strip: a tinted row, `title` and a muted `count` or a toned `status` at its start,
/// `actions` at its end. Parts draw theirs through [`Part`]; this is the one place a strip is
/// made, and what [`super::section_header`] returns.
pub fn title_strip<S: 'static>(
    t: &Theme,
    key: &str,
    title: Option<&str>,
    count: Option<&str>,
    status: Option<(String, Tone)>,
    actions: impl IntoIterator<Item = El<S>>,
) -> El<S> {
    let tk = Tokens::of(t);
    let mut bar = row()
        .key(key)
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * space::XS)
        // Trailing icons of every bar end on one line, 8 px from the edge.
        .pad_edges(Edges {
            top: 0.0,
            right: space::SM,
            bottom: 0.0,
            left: tk.inset,
        })
        .gap(tk.gap)
        .align(Align::Center)
        .fill(color::strip(t));
    if let Some(title) = title {
        let head = text::body_strong(t, title).role(Role::Heading).min_w(0.0);
        // A title a narrow part can cut carries its whole words.
        bar = bar.child(if text_w(tk.text.body.size, title) > TITLE_ROOM {
            head.tooltip(title)
        } else {
            head
        });
    }
    if let Some(count) = count {
        bar = bar.child(
            text::label(t, count)
                .color(t.colors.text_muted)
                .tabular_nums()
                .shrink(0.0),
        );
    }
    if let Some((words, tone)) = status {
        bar = bar.child(
            text::label(t, words)
                .color(super::tool::tone_ink(t, tone))
                .shrink(0.0),
        );
    }
    bar.child(el().grow(1.0)).children(actions)
}

/// A part's heading where its body holds parts with strips of their own (a stashed item over
/// its request and response): `title` and `actions` on the island, not a strip, so two tinted
/// bars are never one on the other; the strips under it are its edge. Goes in [`Part::bar`].
pub fn heading_bar<S: 'static>(
    t: &Theme,
    key: &str,
    title: &str,
    actions: impl IntoIterator<Item = El<S>>,
) -> El<S> {
    let tk = Tokens::of(t);
    row()
        .key(key)
        .w_full()
        .shrink(0.0)
        .h(tk.bar_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            text::body_strong(t, title)
                .role(Role::Heading)
                .max_lines(1)
                .min_w(0.0)
                .grow(1.0)
                .tooltip(title),
        )
        .children(actions)
}

/// A well keyed `key` holding `content`: the grey fill. Flush in Lines (no radius, no line);
/// the control radius in Surfaces. The one place a region's well is made; a field or a block
/// in a page is framed by [`frame`].
pub fn well<S: 'static>(t: &Theme, key: &str, content: impl IntoIterator<Item = El<S>>) -> El<S> {
    let well = col()
        .key(key)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .min_w(0.0)
        .clip()
        .fill(color::well(t))
        .children(content);
    match Tokens::of(t).parts {
        Parts::Lines => well,
        Parts::Surfaces => well.radius(Tokens::of(t).radius.control),
    }
}

/// `el` (a part, or a split of parts) standing on its own in a page column, where nothing
/// around it gives it an edge: the control radius and the well's line round it, clipped to
/// the corners. A part that fills its pane or a side of a split needs none.
pub fn card<S>(el: El<S>, t: &Theme) -> El<S> {
    el.radius(Tokens::of(t).radius.control)
        .clip()
        .border(LINE, color::hairline(t))
}

/// The width of the line a frame draws, which the words inside give up of their inset.
pub(super) const LINE: f32 = 1.0;

/// `el` as a well: the grey fill, the control radius and the well's 1 px line (none in Surfaces,
/// which takes no room for it), or `line` (a field's focus line) when it has one.
pub(super) fn frame<S>(el: El<S>, t: &Theme, line: Option<Color>) -> El<S> {
    let framed = line.is_some() || Tokens::of(t).parts == Parts::Lines;
    el.fill(color::well(t))
        .radius(Tokens::of(t).radius.control)
        .border(
            if framed { LINE } else { 0.0 },
            line.unwrap_or_else(|| color::well_line(t)),
        )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use weft::{Cx, Runtime};

    use super::*;
    use crate::split;
    use crate::split::DIVIDER;
    use crate::testing::Demo;
    use crate::theme::{Look, penta_pair};

    const SIZE: (f32, f32) = (900.0, 600.0);

    fn parts_view(app: &Demo, cx: &Cx) -> El<Demo> {
        let t = cx.theme();
        let first = part("pa").title("Request").body([el().h(80.0)]).build(t);
        let second = part("pb").title("Response").well(el().h(80.0)).build(t);
        let side_a = part("sa").title("List").body([el().h(40.0)]).build(t);
        let side_b = part("sb").title("Detail").well(el().h(40.0)).build(t);
        col()
            .w_full()
            .h_full()
            .child(col().w_full().h(300.0).child(first).child(second))
            .child(split("sp", "Resize", &app.split, (SIZE.0, 200.0)).build(
                cx,
                side_a,
                side_b,
                |s: &mut Demo| &mut s.split,
            ))
    }

    /// A column split: `top` over `bottom`, a 300 px tall box.
    fn stacked_view(app: &Demo, cx: &Cx) -> El<Demo> {
        let t = cx.theme();
        let top = part("ta").title("Table").body([el().h(40.0)]).build(t);
        let bottom = part("tb").title("Pair").well(el().h(40.0)).build(t);
        split("st", "Resize", &app.split, (SIZE.0, SIZE.1))
            .axis(crate::Axis::Vertical)
            .build(cx, top, bottom, |s: &mut Demo| &mut s.split)
    }

    /// A side-by-side split whose second side is one big pressable, right-clickable box.
    fn live_view(app: &Demo, cx: &Cx) -> El<Demo> {
        let t = cx.theme();
        let list = part("la").title("List").body([el().h(40.0)]).build(t);
        let live = el()
            .key("live")
            .w_full()
            .h_full()
            .on_press(|_: &mut Demo| {})
            .on_context_menu(|_: &mut Demo, _| {});
        let detail = part("lb").title("Detail").body([live]).build(t);
        split("lv", "Resize", &app.split, (SIZE.0, SIZE.1)).build(
            cx,
            list,
            detail,
            |s: &mut Demo| &mut s.split,
        )
    }

    fn window(parts: Parts) -> Runtime<Demo> {
        window_of(parts, parts_view)
    }

    fn window_of(parts: Parts, view: fn(&Demo, &Cx) -> El<Demo>) -> Runtime<Demo> {
        let mut rt = Runtime::new(Demo::default(), view, SIZE, 1.0, false);
        crate::testing::english(&mut rt);
        rt.set_fonts(crate::fonts());
        let (light, dark) = penta_pair(Look {
            parts,
            corners: weft::CornerStyle::Round,
            ..Look::default()
        });
        rt.set_themes(light, dark);
        rt.advance(0.1);
        rt
    }

    /// The corner radius of the filled box over `key`'s rect, and whether a visible border is
    /// drawn round it.
    fn drawn(rt: &mut Runtime<Demo>, key: &str) -> (f32, bool) {
        let r = rt.rect_of(key).unwrap_or_else(|| panic!("{key} is drawn"));
        let rect = format!("rect: {r:?}");
        let cmds: Vec<String> = rt.frame().cmds.iter().map(|c| format!("{c:?}")).collect();
        let fill = cmds
            .iter()
            .find(|c| c.starts_with("Rect {") && c.contains(&rect))
            .unwrap_or_else(|| panic!("{key} is filled"));
        let at = fill.find("tl: ").expect("a radius") + 4;
        let radius = fill[at..fill[at..].find(',').unwrap() + at]
            .parse()
            .unwrap();
        // A transparent line (a well in Surfaces keeps its width, so focus moves nothing) is no line.
        let border = cmds
            .iter()
            .any(|c| c.starts_with("Border {") && c.contains(&rect) && !c.contains("a: 0.0"));
        (radius, border)
    }

    #[test]
    fn lines_draw_a_rule_between_parts_and_no_gap() {
        let mut rt = window(Parts::Lines);
        let (a, rule, b) = (
            rt.rect_of("sa").unwrap(),
            rt.rect_of("sp:divider")
                .expect("a split's bar draws a line between the parts"),
            rt.rect_of("sb").unwrap(),
        );
        assert_eq!(rule.w, 1.0);
        assert!(a.x + a.w <= rule.x && rule.x + rule.w <= b.x);
    }

    #[test]
    fn in_lines_the_second_part_starts_at_the_rules_edge_and_the_bar_is_held_from_4_px_off() {
        for (view, one, two, rule, across) in [
            (
                parts_view as fn(&Demo, &Cx) -> El<Demo>,
                "sa",
                "sb",
                "sp:divider",
                true,
            ),
            (stacked_view, "ta", "tb", "st:divider", false),
        ] {
            let mut rt = window_of(Parts::Lines, view);
            let (a, line, b) = (
                rt.rect_of(one).unwrap(),
                rt.rect_of(rule).unwrap(),
                rt.rect_of(two).unwrap(),
            );
            if across {
                assert_eq!(
                    (a.x + a.w, line.x + line.w),
                    (line.x, b.x),
                    "a gap at the rule"
                );
            } else {
                assert_eq!(
                    (a.y + a.h, line.y + line.h),
                    (line.y, b.y),
                    "a gap at the rule"
                );
            }
            // Each side of the hairline takes hold of the bar, 4 px off, and moves it.
            for off in [0.5_f32, -3.5, 4.5] {
                let before = rt.rect_of(one).unwrap();
                let (x, y) = if across {
                    (line.x + off, line.y + line.h / 2.0)
                } else {
                    (line.x + line.w / 2.0, line.y + off)
                };
                rt.pointer_down(x, y);
                let (mx, my) = if across { (x + 40.0, y) } else { (x, y + 40.0) };
                rt.pointer_move(mx, my);
                rt.pointer_up(mx, my);
                rt.advance(0.1);
                rt.frame();
                let after = rt.rect_of(one).unwrap();
                let (was, now) = if across {
                    (before.w, after.w)
                } else {
                    (before.h, after.h)
                };
                assert!(now > was + 20.0, "{rule} from {off}: {was} -> {now}");
                rt.pointer_move(0.0, 0.0);
                // Back to the start for the next side.
                let (px, py) = (mx, my);
                rt.pointer_down(px, py);
                rt.pointer_move(
                    px - 40.0 * f32::from(across),
                    py - 40.0 * f32::from(!across),
                );
                rt.pointer_up(px, py);
                rt.advance(0.1);
                rt.frame();
            }
        }
    }

    #[test]
    fn each_side_is_built_as_big_as_layout_says_in_both_looks_and_directions() {
        for parts in Parts::ALL {
            let (light, _) = penta_pair(Look {
                parts,
                ..Look::default()
            });
            for (view, one, two, across, span) in [
                (
                    parts_view as fn(&Demo, &Cx) -> El<Demo>,
                    "sa",
                    "sb",
                    true,
                    (SIZE.0, 200.0),
                ),
                (stacked_view, "ta", "tb", false, (SIZE.0, SIZE.1)),
            ] {
                let mut rt = window_of(parts, view);
                let _ = Tokens::of(&light);
                let mut s = split("k", "Resize", &rt.state().split, span);
                if !across {
                    s = s.axis(crate::Axis::Vertical);
                }
                let lay = s.layout();
                let (first, second) = (rt.rect_of(one).unwrap(), rt.rect_of(two).unwrap());
                let (built, said) = if across {
                    ((first.w, second.w), (lay.first.0, lay.second.0))
                } else {
                    ((first.h, second.h), (lay.first.1, lay.second.1))
                };
                assert!(
                    (built.0 - said.0).abs() < 0.1 && (built.1 - said.1).abs() < 0.1,
                    "{parts:?} {one}: built {built:?}, layout {said:?}"
                );
            }
        }
    }

    #[test]
    fn the_dividers_grab_zone_never_takes_the_pointer_from_what_is_in_the_panel() {
        for parts in Parts::ALL {
            let mut rt = window_of(parts, live_view);
            rt.advance(0.1);
            let panel = rt.rect_of("live").unwrap();
            // The panel's body, past the 4 px grab zone of the rule: its first row, near the
            // corner, the middle and the far edges.
            for (dx, dy) in [
                (6.0, 0.0),
                (7.0, 1.0),
                (9.0, 0.0),
                (panel.w / 2.0, panel.h / 2.0),
                (panel.w - 1.0, 1.0),
                (panel.w - 1.0, panel.h - 1.0),
                (6.0, panel.h - 1.0),
            ] {
                let (x, y) = (panel.x + dx, panel.y + dy);
                assert!(
                    rt.press_at(x, y),
                    "{parts:?}: a press at {dx},{dy} of the panel"
                );
                assert!(
                    rt.context_click(x, y),
                    "{parts:?}: a right-click at {dx},{dy}"
                );
            }
        }
    }

    #[test]
    fn surfaces_leave_a_gap_between_parts_and_draw_no_rule() {
        let mut rt = window(Parts::Surfaces);
        let (a, b) = (rt.rect_of("sa").unwrap(), rt.rect_of("sb").unwrap());
        assert!(
            (b.x - (a.x + a.w) - DIVIDER).abs() < 0.01,
            "a gap of {DIVIDER} between the surfaces"
        );
        assert_eq!(
            rt.rect_of("sp:divider").unwrap().w,
            DIVIDER,
            "a split's bar is the gap between two surfaces"
        );
        // Each part is a radiused surface.
        let (radius, border) = drawn(&mut rt, "pa");
        assert!(radius > 0.0 && !border, "{radius} {border}");
    }

    #[test]
    fn a_well_is_flush_and_square_in_lines_and_an_inset_radiused_card_in_surfaces() {
        for parts in Parts::ALL {
            let mut rt = window(parts);
            let (radius, border) = drawn(&mut rt, "pb-well");
            assert!(!border, "{parts:?}: a line round a well");
            let (body, well) = (
                rt.rect_of("pb-body").unwrap(),
                rt.rect_of("pb-well").unwrap(),
            );
            match parts {
                Parts::Lines => {
                    assert_eq!(radius, 0.0, "a card corner in Lines");
                    assert_eq!((well.x, well.w), (body.x, body.w), "a well inset in Lines");
                }
                Parts::Surfaces => {
                    assert!(radius > 0.0, "square corners in Surfaces");
                    assert!(well.x > body.x, "no room round a well in Surfaces");
                }
            }
        }
    }

    #[test]
    fn the_title_strip_is_the_parts_first_element_and_keeps_its_height() {
        for parts in Parts::ALL {
            let mut rt = window(parts);
            let (part, strip) = (rt.rect_of("pa").unwrap(), rt.rect_of("pa-strip").unwrap());
            assert_eq!((strip.x, strip.y, strip.w), (part.x, part.y, part.w));
            assert_eq!(strip.h, 40.0);
        }
    }

    #[test]
    fn the_look_rides_the_theme() {
        for parts in Parts::ALL {
            let (light, dark) = penta_pair(Look {
                parts,
                ..Look::default()
            });
            assert_eq!(Tokens::of(&light).parts, parts);
            assert_eq!(Tokens::of(&dark).parts, parts);
        }
    }

    /// The last icon of a rail title and of a part's strip end on one line, so a column of bars
    /// shares one icon edge.
    #[test]
    fn trailing_icons_end_on_one_line() {
        fn view(_: &Demo, cx: &Cx) -> El<Demo> {
            let icon =
                |key: &str| crate::icon_button(cx, key, "Copy", weft::Builtin::Copy).build(cx);
            col()
                .w(400.0)
                .child(crate::rail_head(cx, "head", "Rules", [icon("in-head")]))
                .child(
                    part("strip")
                        .title("Request")
                        .actions([icon("in-strip")])
                        .body([el().h(40.0)])
                        .build(cx.theme()),
                )
        }
        let mut rt = Runtime::new(Demo::default(), view, (600.0, 300.0), 1.0, false);
        crate::testing::english(&mut rt);
        rt.frame();
        let head = rt.rect_of("in-head").expect("the rail's icon");
        let strip = rt.rect_of("in-strip").expect("the strip's icon");
        assert!(
            (head.x + head.w - strip.x - strip.w).abs() < 0.5,
            "{head:?} {strip:?}"
        );
    }
}
