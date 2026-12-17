//! One small chart component: horizontal bars ([`rows`]), columns, stacked or not
//! ([`columns`]), and a line ([`line`]). The same [`Group`]s feed all three.
//!
//! Tokens only and nothing but the data: no grid, axis, legend, track or shadow. Hovering a
//! bar, a column or a place on the line shows its value in a tooltip. With no values the chart is
//! one muted sentence that says what to do next.

use weft::{Align, Color, Cx, El, Path, Point, Rect, col, el, path, row};

use crate::App;
use crate::ui::{self, Parts, Tokens, space, text as role};

/// One piece of a stacked bar: a name for the tooltip, a value, its ink.
#[derive(Clone, Debug, PartialEq)]
pub struct Part {
    pub name: String,
    pub value: u64,
    pub ink: Color,
}

/// One bar, column or place on the line: its label and what it is made of.
#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub label: String,
    pub parts: Vec<Part>,
    /// Said after each value (`%`, `chars`); none for a plain count.
    pub unit: &'static str,
    /// More for the tooltip only, after the value: `Position 3: 87 % (4 distinct, ...)`.
    pub note: String,
}

impl Group {
    /// A group of one part.
    pub fn one(label: impl Into<String>, value: u64, ink: Color) -> Group {
        let label = label.into();
        Group {
            parts: vec![Part {
                name: label.clone(),
                value,
                ink,
            }],
            label,
            unit: "",
            note: String::new(),
        }
    }

    /// The same group with `note` in its tooltip.
    pub fn note(mut self, note: impl Into<String>) -> Group {
        self.note = note.into();
        self
    }

    /// The same group with `unit` after its values: `Bit 12: 63 %`.
    pub fn unit(mut self, unit: &'static str) -> Group {
        self.unit = unit;
        self
    }

    /// A value as the chart says it.
    pub fn say(&self, value: u64) -> String {
        let n = thousands(value);
        if self.unit.is_empty() {
            n
        } else {
            format!("{n} {}", self.unit)
        }
    }

    pub fn total(&self) -> u64 {
        self.parts.iter().map(|p| p.value).sum()
    }

    /// What hovering it says: `label: total`, and for a stack what each part holds.
    pub fn tip(&self) -> String {
        let total = self.total();
        let held: Vec<String> = self
            .parts
            .iter()
            .filter(|p| p.value > 0)
            .map(|p| format!("{} {}", p.name, self.say(p.value)))
            .collect();
        let tip = if self.parts.len() > 1 && held.len() > 1 {
            format!("{}: {} ({})", self.label, self.say(total), held.join(", "))
        } else {
            format!("{}: {}", self.label, self.say(total))
        };
        if self.note.is_empty() {
            tip
        } else {
            format!("{tip} ({})", self.note)
        }
    }
}

/// `cells` (parts) in a grid, `per_line` to a line. Lines: the cells touch and a hairline
/// separates them, one vertical between columns and one horizontal between lines, no gap.
/// Surfaces: the kit's gap (`Tokens::gap`) between the cells, each its own surface (a bento). Both come from
/// this one description.
pub fn tiles(cx: &Cx, key: &str, cells: Vec<El<App>>, per_line: usize) -> El<App> {
    let t = cx.theme();
    let lines = Tokens::of(t).parts == Parts::Lines;
    let gap = if lines { 0.0 } else { Tokens::of(t).gap };
    let per_line = per_line.max(1);
    let mut out = col().key(key).w_full().gap(gap);
    let mut cells = cells.into_iter().peekable();
    let mut line_no = 0;
    while cells.peek().is_some() {
        if lines && line_no > 0 {
            out = out.child(ui::divider(t).key(format!("{key}-rule-h{line_no}")));
        }
        let mut line = row().w_full().gap(gap);
        for i in 0..per_line {
            if lines && i > 0 {
                line = line.child(ui::vdivider(t).key(format!("{key}-rule-v{line_no}-{i}")));
            }
            line = line.child(
                cells
                    .next()
                    .map_or_else(|| el().w(0.0).grow(1.0), |c| c.w(0.0).grow(1.0)),
            );
        }
        out = out.child(line);
        line_no += 1;
    }
    out
}

/// `12345` as `12,345`.
fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The ink of a plain series: neutral, since the accent is for the action and the selection.
/// Status classes and other states bring their own.
pub fn ink(t: &weft::Theme) -> Color {
    t.colors.text_muted
}

/// What the values column of [`rows`] keeps: as wide as the widest value, measured in the
/// face it is set in, so no value is ever cut.
pub fn value_w(t: &weft::Theme, groups: &[Group]) -> f32 {
    let size = role::data_size(t);
    groups
        .iter()
        .map(|g| ui::data_w(size, &g.say(g.total())))
        .fold(0.0, f32::max)
        .ceil()
        + 2.0
}

/// Bars this tall in a row of [`rows`].
const ROW_H: f32 = 24.0;
const BAR_H: f32 = 10.0;
/// The most room a row's label takes.
const LABEL_MAX_W: f32 = 168.0;
/// Columns are this far apart.
const COLUMN_GAP: f32 = 2.0;

fn nothing(groups: &[Group]) -> bool {
    groups.iter().all(|g| g.total() == 0)
}

/// What stands in the chart's place when there is nothing to draw.
fn empty<S>(cx: &Cx, key: &str, words: &str) -> El<S> {
    let t = cx.theme();
    row()
        .key(format!("{key}-empty"))
        .w_full()
        .pad_xy(0.0, Tokens::of(t).block)
        .child(
            role::body(t, words)
                .color(t.colors.text_muted)
                .max_lines(u32::MAX),
        )
}

/// A bar of `groups`' parts across `width_of` the biggest total: the parts side by side in
/// proportion, then what is left of the track.
fn bar(group: &Group, max: u64, radius: f32) -> El<App> {
    let mut bar = row().w(0.0).grow(1.0).h(BAR_H).align(Align::Center);
    for part in group.parts.iter().filter(|p| p.value > 0) {
        bar = bar.child(
            el().w(0.0)
                .grow(part.value as f32)
                .h_full()
                .radius(radius)
                .fill(part.ink),
        );
    }
    let rest = max.saturating_sub(group.total());
    if rest > 0 {
        bar = bar.child(el().w(0.0).grow(rest as f32).h_full());
    }
    bar
}

/// Horizontal bars, one row a group: the label, the bar, the value. The bars share one scale.
pub fn rows(cx: &Cx, key: &str, groups: &[Group], none: &str) -> El<App> {
    if nothing(groups) {
        return empty(cx, key, none);
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let max = groups.iter().map(Group::total).max().unwrap_or(0);
    let label_w = groups
        .iter()
        .map(|g| ui::text_w(tk.text.body.size, &g.label))
        .fold(0.0, f32::max)
        .ceil()
        .min(LABEL_MAX_W)
        + 2.0;
    let value_w = value_w(t, groups);
    let mut out = col().key(key).w_full().gap(space::XS);
    for (i, g) in groups.iter().enumerate() {
        out = out.child(
            row()
                .key(format!("{key}-{i}"))
                .w_full()
                .h(ROW_H)
                .gap(tk.gap)
                .align(Align::Center)
                .tooltip(g.tip())
                .child(
                    role::body(t, g.label.clone())
                        .max_lines(1)
                        .w(label_w)
                        .shrink(0.0),
                )
                .child(bar(g, max, tk.radius.tag))
                .child(
                    role::figure(t, g.say(g.total()))
                        .color(t.colors.text_muted)
                        .w(value_w)
                        .shrink(0.0),
                ),
        );
    }
    out
}

/// Columns side by side on one scale, `height` tall, stacked when a group has several parts.
/// Under them the span from the first label to the last; each one's own is in its tooltip.
pub fn columns(cx: &Cx, key: &str, groups: &[Group], height: f32, none: &str) -> El<App> {
    plot_columns(cx, key, groups, height, none, false)
}

/// [`columns`] with each column's own label under it, for a few named bins.
pub fn columns_labelled(cx: &Cx, key: &str, groups: &[Group], height: f32, none: &str) -> El<App> {
    plot_columns(cx, key, groups, height, none, true)
}

/// The widest a column grows: a chart of one column shows one column, not a field.
const COLUMN_MAX_W: f32 = 64.0;

fn plot_columns(
    cx: &Cx,
    key: &str,
    groups: &[Group],
    height: f32,
    none: &str,
    each: bool,
) -> El<App> {
    if nothing(groups) {
        return empty(cx, key, none);
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let max = groups.iter().map(Group::total).max().unwrap_or(0);
    let mut plot = row()
        .w_full()
        .h(height)
        .gap(COLUMN_GAP)
        .align(Align::Stretch);
    let mut names = row().w_full().gap(COLUMN_GAP);
    for (i, g) in groups.iter().enumerate() {
        let mut column = col()
            .key(format!("{key}-{i}"))
            .w(0.0)
            .grow(1.0)
            .max_w(COLUMN_MAX_W)
            .h_full()
            .tooltip(g.tip())
            .child(
                el().h(0.0)
                    .w_full()
                    .grow(max.saturating_sub(g.total()) as f32),
            );
        // The first part is the bottom of the stack.
        for part in g.parts.iter().filter(|p| p.value > 0).rev() {
            column = column.child(
                el().h(0.0)
                    .w_full()
                    .grow(part.value as f32)
                    .radius(tk.radius.tag)
                    .fill(part.ink),
            );
        }
        plot = plot.child(column);
        names = names.child(
            role::caption(t, g.label.clone())
                .color(t.colors.text_muted)
                .max_lines(1)
                .w(0.0)
                .grow(1.0)
                .max_w(COLUMN_MAX_W),
        );
    }
    if each {
        return col()
            .key(key)
            .w_full()
            .gap(space::XS)
            .child(plot)
            .child(names);
    }
    axis(cx, key, plot, groups)
}

/// `plot` over the first and last labels of `groups`.
fn axis(cx: &Cx, key: &str, plot: El<App>, groups: &[Group]) -> El<App> {
    let t = cx.theme();
    let (Some(first), Some(last)) = (groups.first(), groups.last()) else {
        return plot;
    };
    let span = if groups.len() > 1 {
        format!("{} to {}", first.label, last.label)
    } else {
        first.tip()
    };
    let ends = role::caption(t, span).color(t.colors.text_muted);
    col()
        .key(key)
        .w_full()
        .gap(space::XS)
        .child(plot)
        .child(ends)
}

/// A line through each group's total, `height` tall, on the same scale as [`columns`] (zero at
/// the bottom). One group is a column.
pub fn line(cx: &Cx, key: &str, groups: &[Group], ink: Color, height: f32, none: &str) -> El<App> {
    if groups.len() < 2 {
        return columns(cx, key, groups, height, none);
    }
    if nothing(groups) {
        return empty(cx, key, none);
    }
    const W: f32 = 1000.0;
    const H: f32 = 100.0;
    let max = groups.iter().map(Group::total).max().unwrap_or(1).max(1) as f32;
    let last = (groups.len() - 1) as f32;
    let at = |i: usize, g: &Group| Point::new(i as f32 / last * W, H - g.total() as f32 / max * H);
    let mut shape = Path::new();
    for (i, g) in groups.iter().enumerate() {
        let p = at(i, g);
        if i == 0 {
            shape.move_to(p);
        } else {
            shape.line_to(p);
        }
    }
    let view = Rect::new(0.0, 0.0, W, H);
    let layer = path(shape)
        .view_box_stretched(view)
        .path_stroke(ink, 1.5)
        .absolute()
        .left(0.0)
        .top(0.0)
        .w_full()
        .h_full();
    let mut hover = row().absolute().left(0.0).top(0.0).w_full().h_full();
    for (i, g) in groups.iter().enumerate() {
        hover = hover.child(
            el().key(format!("{key}-{i}"))
                .w(0.0)
                .grow(1.0)
                .h_full()
                .tooltip(g.tip()),
        );
    }
    let plot = el().w_full().h(height).child(layer).child(hover);
    axis(cx, key, plot, groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stack_says_what_it_holds_and_a_single_part_only_its_total() {
        let ink = Color::rgba8(0, 0, 0, 255);
        let stack = Group {
            label: "10:00".to_string(),
            parts: vec![
                Part {
                    name: "2xx".to_string(),
                    value: 3,
                    ink,
                },
                Part {
                    name: "5xx".to_string(),
                    value: 1,
                    ink,
                },
                Part {
                    name: "4xx".to_string(),
                    value: 0,
                    ink,
                },
            ],
            unit: "",
            note: String::new(),
        };
        assert_eq!(stack.total(), 4);
        assert_eq!(stack.tip(), "10:00: 4 (2xx 3, 5xx 1)");
        assert_eq!(Group::one("GET", 7, ink).tip(), "GET: 7");
        assert_eq!(
            Group::one("Bit 12", 63, ink).unit("%").tip(),
            "Bit 12: 63 %"
        );
        assert_eq!(
            Group::one("Position 3", 87, ink)
                .unit("%")
                .note("4 distinct")
                .tip(),
            "Position 3: 87 % (4 distinct)"
        );
        assert_eq!(
            Group {
                note: "busy".to_string(),
                ..stack.clone()
            }
            .tip(),
            "10:00: 4 (2xx 3, 5xx 1) (busy)"
        );
    }

    #[test]
    fn a_chart_of_zeros_has_nothing_to_draw() {
        let ink = Color::rgba8(0, 0, 0, 255);
        assert!(nothing(&[]));
        assert!(nothing(&[Group::one("a", 0, ink)]));
        assert!(!nothing(&[
            Group::one("a", 0, ink),
            Group::one("b", 1, ink)
        ]));
    }

    #[test]
    fn the_values_column_holds_the_widest_value_whole() {
        let t = weft::Theme::dark();
        let ink = Color::rgba8(0, 0, 0, 255);
        let groups = [
            Group::one("a", 7, ink),
            Group::one("b", 48, ink),
            Group::one("c", 12_345, ink),
        ];
        assert_eq!(groups[2].say(12_345), "12,345");
        let w = value_w(&t, &groups);
        for g in &groups {
            assert!(
                w >= ui::data_w(role::data_size(&t), &g.say(g.total())),
                "{}",
                g.label
            );
        }
        assert!(
            w > value_w(&t, &groups[..2]),
            "the widest value sets the column"
        );
    }

    mod geometry {
        #![allow(clippy::unwrap_used, clippy::expect_used)]

        use weft::Runtime;

        use super::super::*;
        use crate::backend::workspace_catalog::create_workspace_dir;
        use crate::shell::appearance::Appearance;

        const SIZE: (f32, f32) = (900.0, 600.0);

        fn view(_app: &App, cx: &Cx) -> El<App> {
            let t = cx.theme();
            let cells = (0..4)
                .map(|i| {
                    ui::part(format!("c{i}"))
                        .title("Chart")
                        .body([el().h(60.0)])
                        .build(t)
                })
                .collect();
            tiles(cx, "grid", cells, 2).h_full()
        }

        fn window(parts: Parts) -> (tempfile::TempDir, Runtime<App>) {
            let temp = tempfile::tempdir().unwrap();
            let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
            let mut rt = Runtime::new(App::new(&dir, true), view, SIZE, 1.0, false);
            rt.set_fonts(crate::ui::fonts());
            let mut a = Appearance::default();
            a.look.parts = parts;
            let (light, dark) = a.themes();
            rt.set_themes(light, dark);
            rt.advance(0.1);
            (temp, rt)
        }

        #[test]
        fn in_lines_the_cells_touch_a_hairline_between_and_span_the_width() {
            let (_d, mut rt) = window(Parts::Lines);
            let r = |rt: &mut Runtime<App>, k: &str| rt.rect_of(k).unwrap();
            let (a, b, c) = (r(&mut rt, "c0"), r(&mut rt, "c1"), r(&mut rt, "c2"));
            let v = r(&mut rt, "grid-rule-v0-1");
            let h = r(&mut rt, "grid-rule-h1");
            assert_eq!(a.x, 0.0);
            assert_eq!(
                a.x + a.w,
                v.x,
                "the first cell ends where the hairline begins"
            );
            assert_eq!(v.x + v.w, b.x, "the second begins where it ends");
            assert_eq!(v.w, 1.0);
            assert_eq!(b.x + b.w, SIZE.0, "the cells span the pane");
            assert_eq!(a.y + a.h, h.y);
            assert_eq!(h.y + h.h, c.y);
            assert_eq!(h.h, 1.0);
        }

        #[test]
        fn in_surfaces_the_cells_keep_the_kits_gap_and_draw_no_hairline() {
            let (_d, mut rt) = window(Parts::Surfaces);
            let r = |rt: &mut Runtime<App>, k: &str| rt.rect_of(k).unwrap();
            let (a, b, c) = (r(&mut rt, "c0"), r(&mut rt, "c1"), r(&mut rt, "c2"));
            let gap = Tokens::of(rt.theme()).gap;
            assert!((b.x - (a.x + a.w) - gap).abs() < 0.01);
            assert!((c.y - (a.y + a.h) - gap).abs() < 0.01);
            assert!(rt.rect_of("grid-rule-v0-1").is_none());
            assert!(rt.rect_of("grid-rule-h1").is_none());
        }
    }
}
