//! Columns, stacked or not ([`columns`]), for the dense charts of a viewer, and the grid charts
//! stand in ([`tiles`]). A chart with axes, legends or lists is the kit's.
//!
//! Tokens only and nothing but the data: no grid, axis, legend, track or shadow. Hovering a
//! bar, a column or a place on the line shows its value in a tooltip. With no values the chart is
//! one muted sentence that says what to do next.

use weft::{Align, Color, Cx, El, col, el, row};

use crate::{self as ui, Parts, Tokens, space, text as role};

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
pub fn tiles<S: 'static>(cx: &Cx, key: &str, cells: Vec<El<S>>, per_line: usize) -> El<S> {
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

/// The widest a column grows: a chart of one column shows one column, not a field.
const COLUMN_MAX_W: f32 = 64.0;

/// Columns side by side on one scale, `height` tall, stacked when a group has several parts.
/// Under them the span from the first label to the last; each one's own is in its tooltip.
pub fn columns<S: 'static>(cx: &Cx, key: &str, groups: &[Group], height: f32, none: &str) -> El<S> {
    columns_noted(cx, key, groups, height, none, "")
}

/// [`columns`] with `note` (what one column stands for) after the labels under the plot, on the
/// same line.
pub fn columns_noted<S: 'static>(
    cx: &Cx,
    key: &str,
    groups: &[Group],
    height: f32,
    none: &str,
    note: &str,
) -> El<S> {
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
    }
    axis(cx, key, plot, groups, note)
}

/// `plot` over the first and last labels of `groups`.
fn axis<S: 'static>(cx: &Cx, key: &str, plot: El<S>, groups: &[Group], note: &str) -> El<S> {
    let t = cx.theme();
    let (Some(first), Some(last)) = (groups.first(), groups.last()) else {
        return plot;
    };
    let mut span = if groups.len() > 1 {
        cx.format("ui.span", &[("first", &first.label), ("last", &last.label)])
    } else {
        first.tip()
    };
    if !note.is_empty() {
        span = format!("{span}, {note}");
    }
    let ends = role::caption(t, span).color(t.colors.text_muted);
    col()
        .key(key)
        .w_full()
        .gap(space::XS)
        .child(plot)
        .child(ends)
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
    fn a_count_is_said_in_thousands() {
        let ink = Color::rgba8(0, 0, 0, 255);
        assert_eq!(Group::one("c", 12_345, ink).say(12_345), "12,345");
    }

    mod geometry {
        #![allow(clippy::unwrap_used, clippy::expect_used)]

        use weft::Runtime;

        use super::super::*;
        use crate::testing::Demo;
        use crate::theme::{Look, penta_pair};

        const SIZE: (f32, f32) = (900.0, 600.0);

        fn view(_app: &Demo, cx: &Cx) -> El<Demo> {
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

        fn window(parts: Parts) -> Runtime<Demo> {
            let mut rt = Runtime::new(Demo::default(), view, SIZE, 1.0, false);
            crate::testing::english(&mut rt);
            rt.set_fonts(crate::fonts());
            let (light, dark) = penta_pair(Look {
                parts,
                ..Look::default()
            });
            rt.set_themes(light, dark);
            rt.advance(0.1);
            rt
        }

        #[test]
        fn in_lines_the_cells_touch_a_hairline_between_and_span_the_width() {
            let mut rt = window(Parts::Lines);
            let r = |rt: &mut Runtime<Demo>, k: &str| rt.rect_of(k).unwrap();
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
            let mut rt = window(Parts::Surfaces);
            let r = |rt: &mut Runtime<Demo>, k: &str| rt.rect_of(k).unwrap();
            let (a, b, c) = (r(&mut rt, "c0"), r(&mut rt, "c1"), r(&mut rt, "c2"));
            let gap = Tokens::of(rt.theme()).gap;
            assert!((b.x - (a.x + a.w) - gap).abs() < 0.01);
            assert!((c.y - (a.y + a.h) - gap).abs() < 0.01);
            assert!(rt.rect_of("grid-rule-v0-1").is_none());
            assert!(rt.rect_of("grid-rule-h1").is_none());
        }
    }
}
