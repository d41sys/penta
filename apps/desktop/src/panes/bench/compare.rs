//! Compare: two runs by score, cost, time and each case, and the conversations of a chosen case
//! line by line. The statistics of two graded reports are the second view.

use std::rc::Rc;

use weft::kit::Tone;
use weft::{Cx, El, Strings, col, row};
use workflow::{BenchRun, CaseResult, RunComparison, compare_runs};

use super::vgrid::{Cells, VGrid, vgrid_rows};
use super::{duration, pct, stats, usd};
use crate::App;
use crate::panes::Pane;
use crate::panes::comparer::{self, LineMark, SideBySideRow};
use ui::tool::tone_ink;
use ui::{self, FadeScroll, Size, Tokens, form, grid, space};

const PICK_W: f32 = 360.0;
/// What a select's trigger spends on its padding and chevron.
const SELECT_PAD: f32 = 56.0;
const BODY: &str = "bench-compare-body";
const LEFT: &str = "bench-compare-left";
const MAX_DIFF_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum CompareView {
    #[default]
    Cases,
    Statistics,
}

/// The conversations of one case in both runs, laid side by side.
struct Diff {
    case: String,
    rows: Rc<[SideBySideRow]>,
    marks: Rc<[(LineMark, LineMark)]>,
}

/// What the tables read: the pairing of the two picked runs, made once.
struct Cache {
    a: u64,
    b: u64,
    cmp: RunComparison,
    /// The rows of `cmp` shown, as places in it.
    shown: Vec<usize>,
    diff: Option<Diff>,
}

#[derive(Default)]
pub(super) struct State {
    pub a: Option<u64>,
    pub b: Option<u64>,
    a_open: bool,
    b_open: bool,
    pub view: CompareView,
    flipped_only: bool,
    cache: Option<Cache>,
    /// The chosen row, as a place in the cache's shown rows.
    chosen: Option<usize>,
}

impl State {
    /// The runs changed: keep the picks that still exist, pick the two newest for the others, and
    /// pair them again.
    pub(super) fn runs_changed(&mut self, runs: &[BenchRun]) {
        let exists = |id: Option<u64>| id.filter(|i| runs.iter().any(|r| r.id == *i));
        self.a = exists(self.a);
        self.b = exists(self.b);
        let n = runs.len();
        if self.b.is_none() {
            self.b = runs.last().map(|r| r.id);
        }
        if (self.a.is_none() || self.a == self.b) && n >= 2 {
            self.b = runs.last().map(|r| r.id);
            self.a = runs.get(n - 2).map(|r| r.id);
        }
        self.pair(runs);
    }

    fn pair(&mut self, runs: &[BenchRun]) {
        let find = |id: u64| runs.iter().find(|r| r.id == id);
        let (Some(a), Some(b)) = (self.a.and_then(find), self.b.and_then(find)) else {
            self.cache = None;
            self.chosen = None;
            return;
        };
        if self
            .cache
            .as_ref()
            .is_some_and(|c| c.a == a.id && c.b == b.id)
        {
            return;
        }
        let cmp = compare_runs(a, b);
        self.cache = Some(Cache {
            a: a.id,
            b: b.id,
            shown: Vec::new(),
            cmp,
            diff: None,
        });
        self.chosen = None;
        self.show(runs);
    }

    /// The rows the filter lets through; the first flip (else the first row) is chosen.
    fn show(&mut self, runs: &[BenchRun]) {
        let flipped_only = self.flipped_only;
        let Some(cache) = self.cache.as_mut() else {
            return;
        };
        cache.shown = cache
            .cmp
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| !flipped_only || r.flipped())
            .map(|(i, _)| i)
            .collect();
        let at = cache
            .shown
            .iter()
            .position(|&i| cache.cmp.rows[i].flipped())
            .or((!cache.shown.is_empty()).then_some(0));
        self.choose(runs, at);
    }

    fn choose(&mut self, runs: &[BenchRun], at: Option<usize>) {
        self.chosen = at;
        let Some(cache) = self.cache.as_mut() else {
            return;
        };
        cache.diff = at
            .and_then(|p| cache.shown.get(p))
            .and_then(|&i| cache.cmp.rows.get(i))
            .map(|row| {
                let find = |run: u64| {
                    runs.iter()
                        .find(|r| r.id == run)
                        .and_then(|r| r.cases.iter().find(|c| c.case_id == row.case_id))
                };
                let left = conversation(find(cache.a));
                let right = conversation(find(cache.b));
                let (rows, marks) = comparer::side_by_side_of(&left, &right);
                Diff {
                    case: row.title.clone(),
                    rows,
                    marks,
                }
            });
    }
}

/// What the attempts of a case said and did, as the text the diff compares.
fn conversation(case: Option<&CaseResult>) -> String {
    let Some(case) = case else {
        return String::new();
    };
    let mut out = String::new();
    for a in &case.attempts {
        let verdict = if a.passed { "passed" } else { "not passed" };
        out.push_str(&format!(
            "Attempt {}: {}, {verdict}\n",
            a.index + 1,
            a.label()
        ));
        if !a.error.is_empty() {
            out.push_str(&format!("Error: {}\n", a.error));
        }
        out.push_str(&a.transcript);
        out.push('\n');
        if out.len() > MAX_DIFF_BYTES {
            break;
        }
    }
    out
}

fn pick(app: &mut App, first: bool, at: usize) {
    let Some(id) = app.bench.runs.get(at).map(|r| r.id) else {
        return;
    };
    let st = &mut app.bench;
    if first {
        st.compare.a = Some(id);
        st.compare.a_open = false;
    } else {
        st.compare.b = Some(id);
        st.compare.b_open = false;
    }
    st.compare.pair(&st.runs);
    st.stats.clear();
}

fn choose_row(app: &mut App, at: usize) {
    let st = &mut app.bench;
    st.compare.choose(&st.runs, Some(at));
}

fn set_flipped_only(app: &mut App, on: bool) {
    let st = &mut app.bench;
    st.compare.flipped_only = on;
    st.compare.show(&st.runs);
}

/// Words that must fit `room` px at text `size`: cut with "…" so a select keeps its one line.
fn cut_to(size: f32, words: String, room: f32) -> String {
    if ui::text_w(size, &words) <= room {
        return words;
    }
    let mut kept: Vec<char> = words.chars().collect();
    while kept.pop().is_some() {
        let cut: String = kept.iter().collect::<String>() + "…";
        if ui::text_w(size, &cut) <= room {
            return cut;
        }
    }
    "…".to_string()
}

/// The number and the score first: they tell runs apart when the rest is cut.
fn run_label(cx: &Cx, run: &BenchRun) -> String {
    let score = run
        .score()
        .map_or_else(|| cx.text("bench.compare.no_score").to_string(), pct);
    format!("#{}, {score}: {}", run.id, super::run_name(run))
}

/// The header's switch between the two views and, on the statistics, what they can be asked.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    mut tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.bench;
    if st.runs.len() < 2 {
        return tools;
    }
    let tk = Tokens::of(cx.theme());
    let labels = [
        cx.text("bench.tab.cases"),
        cx.text("bench.compare.statistics"),
    ];
    let views_w = labels
        .iter()
        .map(|l| ui::text_w(tk.text.body.size, l) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + 2.0 * space::XXS;
    let views = ui::segmented("bench-compare-view", cx.text("bench.compare.view"), labels)
        .selected(Some(match st.compare.view {
            CompareView::Cases => 0,
            CompareView::Statistics => 1,
        }))
        .on_select(|s: &mut App, _, i| {
            s.bench.compare.a_open = false;
            s.bench.compare.b_open = false;
            s.bench.compare.view = if i == 1 {
                CompareView::Statistics
            } else {
                CompareView::Cases
            };
        })
        .chrome()
        .build(cx);
    tools = tools.control(views, views_w);
    if st.compare.view == CompareView::Statistics {
        tools = stats::header_tools(app, tools);
    }
    tools
}

/// Which two runs are compared, over the page: the one choice both views depend on.
fn pickers(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let cmp = &app.bench.compare;
    let only = cx.text("bench.compare.flipped_only");
    let flipped = (cmp.view == CompareView::Cases).then(|| {
        let chip = ui::chip_toggle(cx, "bench-compare-flipped", only, cmp.flipped_only)
            .on_change(|s: &mut App, _, on| set_flipped_only(s, on))
            .build(cx);
        form::field(
            cx,
            "bench-compare-show-field",
            cx.text("bench.compare.show"),
            chip,
        )
        .shrink(0.0)
    });
    let chip_w = ui::control_w(t, only, false);
    let pick_w = ((width - 2.0 * tk.inset - 2.0 * space::MD - chip_w) / 2.0).clamp(140.0, PICK_W);
    let size_l = tk.text.label.size;
    let runs = &app.bench.runs;
    let options: Vec<String> = runs
        .iter()
        .map(|r| cut_to(size_l, run_label(cx, r), pick_w - SELECT_PAD))
        .collect();
    let at = |id: Option<u64>| id.and_then(|i| runs.iter().position(|r| r.id == i));
    let a = ui::select("bench-compare-a", cx.text("bench.compare.run_a"))
        .options(options.clone())
        .selected(at(cmp.a))
        .open(cmp.a_open)
        .on_open(|s: &mut App, open| s.bench.compare.a_open = open)
        .on_choose(|s, i| pick(s, true, i))
        .max_w(pick_w)
        .build(cx)
        .w_full();
    let b = ui::select("bench-compare-b", cx.text("bench.compare.run_b"))
        .options(options)
        .selected(at(cmp.b))
        .open(cmp.b_open)
        .on_open(|s: &mut App, open| s.bench.compare.b_open = open)
        .on_choose(|s, i| pick(s, false, i))
        .max_w(pick_w)
        .build(cx)
        .w_full();
    row()
        .key("bench-compare-pickers")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(space::MD)
        .align(weft::Align::End)
        .child(
            form::field(
                cx,
                "bench-compare-a-field",
                cx.text("bench.compare.run_a_baseline"),
                a,
            )
            .w(pick_w),
        )
        .child(
            form::field(
                cx,
                "bench-compare-b-field",
                cx.text("bench.compare.run_b"),
                b,
            )
            .w(pick_w),
        )
        .children(flipped)
}

fn metric_cols(words: &Strings) -> [grid::Col<'_>; 4] {
    [
        grid::Col::fill(words.get("bench.col.measure"), 120.0),
        grid::Col::num(words.get("bench.compare.run_a"), 88.0),
        grid::Col::num(words.get("bench.compare.run_b"), 88.0),
        grid::Col::num(words.get("bench.col.change"), 112.0).drops(1),
    ]
}

fn delta_cols(words: &Strings) -> Vec<grid::Col<'_>> {
    vec![
        grid::Col::fill(words.get("bench.col.case"), 140.0),
        grid::Col::text(words.get("bench.compare.run_a"), 92.0),
        grid::Col::text(words.get("bench.compare.run_b"), 92.0),
        grid::Col::num(words.get("bench.col.cost_change"), 108.0).drops(1),
        grid::Col::num(words.get("bench.col.time_change"), 108.0).drops(2),
    ]
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.bench;
    if st.loading {
        return ui::loading_state(cx, "bench-compare-loading", cx.text("bench.loading_runs"));
    }
    if st.runs.len() < 2 {
        return ui::empty_state(
            cx,
            "bench-compare-empty",
            cx.text("bench.compare.empty.title"),
            Some(cx.text("bench.compare.empty.body")),
            None,
        );
    }
    let size = app.pane_size(cx, Pane::Bench);
    let (w, h) = app.body_box(cx, Pane::Bench);
    let tk = Tokens::of(cx.theme());
    let h = (h - 2.0 * (tk.control_h + space::SM)).max(0.0);
    let content = if st.compare.view == CompareView::Statistics {
        stats::view(app, cx, size, h)
    } else {
        cases_view(app, cx, size, (w, h))
    };
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(pickers(app, cx, w))
        .child(content)
}

fn cases_view(app: &App, cx: &Cx, size: Size, room: (f32, f32)) -> El<App> {
    let st = &app.bench;
    let (Some(cache), Some(a), Some(b)) = (
        st.compare.cache.as_ref(),
        st.compare.a.and_then(|i| st.run(i)),
        st.compare.b.and_then(|i| st.run(i)),
    ) else {
        return ui::empty_state(
            cx,
            "bench-compare-pick",
            cx.text("bench.compare.pick.title"),
            Some(cx.text("bench.compare.pick.body")),
            None,
        );
    };
    if size == Size::Compact {
        let t = cx.theme();
        let row_h = grid::Ink::of(t).row_h;
        let rows = cache.shown.len().clamp(1, 8);
        return col()
            .key("bench-compare-scroll-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "bench-compare-scroll", ui::Surface::Island)
            .child(
                col()
                    .w_full()
                    .child(col().w_full().h(row_h * 9.0).child(metrics_part(cx, a, b)))
                    .child(
                        col()
                            .w_full()
                            .h(row_h * (rows + 3) as f32)
                            .child(cases_part(app, cx, cache, room.0)),
                    )
                    .child(
                        col()
                            .w_full()
                            .h(360.0)
                            .child(diff_part(app, cx, cache, a, b)),
                    ),
            );
    }
    let outer = ui::split(
        BODY,
        cx.text("bench.resize_sides"),
        &st.splits.get(BODY),
        room,
    )
    .list_detail(grid::cols_w(&delta_cols(cx.strings())) - 120.0, 280.0);
    let left_w = outer.layout().first.0;
    // The measures get the height of their rows, the cases the rest.
    let row_h = grid::Ink::of(cx.theme()).row_h;
    let left = ui::split(
        LEFT,
        cx.text("bench.compare.resize_measures"),
        &st.splits.get(LEFT),
        (left_w, room.1),
    )
    .stack(true)
    .initial_px(row_h * 10.0)
    .build(
        cx,
        metrics_part(cx, a, b),
        cases_part(app, cx, cache, left_w),
        |s| s.bench.splits.at(LEFT),
    )
    .grow(1.0)
    .h(0.0);
    let right = diff_part(app, cx, cache, a, b);
    outer
        .build(cx, left, right, |s| s.bench.splits.at(BODY))
        .grow(1.0)
        .h(0.0)
}

fn metrics_part(cx: &Cx, a: &BenchRun, b: &BenchRun) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let cols = metric_cols(cx.strings());
    let table = grid::Table::new(&ink, &cols);
    let none = || cx.text("ui.none").to_string();
    let score = |r: &BenchRun| r.score().map_or_else(none, pct);
    let solved = |r: &BenchRun| {
        let (s, n) = r.solved_cases();
        cx.format("bench.of", &[("done", &s), ("all", &n)])
    };
    let per_solve = |r: &BenchRun| r.cost_per_solve().map_or_else(none, usd);
    let signed = |d: f64, f: fn(f64) -> String| {
        if d == 0.0 {
            cx.text("bench.compare.same").to_string()
        } else if d > 0.0 {
            format!("+{}", f(d))
        } else {
            format!("-{}", f(-d))
        }
    };
    let rows: Vec<(&str, String, String, String)> = vec![
        (
            cx.text("bench.fact.score"),
            score(a),
            score(b),
            match (a.score(), b.score()) {
                (Some(x), Some(y)) => signed(y - x, |v| {
                    let value = format!("{:.1}", v * 100.0);
                    crate::i18n::format("bench.compare.points", &[("value", &value)])
                }),
                _ => String::new(),
            },
        ),
        (
            cx.text("bench.compare.solved_cases"),
            solved(a),
            solved(b),
            signed(b.solved_cases().0 as f64 - a.solved_cases().0 as f64, |v| {
                format!("{v:.0}")
            }),
        ),
        (
            cx.text("bench.col.cost"),
            usd(a.cost_usd()),
            usd(b.cost_usd()),
            signed(b.cost_usd() - a.cost_usd(), usd),
        ),
        (
            cx.text("ui.time"),
            duration(a.wall_ms()),
            duration(b.wall_ms()),
            signed(b.wall_ms() as f64 - a.wall_ms() as f64, |v| {
                duration(v as u64)
            }),
        ),
        (
            cx.text("bench.field.tokens"),
            a.tokens().to_string(),
            b.tokens().to_string(),
            signed(b.tokens() as f64 - a.tokens() as f64, |v| format!("{v:.0}")),
        ),
        (
            cx.text("bench.compare.per_solve"),
            per_solve(a),
            per_solve(b),
            String::new(),
        ),
    ];
    let rows = rows
        .into_iter()
        .enumerate()
        .map(|(i, (name, x, y, d))| {
            table
                .row(
                    false,
                    [
                        Some(grid::words(&ink, name, ink.body)),
                        Some(grid::figure(&ink, x)),
                        Some(grid::figure(&ink, y)),
                        Some(grid::figure(&ink, d)),
                    ],
                )
                .key(format!("bench-compare-metric-{i}"))
        })
        .collect();
    // The note closes the measures, toned: these scores are not the published ones.
    let note = row()
        .w_full()
        .shrink(0.0)
        .pad_xy(Tokens::of(t).inset, space::SM)
        .child(ui::text::caption(t, cx.text("bench.not_comparable")).color(t.colors.warning));
    ui::part("bench-compare-metrics")
        .bar(table.strip(t, "bench-compare-metrics-strip"))
        .body([
            table.body(
                cx,
                "bench-compare-metrics-table",
                "bench-compare-metrics-scroll",
                rows,
                None,
            ),
            note,
        ])
        .build(t)
}

fn side_words(cx: &Cx, side: Option<workflow::CaseSide>) -> (String, Tone) {
    let said = |key: &str| (cx.text(key).to_string(), Tone::Neutral);
    let tally = |key: &str, passed: usize, ran: usize| {
        cx.format(key, &[("passed", &passed), ("ran", &ran)])
    };
    match side {
        None => said("bench.compare.not_in_run"),
        Some(s) if !s.scored => said("bench.result.view_only"),
        Some(s) if s.ran == 0 => said("bench.result.not_run"),
        Some(s) if s.solved => (tally("bench.result.solved", s.passed, s.ran), Tone::Success),
        Some(s) => (tally("bench.result.failed", s.passed, s.ran), Tone::Danger),
    }
}

fn cases_part(app: &App, cx: &Cx, cache: &Cache, width: f32) -> El<App> {
    let t = cx.theme();
    let part = ui::part("bench-compare-cases");
    if cache.shown.is_empty() {
        let (title, message) = if cache.cmp.rows.is_empty() {
            (
                "bench.compare.no_cases.title",
                "bench.compare.no_cases.body",
            )
        } else {
            (
                "bench.compare.no_flips.title",
                "bench.compare.no_flips.body",
            )
        };
        return part
            .title(cx.text("bench.tab.cases"))
            .body([ui::empty_state(
                cx,
                "bench-compare-cases-empty",
                cx.text(title),
                Some(cx.text(message)),
                None,
            )])
            .build(t);
    }
    let cells: Cells = Rc::new(|app, cx, ink, at| {
        let t = cx.theme();
        let cmp = &app.bench.compare;
        let Some(row) = cmp
            .cache
            .as_ref()
            .and_then(|c| c.shown.get(at).and_then(|&i| c.cmp.rows.get(i)))
        else {
            return Vec::new();
        };
        let (a, _) = side_words(cx, row.a);
        let (b, tone) = side_words(cx, row.b);
        let b_ink = if row.flipped() {
            tone_ink(t, tone)
        } else {
            ink.body
        };
        let cost = row.cost_delta();
        let ms = row.wall_delta_ms();
        vec![
            Some(grid::words(ink, row.title.clone(), ink.body)),
            Some(grid::words(ink, a, ink.body)),
            Some(grid::words(ink, b, b_ink)),
            Some(grid::figure(
                ink,
                if cost == 0.0 {
                    String::new()
                } else {
                    format!("{}{}", if cost > 0.0 { "+" } else { "-" }, usd(cost.abs()))
                },
            )),
            Some(grid::figure(
                ink,
                if ms == 0 {
                    String::new()
                } else {
                    format!(
                        "{}{}",
                        if ms > 0 { "+" } else { "-" },
                        duration(ms.unsigned_abs())
                    )
                },
            )),
        ]
    });
    let _ = app;
    let grid_w = width - 2.0 * Tokens::of(cx.theme()).inset;
    let strip = grid::Table::new(&grid::Ink::of(t), &delta_cols(cx.strings()))
        .fit(grid_w)
        .strip(t, "bench-compare-cases-strip");
    let words = cx.format(
        "bench.compare.flips",
        &[
            ("shown", &cache.shown.len()),
            ("all", &cache.cmp.rows.len()),
            ("flipped", &cache.cmp.flips()),
        ],
    );
    part.bar(strip)
        .body([
            vgrid_rows(
                cx,
                VGrid {
                    key: "bench-compare-cases-grid",
                    row_key: "bench-compare-case-",
                    label: cx.text("bench.compare.cases_label").to_string(),
                    cols: delta_cols,
                    width: grid_w,
                    count: cache.shown.len(),
                    chosen: app.bench.compare.chosen,
                    cells,
                    choose: choose_row,
                    under_strip: Some(ui::Surface::Island),
                    inset_end: false,
                },
            ),
            grid::note(cx, words),
        ])
        .build(t)
}

fn diff_part(app: &App, cx: &Cx, cache: &Cache, a: &BenchRun, b: &BenchRun) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let part = ui::part("bench-compare-diff").title(cx.text("bench.compare.conversation"));
    let Some(diff) = &cache.diff else {
        return part
            .title(cx.text("bench.tab.cases"))
            .body([ui::empty_state(
                cx,
                "bench-compare-diff-empty",
                cx.text("bench.compare.no_case.title"),
                Some(cx.text("bench.compare.no_case.body")),
                None,
            )])
            .build(t);
    };
    let side = |label: String| {
        row().w(0.0).grow(1.0).min_w(0.0).pad_start(tk.inset).child(
            ui::text::label(t, label)
                .color(t.colors.text_muted)
                .max_lines(1),
        )
    };
    let sides = row()
        .key("bench-compare-sides")
        .w_full()
        .shrink(0.0)
        .h(grid::Ink::of(t).row_h)
        .align(weft::Align::Center)
        .child(side(cx.format("bench.compare.side_a", &[("id", &a.id)])))
        .child(ui::vdivider(t))
        .child(side(cx.format("bench.compare.side_b", &[("id", &b.id)])));
    let _ = app;
    part.actions([ui::text::caption(t, diff.case.clone())])
        .well(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(sides)
                .child(comparer::line_rows(
                    &diff.rows,
                    &diff.marks,
                    cx,
                    "bench-compare",
                )),
        )
        .build(t)
}
