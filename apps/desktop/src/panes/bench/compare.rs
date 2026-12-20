//! Compare: two runs by score, cost, time and each case, and the conversations of a chosen case
//! line by line. The statistics of two graded reports are the second view.

use std::rc::Rc;

use weft::kit::{MenuOption, Tone};
use weft::{Builtin, Cx, El, col, row};
use workflow::{BenchRun, CaseResult, RunComparison, compare_runs};

use super::vgrid::{Cells, VGrid, vgrid_rows};
use super::{duration, pct, stats, usd};
use crate::App;
use crate::panes::comparer::{self, LineMark, SideBySideRow};
use ui::tool::tone_ink;
use ui::{self, Item, Size, Tokens, grid, space};

const PICK_W: f32 = 260.0;
/// What a select's trigger spends on its padding and chevron.
const SELECT_PAD: f32 = 56.0;
const VIEWS: [&str; 2] = ["Cases", "Statistics"];
const BODY: &str = "bench-compare-body";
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
    view_open: bool,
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
            a.stop.label()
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

fn run_label(run: &BenchRun) -> String {
    let score = run.score().map_or("no score".to_string(), pct);
    format!("#{} {}, {score}", run.id, run.label())
}

pub(super) fn toolbar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.bench;
    let t = cx.theme();
    let tk = Tokens::of(t);
    let size = app.pane_size(cx, crate::panes::Pane::Bench);
    let views_w = if size == Size::Compact {
        ui::control_w(t, "Statistics", true)
    } else {
        VIEWS
            .iter()
            .map(|l| ui::text_w(tk.text.body.size, l) + 2.0 * space::MD + space::XXS)
            .sum::<f32>()
            + 2.0 * space::XXS
    };
    let flipped_w = ui::control_w(t, "Flipped only", false);
    let flipped_on = st.compare.flipped_only;
    let more_w = tk.control_h;
    let taken = views_w + more_w + 4.0 * tk.gap + 2.0 * tk.inset;
    let pick_w = ((pane_w
        - taken
        - if st.compare.view == CompareView::Cases {
            flipped_w
        } else {
            0.0
        })
        / 2.0)
        .clamp(120.0, PICK_W);
    let cmp = &st.compare;

    let size_l = tk.text.label.size;
    let options: Vec<String> = st
        .runs
        .iter()
        .map(|r| cut_to(size_l, run_label(r), pick_w - SELECT_PAD))
        .collect();
    let at = |id: Option<u64>| id.and_then(|i| st.runs.iter().position(|r| r.id == i));
    let a = ui::select("bench-compare-a", "Run A")
        .options(options.clone())
        .selected(at(cmp.a))
        .open(cmp.a_open)
        .on_open(|s: &mut App, open| s.bench.compare.a_open = open)
        .on_choose(|s, i| pick(s, true, i))
        .max_w(pick_w)
        .build(cx);
    let b = ui::select("bench-compare-b", "Run B")
        .options(options)
        .selected(at(cmp.b))
        .open(cmp.b_open)
        .on_open(|s: &mut App, open| s.bench.compare.b_open = open)
        .on_choose(|s, i| pick(s, false, i))
        .max_w(pick_w)
        .build(cx);
    let views = ui::segmented("bench-compare-view", "Compare view", VIEWS)
        .selected(Some(match cmp.view {
            CompareView::Cases => 0,
            CompareView::Statistics => 1,
        }))
        .on_select(|s: &mut App, _, i| {
            s.bench.compare.view = if i == 1 {
                CompareView::Statistics
            } else {
                CompareView::Cases
            };
            s.bench.compare.view_open = false;
        })
        .fold(
            app.pane_size(cx, crate::panes::Pane::Bench),
            cmp.view_open,
            |s, open| {
                s.bench.compare.view_open = open;
            },
        )
        .build(cx);
    let flipped = ui::chip_toggle(
        cx,
        "bench-compare-flipped",
        "Flipped only",
        cmp.flipped_only,
    )
    .on_change(|s: &mut App, _, on| set_flipped_only(s, on))
    .build(cx);
    let mut bar = ui::toolbar("bench-toolbar", pane_w)
        .start(Item::new(a, pick_w))
        .start(Item::new(b, pick_w))
        .end(Item::new(views, views_w));
    if cmp.view == CompareView::Cases {
        bar = bar.end(
            Item::new(flipped, flipped_w).fold(
                1,
                MenuOption::new("Flipped only")
                    .checked(cmp.flipped_only)
                    .on_press(move |s: &mut App, _| set_flipped_only(s, !flipped_on)),
            ),
        );
    } else {
        bar = bar.more(
            MenuOption::new("Bootstrap settings…")
                .icon(Builtin::Settings)
                .on_press(|s: &mut App, _| s.bench.stats.settings_open = true),
        );
    }
    bar.build(app, cx)
}

const METRICS: [grid::Col<'static>; 4] = [
    grid::Col::fill("Measure", 120.0),
    grid::Col::num("Run A", 88.0),
    grid::Col::num("Run B", 88.0),
    grid::Col::num("Change", 88.0).drops(1),
];

const DELTAS: [grid::Col<'static>; 5] = [
    grid::Col::fill("Case", 140.0),
    grid::Col::text("Run A", 92.0),
    grid::Col::text("Run B", 92.0),
    grid::Col::num("Cost change", 108.0).drops(1),
    grid::Col::num("Time change", 108.0).drops(2),
];

pub(super) fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.bench;
    let t = cx.theme();
    let message = if st.loading {
        Some(("bench-compare-loading", "Loading earlier runs…"))
    } else {
        None
    };
    if let Some((key, text)) = message {
        return ui::loading_state(cx, key, text);
    }
    if st.runs.len() < 2 {
        return ui::empty_state(
            cx,
            "bench-compare-empty",
            "Two runs are needed",
            Some("Finish a second run in Runs, then compare them here."),
            None,
        );
    }
    if st.compare.view == CompareView::Statistics {
        return stats::view(app, cx, size);
    }
    let (Some(cache), Some(a), Some(b)) = (
        st.compare.cache.as_ref(),
        st.compare.a.and_then(|i| st.run(i)),
        st.compare.b.and_then(|i| st.run(i)),
    ) else {
        return ui::empty_state(
            cx,
            "bench-compare-pick",
            "Pick two runs",
            Some("Choose Run A and Run B in the toolbar."),
            None,
        );
    };
    let outer = super::place(app, cx, BODY).list_detail(grid::cols_w(&DELTAS) - 120.0, 280.0);
    let metrics = metrics_part(cx, a, b);
    let cases = cases_part(app, cx, cache, outer.layout().first.0);
    let left = super::place(app, cx, "bench-compare-left")
        .over(0.4)
        .build(cx, metrics, cases, |s| {
            s.bench.splits.at("bench-compare-left")
        })
        .grow(1.0)
        .h(0.0);
    let right = diff_part(app, cx, cache, a, b);
    let _ = t;
    outer
        .build(cx, left, right, |s| s.bench.splits.at(BODY))
        .grow(1.0)
        .h(0.0)
}

fn metrics_part(cx: &Cx, a: &BenchRun, b: &BenchRun) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let table = grid::Table::new(&ink, &METRICS);
    let score = |r: &BenchRun| r.score().map_or("None".to_string(), pct);
    let solved = |r: &BenchRun| {
        let (s, n) = r.solved_cases();
        format!("{s} of {n}")
    };
    let per_solve = |r: &BenchRun| r.cost_per_solve().map_or("None".to_string(), usd);
    let signed = |d: f64, f: fn(f64) -> String| {
        if d == 0.0 {
            "Same".to_string()
        } else if d > 0.0 {
            format!("+{}", f(d))
        } else {
            format!("-{}", f(-d))
        }
    };
    let rows: Vec<(&str, String, String, String)> = vec![
        (
            "Score",
            score(a),
            score(b),
            match (a.score(), b.score()) {
                (Some(x), Some(y)) => signed(y - x, |v| format!("{:.1} points", v * 100.0)),
                _ => String::new(),
            },
        ),
        (
            "Solved cases",
            solved(a),
            solved(b),
            signed(b.solved_cases().0 as f64 - a.solved_cases().0 as f64, |v| {
                format!("{v:.0}")
            }),
        ),
        (
            "Cost",
            usd(a.cost_usd()),
            usd(b.cost_usd()),
            signed(b.cost_usd() - a.cost_usd(), usd),
        ),
        (
            "Time",
            duration(a.wall_ms()),
            duration(b.wall_ms()),
            signed(b.wall_ms() as f64 - a.wall_ms() as f64, |v| {
                duration(v as u64)
            }),
        ),
        (
            "Tokens",
            a.tokens().to_string(),
            b.tokens().to_string(),
            signed(b.tokens() as f64 - a.tokens() as f64, |v| format!("{v:.0}")),
        ),
        (
            "Cost per solved case",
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
    // The warning closes the measures, toned: these scores are not the published ones.
    let warning = row()
        .w_full()
        .shrink(0.0)
        .pad_xy(Tokens::of(t).inset, space::SM)
        .child(ui::tag(
            cx,
            "Not comparable to published scores",
            Tone::Warning,
        ));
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
            warning,
        ])
        .build(t)
}

fn side_words(side: Option<workflow::CaseSide>) -> (String, Tone) {
    match side {
        None => ("Not in run".to_string(), Tone::Neutral),
        Some(s) if !s.scored => ("View only".to_string(), Tone::Neutral),
        Some(s) if s.ran == 0 => ("Not run".to_string(), Tone::Neutral),
        Some(s) if s.solved => (format!("Solved {}/{}", s.passed, s.ran), Tone::Success),
        Some(s) => (format!("Failed {}/{}", s.passed, s.ran), Tone::Danger),
    }
}

fn cases_part(app: &App, cx: &Cx, cache: &Cache, width: f32) -> El<App> {
    let t = cx.theme();
    let part = ui::part("bench-compare-cases");
    if cache.shown.is_empty() {
        let (title, message) = if cache.cmp.rows.is_empty() {
            ("No cases", "Neither run has a case.")
        } else {
            (
                "No flipped cases",
                "Both runs solved the same cases. Turn off Flipped only to list them all.",
            )
        };
        return part
            .title("Cases")
            .body([ui::empty_state(
                cx,
                "bench-compare-cases-empty",
                title,
                Some(message),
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
        let (a, _) = side_words(row.a);
        let (b, tone) = side_words(row.b);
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
    let strip = grid::Table::new(&grid::Ink::of(t), &DELTAS)
        .fit(grid_w)
        .strip(t, "bench-compare-cases-strip");
    let words = format!(
        "{} of {}, {} flipped",
        cache.shown.len(),
        cache.cmp.rows.len(),
        cache.cmp.flips()
    );
    part.bar(strip)
        .body([
            vgrid_rows(
                cx,
                VGrid {
                    key: "bench-compare-cases-grid",
                    row_key: "bench-compare-case-",
                    label: "Cases in both runs",
                    cols: &DELTAS,
                    width: grid_w,
                    count: cache.shown.len(),
                    chosen: app.bench.compare.chosen,
                    cells,
                    choose: choose_row,
                    under_strip: Some(ui::Surface::Island),
                },
            ),
            grid::note(cx, words),
        ])
        .build(t)
}

fn diff_part(app: &App, cx: &Cx, cache: &Cache, a: &BenchRun, b: &BenchRun) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let part = ui::part("bench-compare-diff").title("Conversation");
    let Some(diff) = &cache.diff else {
        return part
            .title("Cases")
            .body([ui::empty_state(
                cx,
                "bench-compare-diff-empty",
                "No case chosen",
                Some("Choose a case to read what each run said and did."),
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
        .child(side(format!("Run A, #{}", a.id)))
        .child(ui::vdivider(t))
        .child(side(format!("Run B, #{}", b.id)));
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
