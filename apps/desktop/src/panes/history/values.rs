//! Values: what a rule finds over every exchange the filter shows, each distinct value with
//! its count and exchanges. Choosing one shows those exchanges; the table copies and exports.

use std::rc::Rc;
use std::sync::Arc;

use domain::store::{
    CompiledRule, MAX_DISTINCT, MAX_MATCHES, TrafficSort, VALUE_BODY_LIMIT, VALUE_CHARS,
    ValueCount, ValueTally,
};
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cursor, Cx, El, col, list, row};

use super::own::{Draft, rule_fields};
use super::{Log, Picked, reload};
use crate::App;
use crate::host::now_ms;
use ui::{self, Kind, Tokens, space};

/// The most exchanges one collection reads: the newest the filter shows.
pub const MAX_ROWS: usize = 50_000;
/// Exchanges read between two reports of progress.
const CHUNK: usize = 250;
const DIALOG_W: f32 = 560.0;
/// The list of values, at most.
const LIST_H: f32 = 240.0;

/// The dialog: its rule, and what the last collection found.
#[derive(Default)]
pub struct State {
    pub open: bool,
    draft: Draft,
    error: Option<String>,
    run: Option<Run>,
    generation: u64,
}

struct Run {
    /// Exchanges to read, and how many were.
    total: usize,
    done: usize,
    running: bool,
    /// The filter shows more than [`MAX_ROWS`].
    rows_cut: bool,
    /// Exchanges the filter could not judge.
    unjudged: u64,
    tally: Box<ValueTally>,
    /// The values, once the run ends.
    entries: Rc<[ValueCount]>,
}

pub fn open(app: &mut App, log: Log) {
    log.of_mut(app).values.open = true;
}

/// Opens the dialog on an own column's rule and reads it.
pub fn open_on(app: &mut App, log: Log, draft: Draft) {
    let h = log.of_mut(app);
    h.panel = super::Panel::None;
    h.values.draft = draft;
    h.values.open = true;
    collect(app, log);
}

fn close(app: &mut App, log: Log) {
    stop(app, log);
    log.of_mut(app).values.open = false;
}

fn draft(h: &mut super::State) -> Option<&mut Draft> {
    Some(&mut h.values.draft)
}

pub fn collect(app: &mut App, log: Log) {
    let Some(host) = app.host.clone() else { return };
    let h = log.of_mut(app);
    let rule = match CompiledRule::new(h.values.draft.rule()) {
        Ok(rule) => rule,
        Err(e) => {
            h.values.error = Some(e);
            return;
        }
    };
    h.values.error = None;
    h.values.generation += 1;
    let generation = h.values.generation;
    h.values.run = Some(Run {
        total: 0,
        done: 0,
        running: true,
        rows_cut: false,
        unjudged: 0,
        tally: Box::default(),
        entries: Rc::from([]),
    });
    let filter = h.query();
    let ids = host.with_scope(
        filter.expression.clone(),
        h.filter.in_scope_only,
        move |store, scope| store.matching_traffic_ids(&filter, TrafficSort::default(), scope),
    );
    app.spawn(ids, move |app, _, result| {
        if log.of(app).values.generation != generation {
            return;
        }
        match result {
            Ok((mut ids, unjudged)) => {
                let Some(run) = log.of_mut(app).values.run.as_mut() else {
                    return;
                };
                run.rows_cut = ids.len() > MAX_ROWS;
                ids.truncate(MAX_ROWS);
                run.total = ids.len();
                run.unjudged = unjudged;
                step(app, log, Arc::new((rule, ids)), generation);
            }
            Err(e) => {
                let values = &mut log.of_mut(app).values;
                values.run = None;
                values.error = Some(e);
            }
        }
    });
}

/// Reads the next exchanges, then asks for the ones after until all are read or Stop.
fn step(app: &mut App, log: Log, job: Arc<(CompiledRule, Vec<i64>)>, generation: u64) {
    let Some(host) = app.host.clone() else { return };
    let Some(run) = log.of_mut(app).values.run.as_mut() else {
        return;
    };
    let from = run.done;
    let to = (from + CHUNK).min(job.1.len());
    if from >= to {
        finish(app, log);
        return;
    }
    let read = host.exchange_values(job.1[from..to].to_vec(), vec![job.0.clone()]);
    app.spawn(read, move |app, _, result| {
        if log.of(app).values.generation != generation {
            return;
        }
        match result {
            Ok(found) => {
                if let Some(run) = log.of_mut(app).values.run.as_mut() {
                    for (id, found) in &found {
                        if let Some(found) = found.first() {
                            run.tally.add(*id, found);
                        }
                    }
                    run.done = to;
                }
                step(app, log, job, generation);
            }
            Err(e) => {
                log.of_mut(app).values.error = Some(e);
                finish(app, log);
            }
        }
    });
}

fn finish(app: &mut App, log: Log) {
    if let Some(run) = log.of_mut(app).values.run.as_mut() {
        run.running = false;
        run.entries = run.tally.sorted().into();
    }
}

/// Ends a running collection; what it found so far stays.
pub fn stop(app: &mut App, log: Log) {
    let values = &mut log.of_mut(app).values;
    if values.run.as_ref().is_some_and(|r| r.running) {
        values.generation += 1;
        finish(app, log);
    }
}

/// Shows only the exchanges value `at` was found in.
fn pick(app: &mut App, log: Log, at: usize) {
    let h = log.of_mut(app);
    let Some(entry) = h.values.run.as_ref().and_then(|r| r.entries.get(at)) else {
        return;
    };
    let mut ids = entry.ids.clone();
    ids.sort_unstable();
    h.picked = Some(Picked {
        value: entry.value.clone(),
        ids,
    });
    h.values.open = false;
    reload(app, log);
}

/// The values as tab-separated lines with their counts.
fn copy(app: &mut App, act: &mut Act, log: Log) {
    let Some(run) = &log.of(app).values.run else {
        return;
    };
    let mut out = String::new();
    for e in run.entries.iter() {
        let value: String = e
            .value
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        out.push_str(&format!("{value}\t{}\n", e.count));
    }
    let n = run.entries.len();
    act.copy(out);
    app.toast(
        Tone::Neutral,
        app.plural("history.values.copied", n as f64, &[("count", &n)]),
    );
}

/// The values as `exports/values-<ms>.csv` in the workspace, redacted as every export is.
fn export(app: &mut App, log: Log) {
    let Some(host) = app.host.clone() else { return };
    let Some(run) = &log.of(app).values.run else {
        return;
    };
    let csv = ValueTally::csv(&run.entries);
    app.spawn(
        host.save_export(format!("values-{}.csv", now_ms()), csv),
        |app, _, result| match result {
            Ok(path) => app.toast(
                Tone::Neutral,
                app.format("history.values.exported", &[("path", &path)]),
            ),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("history.values.export_failed", &[("error", &e)]),
            ),
        },
    );
}

/// What the run read, and each limit it reached.
fn report(cx: &Cx, run: &Run) -> Vec<String> {
    let mut lines = Vec::new();
    let count = |key: &str, n: u64| cx.plural(key, n as f64, &[("count", &n)]);
    lines.push(if run.running {
        cx.format(
            "history.values.progress",
            &[("done", &run.done), ("total", &run.total)],
        )
    } else {
        let t = &run.tally;
        let mut words = count("history.values.read", t.rows);
        if run.done < run.total {
            words = cx.format(
                "history.values.stopped",
                &[("done", &run.done), ("total", &run.total)],
            );
        }
        words
    });
    let t = &run.tally;
    if run.rows_cut {
        lines.push(cx.format("history.values.rows_cut", &[("count", &MAX_ROWS)]));
    }
    if run.unjudged > 0 {
        lines.push(count("history.values.unjudged", run.unjudged));
    }
    if t.values_cut {
        lines.push(cx.format("history.values.values_cut", &[("count", &MAX_DISTINCT)]));
    }
    if t.matches_cut > 0 {
        lines.push(cx.format(
            "history.values.matches_cut",
            &[("count", &t.matches_cut), ("limit", &MAX_MATCHES)],
        ));
    }
    if t.bodies_cut > 0 {
        lines.push(cx.format(
            "history.values.bodies_cut",
            &[
                ("count", &t.bodies_cut),
                ("size", &(VALUE_BODY_LIMIT >> 20)),
            ],
        ));
    }
    if t.unread > 0 {
        lines.push(count("history.values.unread", t.unread));
    }
    if run
        .entries
        .iter()
        .any(|e| e.value.chars().count() >= VALUE_CHARS)
    {
        lines.push(cx.format("history.values.long", &[("count", &VALUE_CHARS)]));
    }
    lines
}

/// The values, one to a line; a press shows their exchanges.
fn table(cx: &Cx, log: Log, entries: &Rc<[ValueCount]>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let row_h = tk.control_h;
    let count = entries.len();
    let key = log.key("values-list");
    let row_key = key.clone();
    let rows = Rc::clone(entries);
    list(
        &key,
        count,
        move |i| format!("{row_key}:{i}"),
        move |_: &App, cx: &Cx, i| {
            let t = cx.theme();
            let tk = Tokens::of(t);
            let Some(entry) = rows.get(i) else {
                return weft::el();
            };
            let value: String = entry
                .value
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            row()
                .label(value.clone())
                .role(weft::Role::Button)
                .focusable()
                .w_full()
                .h(tk.control_h)
                .pad_xy(tk.gap, 0.0)
                .gap(tk.gap)
                .align(Align::Center)
                .radius(tk.radius.control)
                .hover_fill(ui::color::hover(t))
                .cursor(Cursor::Pointer)
                .on_press_with(move |s: &mut App, _| pick(s, log, i))
                .child(
                    ui::text::data(t, value.clone())
                        .max_lines(1)
                        .tooltip(value)
                        .w(0.0)
                        .grow(1.0),
                )
                .child(
                    ui::text::data(t, entry.count.to_string())
                        .tabular_nums()
                        .color(t.colors.text_muted),
                )
        },
    )
    .label(cx.text("history.values.title"))
    .estimate(move |_| row_h)
    .w_full()
    .h((count as f32 * row_h).min(LIST_H))
    .scroll()
}

pub fn dialog(app: &App, cx: &Cx, log: Log) -> Vec<El<App>> {
    let values = &log.of(app).values;
    if !values.open {
        return Vec::new();
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut dialog = ui::dialog(log.key("values"), cx.text("history.values.title")).width(DIALOG_W);
    for field in rule_fields(app, cx, log, &log.key("values"), &values.draft, draft) {
        dialog = dialog.field(field);
    }
    let running = values.run.as_ref().is_some_and(|r| r.running);
    let found = values.run.as_ref().is_some_and(|r| !r.entries.is_empty());
    let act = if running {
        ui::button(cx, &log.key("values-stop"), cx.text("ui.stop"), Kind::Quiet)
            .on_press(move |s: &mut App, _| stop(s, log))
    } else {
        ui::button(
            cx,
            &log.key("values-run"),
            cx.text("history.values.collect"),
            Kind::Primary,
        )
        .disabled(values.draft.name.trim().is_empty())
        .on_press(move |s: &mut App, _| collect(s, log))
    };
    let mut actions = weft::wrap_row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(act.build(cx));
    if found {
        actions = actions
            .child(weft::el().grow(1.0))
            .child(
                ui::button(cx, &log.key("values-copy"), cx.text("ui.copy"), Kind::Ghost)
                    .icon(Builtin::Copy)
                    .on_press(move |s: &mut App, a| copy(s, a, log))
                    .build(cx),
            )
            .child(
                ui::button(
                    cx,
                    &log.key("values-csv"),
                    cx.text("history.values.export"),
                    Kind::Ghost,
                )
                .icon(Builtin::Download)
                .on_press(move |s: &mut App, _| export(s, log))
                .build(cx),
            );
    }
    dialog = dialog.field(actions);
    if let Some(e) = &values.error {
        dialog = dialog.field(
            ui::text::caption(t, e.clone())
                .key(log.key("values-error"))
                .color(t.colors.danger)
                .max_lines(6)
                .w_full(),
        );
    }
    if let Some(run) = &values.run {
        dialog = dialog.field(
            col()
                .key(log.key("values-report"))
                .w_full()
                .gap(space::XXS)
                .children(
                    report(cx, run)
                        .into_iter()
                        .map(|line| ui::text::caption(t, line).max_lines(3).w_full()),
                ),
        );
        if !run.entries.is_empty() {
            dialog = dialog.field(table(cx, log, &run.entries));
        } else if !run.running {
            dialog = dialog.field(ui::text::body(t, cx.text("history.values.none")));
        }
    }
    dialog
        .close_only(cx.text("ui.close"))
        .on_dismiss(move |s: &mut App, _| close(s, log))
        .build(cx)
}
