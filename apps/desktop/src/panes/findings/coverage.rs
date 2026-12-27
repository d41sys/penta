//! Coverage: what was tested and found clean, a grouped form to record it over the ledger.

use agent::CANONICAL_COVERAGE_OUTCOMES;
use weft::kit::Tone;
use weft::{Cx, El, col, row};

use super::model::validate_coverage_entry;
use super::{OpenMenu, issues_placeholder, outcome_label, reload};
use crate::App;
use ui::{self, Kind, Tokens, grid, space};

pub(super) fn add_coverage(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    // The same refusals `validate_coverage_entry` makes, said in the window's language.
    let missing = if app.findings.cov_surface.trim().is_empty() {
        Some("findings.coverage.need_surface")
    } else if app.findings.cov_reason.trim().is_empty() {
        Some("findings.coverage.need_note")
    } else {
        None
    };
    if let Some(key) = missing {
        app.toast(Tone::Warning, app.text(key));
        return;
    }
    let id = app.findings.next_id("cov");
    let entry = match validate_coverage_entry(
        id,
        app.findings.cov_surface.clone(),
        app.findings.cov_risk.clone(),
        &app.findings.cov_outcome,
        String::new(),
        app.findings.cov_reason.clone(),
    ) {
        Ok(rec) => rec,
        Err(err) => {
            app.toast(Tone::Warning, err);
            return;
        }
    };
    app.spawn(
        host.findings_upsert_coverage(entry),
        |app, _, result| match result {
            Ok(saved) => {
                app.findings.cov_surface.clear();
                app.findings.cov_reason.clear();
                app.toast(
                    Tone::Success,
                    app.format("findings.coverage.recorded", &[("surface", &saved.surface)]),
                );
                reload(app);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("findings.coverage.save_failed", &[("error", &e)]),
            ),
        },
    );
}

/// The columns of the ledger: the surface and the note take the room, the note and the risk
/// area leave a narrow table.
fn cols<'c>(cx: &'c Cx) -> [grid::Col<'c>; 5] {
    [
        grid::Col::text(cx.text("findings.coverage.outcome"), 120.0),
        grid::Col::fill(cx.text("findings.coverage.surface"), 140.0),
        grid::Col::text(cx.text("findings.coverage.risk_area"), 184.0).drops(2),
        grid::Col::fill(cx.text("ui.note"), 200.0).drops(1),
        grid::Col::num(cx.text("findings.field.updated"), 136.0),
    ]
}

fn coverage_tone(outcome: &str) -> Tone {
    match outcome.trim().to_ascii_lowercase().as_str() {
        "reported" => Tone::Danger,
        "needs_followup" => Tone::Warning,
        "no_issue_found" => Tone::Success,
        _ => Tone::Neutral,
    }
}

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    if let Some(stand_in) = issues_placeholder(app, cx) {
        return stand_in;
    }

    let surface = ui::field(
        cx,
        "findings-cov-surface",
        cx.text("findings.coverage.tested_surface"),
        f.cov_surface.clone(),
    )
    .placeholder(cx.text("findings.coverage.surface_hint"))
    .on_change(|app: &mut App, _, v| app.findings.cov_surface = v)
    .build(cx);
    let risk = ui::field(
        cx,
        "findings-cov-risk",
        cx.text("findings.coverage.risk_area"),
        f.cov_risk.clone(),
    )
    .placeholder(cx.text("findings.coverage.risk_hint"))
    .on_change(|app: &mut App, _, v| app.findings.cov_risk = v)
    .build(cx);
    let outcome_idx = CANONICAL_COVERAGE_OUTCOMES
        .iter()
        .position(|&o| o == f.cov_outcome.as_str())
        .unwrap_or(1);
    let outcome = ui::select("findings-cov-outcome", cx.text("findings.coverage.outcome"))
        .options(
            CANONICAL_COVERAGE_OUTCOMES
                .iter()
                .map(|o| outcome_label(cx, o)),
        )
        .selected(Some(outcome_idx))
        .open(f.open_menu == Some(OpenMenu::CovOutcome))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::CovOutcome);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&o) = CANONICAL_COVERAGE_OUTCOMES.get(i) {
                app.findings.cov_outcome = o.to_string();
            }
        })
        .build(cx);
    let reason = ui::field(
        cx,
        "findings-cov-reason",
        cx.text("ui.note"),
        f.cov_reason.clone(),
    )
    .placeholder(cx.text("findings.coverage.note_hint"))
    .on_change(|app: &mut App, _, v| app.findings.cov_reason = v)
    .on_submit(|app: &mut App, _| add_coverage(app))
    .build(cx);
    let record = ui::button(
        cx,
        "findings-cov-record",
        cx.text("findings.coverage.record"),
        Kind::Primary,
    )
    .disabled(f.cov_surface.trim().is_empty() || f.cov_reason.trim().is_empty())
    .on_press(|app: &mut App, _| add_coverage(app))
    .build(cx);

    let inner = (width.min(ui::form::COLUMN_W) - 2.0 * tk.inset - 2.0 * space::LG).max(0.0);
    let grid = ui::form::grid(
        cx,
        inner,
        vec![
            (
                ui::form::Width::Medium,
                ui::form::field(
                    cx,
                    "findings-cov-surface-field",
                    cx.text("findings.coverage.tested_surface"),
                    surface,
                ),
            ),
            (
                ui::form::Width::Medium,
                ui::form::field(
                    cx,
                    "findings-cov-risk-field",
                    cx.text("findings.coverage.risk_area"),
                    risk,
                ),
            ),
            (
                ui::form::Width::Medium,
                ui::form::field(
                    cx,
                    "findings-cov-outcome-field",
                    cx.text("findings.coverage.outcome"),
                    outcome,
                ),
            ),
            (
                ui::form::Width::Full,
                ui::form::field(cx, "findings-cov-reason-field", cx.text("ui.note"), reason),
            ),
        ],
    );
    let body = col()
        .w_full()
        .gap(tk.block)
        .child(grid)
        .child(row().w_full().child(weft::el().grow(1.0)).child(record));
    let form = ui::form::group(
        cx,
        "findings-cov-form",
        cx.text("findings.coverage.form_title"),
        Some(ui::info(
            cx,
            "findings-cov-help",
            cx.text("findings.coverage.help"),
        )),
        [body],
    );
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, tk.block)
                .child(ui::form::column("findings-cov-column", form)),
        )
        .child(ledger(app, cx, width).w_full().grow(1.0).h(0.0))
}

/// The ledger part: a row per recorded surface.
fn ledger(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let f = &app.findings;
    let bar = ui::part::title_strip(
        t,
        "findings-cov-strip",
        Some(cx.text("findings.coverage.ledger")),
        Some(&cx.plural(
            "findings.count.surfaces",
            f.coverage.len() as f64,
            &[("count", &f.coverage.len())],
        )),
        None,
        [],
    );
    let body = if f.coverage.is_empty() {
        ui::empty_state(
            cx,
            "findings-cov-empty",
            cx.text("findings.coverage.empty_title"),
            Some(cx.text("findings.coverage.empty_help")),
            None,
        )
    } else {
        let ink = grid::Ink::under_strip(t, ui::Surface::Island);
        let cols = cols(cx);
        let table = grid::Table::new(&ink, &cols).fit(width);
        let rows = f
            .coverage
            .iter()
            .map(|c| {
                // An imported row without a reason tells what the tool reported.
                let note = if c.reason.trim().is_empty() {
                    &c.evidence
                } else {
                    &c.reason
                };
                table
                    .row(
                        false,
                        [
                            Some(ui::tag(
                                cx,
                                outcome_label(cx, &c.outcome),
                                coverage_tone(&c.outcome),
                            )),
                            Some(
                                grid::data(&ink, c.surface.clone(), ink.body)
                                    .tooltip(c.surface.clone()),
                            ),
                            Some(grid::words(&ink, c.risk_area.clone(), ink.body)),
                            Some(grid::words(&ink, note.clone(), ink.body)),
                            Some(grid::figure(&ink, ui::utc_stamp(c.updated_at_ms))),
                        ],
                    )
                    .key(format!("findings-cov-row-{}", c.id))
            })
            .collect();
        table.list(cx, "findings-cov-table", "findings-cov-list", rows, None)
    };
    ui::part("findings-cov-ledger")
        .bar(bar)
        .body([body])
        .build(t)
}
