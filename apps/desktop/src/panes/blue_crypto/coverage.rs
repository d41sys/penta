//! Coverage: the ATT&CK techniques this workspace's findings and detection rules name, each
//! detected, only logged or a blind spot, and for a blind spot the Sigma rule to start from.
//!
//! What a rule showed is recorded each time the Detection tab runs it, and a person can set
//! their own verdict on a technique; both are kept in the workspace store
//! (`workflow::detection_coverage`). The rows are made off the UI thread when the tab is
//! opened and after each change.

use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;

use weft::kit::{MenuOption, Tone};
use weft::{Act, Builtin, Cursor, Cx, El, col};
use workflow::{
    Basis, DetectionCoverage, DetectionOutcome, RuleResult, TechniqueCoverage, attack_id,
    sigma_stub,
};

use super::table::{Grid, grid};
use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use ui::grid::{Col, Ink, Table};
use ui::{self, FadeScroll, Held, Kind, form, grid as cells, space};

/// The tallest the Sigma rule is before it scrolls in its own block.
const STUB_MAX_H: f32 = 320.0;

/// The most countermeasures a row holds; D3FEND may list more then.
const SHOWN_COUNTERMEASURES: usize = 3;

/// The outcomes as a person chooses among them, the best first.
const OUTCOMES: [DetectionOutcome; 3] = [
    DetectionOutcome::Detected,
    DetectionOutcome::Logged,
    DetectionOutcome::BlindSpot,
];

type Change = Box<dyn FnOnce(&mut DetectionCoverage) + Send>;

/// A change to what the workspace keeps, if there is one, after which the rows are made; `said`
/// is told once it is stored.
#[derive(Default)]
struct Job {
    change: Option<Change>,
    said: Option<String>,
}

#[derive(Default)]
pub(super) struct State {
    rows: Option<Rc<Held<Vec<TechniqueCoverage>>>>,
    /// Places in `rows` the filter lets through.
    shown: Vec<usize>,
    blind_only: bool,
    chosen: Option<String>,
    /// The chosen blind spot's Sigma rule.
    stub: Option<Arc<str>>,
    /// What is still to do, oldest first. One runs at a time, so that an older change never
    /// lands on a newer one.
    waiting: VecDeque<Job>,
    pub(super) busy: bool,
    error: Option<String>,
    split: ui::SplitState,
    /// The Add dialog: the technique id as typed, and the verdict on it.
    adding: Option<(String, DetectionOutcome)>,
}

impl State {
    fn rows(&self) -> &[TechniqueCoverage] {
        self.rows.as_ref().map_or(&[], |r| r.as_slice())
    }

    pub(super) fn chosen(&self) -> Option<&TechniqueCoverage> {
        let id = self.chosen.as_deref()?;
        self.rows().iter().find(|r| r.id == id)
    }

    fn blind_spots(&self) -> impl Iterator<Item = &TechniqueCoverage> {
        self.rows()
            .iter()
            .filter(|r| r.outcome == DetectionOutcome::BlindSpot)
    }

    /// Lists the rows the filter lets through, keeping the choice while it is among them.
    fn relist(&mut self) {
        let shown: Vec<usize> = self
            .rows()
            .iter()
            .enumerate()
            .filter(|(_, r)| !self.blind_only || r.outcome == DetectionOutcome::BlindSpot)
            .map(|(i, _)| i)
            .collect();
        let kept = shown
            .iter()
            .any(|&i| Some(self.rows()[i].id.as_str()) == self.chosen.as_deref());
        if !kept {
            self.chosen = shown.first().map(|&i| self.rows()[i].id.clone());
        }
        self.shown = shown;
        self.stub = self
            .chosen()
            .filter(|r| r.outcome == DetectionOutcome::BlindSpot)
            .and_then(|r| sigma_stub(r).ok())
            .map(Arc::from);
    }
}

// ---- The job ------------------------------------------------------------------------------

/// Makes the rows again.
pub(super) fn refresh(app: &mut App) {
    queue(app, Job::default());
}

/// Changes what the workspace keeps, and tells `said` once it is stored.
pub(super) fn change(
    app: &mut App,
    said: Option<String>,
    change: impl FnOnce(&mut DetectionCoverage) + Send + 'static,
) {
    queue(
        app,
        Job {
            change: Some(Box::new(change)),
            said,
        },
    );
}

/// Forgets what the rule showed: it was renamed, or is no longer used.
fn forget(app: &mut App, rule: String) {
    let said = app.format("blue_crypto.cov.forgotten", &[("rule", &rule)]);
    change(app, Some(said), move |c| c.forget(&rule));
}

/// Sets or takes back the person's verdict on `id`, and says so once it is stored.
fn judge(app: &mut App, id: String, outcome: Option<DetectionOutcome>) {
    let said = match outcome {
        Some(o) => app.format(
            "blue_crypto.cov.marked",
            &[("id", &id), ("outcome", &app.text(outcome_key(o)))],
        ),
        None => app.format("blue_crypto.cov.by_rules_again", &[("id", &id)]),
    };
    app.blue_crypto.coverage.chosen = Some(id.clone());
    change(app, Some(said), move |c| c.judge(&id, outcome));
}

fn queue(app: &mut App, job: Job) {
    let st = &mut app.blue_crypto.coverage;
    st.waiting.push_back(job);
    if !st.busy {
        next(app);
    }
}

/// Starts the oldest job, off the UI thread.
fn next(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let st = &mut app.blue_crypto.coverage;
    let Some(Job { change, said }) = st.waiting.pop_front() else {
        return;
    };
    st.busy = true;
    st.error = None;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let coverage = match change {
                    Some(change) => DetectionCoverage::update(&host.store, now_ms(), change)?,
                    None => DetectionCoverage::load(&host.store)?,
                };
                let findings = host.store.list_findings().map_err(|e| e.to_string())?;
                Ok(coverage.techniques(&findings))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, result: Result<Vec<TechniqueCoverage>, String>| {
            match (&result, said) {
                (Ok(_), Some(said)) => app.toast(Tone::Success, said),
                (Err(e), _) => app.toast(
                    Tone::Danger,
                    app.format("blue_crypto.cov.failed", &[("error", e)]),
                ),
                (Ok(_), None) => {}
            }
            let st = &mut app.blue_crypto.coverage;
            st.busy = false;
            match result {
                Ok(rows) => {
                    st.rows = Some(Held::new(rows));
                    st.relist();
                }
                Err(e) => st.error = Some(e),
            }
            next(app);
        },
    );
}

// ---- Sigma rules --------------------------------------------------------------------------

fn copy_stub(app: &mut App, act: &mut Act) {
    if let Some(stub) = &app.blue_crypto.coverage.stub {
        act.copy(stub.to_string());
        app.toast(Tone::Success, app.text("blue_crypto.cov.copied"));
    }
}

fn save_stub(app: &mut App) {
    let st = &app.blue_crypto.coverage;
    if let (Some(id), Some(stub)) = (&st.chosen, &st.stub) {
        let name = format!("sigma-{id}-{}.yml", now_ms());
        save(app, name, stub.to_string());
    }
}

/// Saves one file with a rule for each blind spot.
fn save_all(app: &mut App) {
    let rules: Result<Vec<String>, String> = app
        .blue_crypto
        .coverage
        .blind_spots()
        .map(sigma_stub)
        .collect();
    match rules {
        Ok(rules) => save(
            app,
            format!("sigma-blind-spots-{}.yml", now_ms()),
            rules.join("---\n"),
        ),
        Err(e) => app.toast(
            Tone::Danger,
            app.format("blue_crypto.save_failed", &[("error", &e)]),
        ),
    }
}

fn save(app: &mut App, name: String, text: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(
        host.findings_save_report(name, text),
        |app, _, result| match result {
            Ok(path) => app.toast(
                Tone::Success,
                app.format("blue_crypto.cov.saved", &[("path", &path)]),
            ),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("blue_crypto.save_failed", &[("error", &e)]),
            ),
        },
    );
}

// ---- Words --------------------------------------------------------------------------------

fn outcome_key(outcome: DetectionOutcome) -> &'static str {
    match outcome {
        DetectionOutcome::Detected => "blue_crypto.cov.detected",
        DetectionOutcome::Logged => "blue_crypto.cov.logged",
        DetectionOutcome::BlindSpot => "blue_crypto.cov.blind_spot",
    }
}

fn outcome_tag(cx: &Cx, outcome: DetectionOutcome) -> El<App> {
    let tone = match outcome {
        DetectionOutcome::Detected => Tone::Success,
        DetectionOutcome::Logged => Tone::Warning,
        DetectionOutcome::BlindSpot => Tone::Danger,
    };
    ui::tag(cx, cx.text(outcome_key(outcome)), tone)
}

fn name_of(cx: &Cx, row: &TechniqueCoverage) -> String {
    row.name
        .unwrap_or_else(|| cx.text("blue_crypto.cov.unknown_name"))
        .to_string()
}

/// What decided the outcome, short: the rule, the person, or nothing.
fn decided_by(cx: &Cx, basis: &Basis) -> String {
    match basis {
        Basis::Own => cx.text("blue_crypto.cov.you").to_string(),
        Basis::Rule { rule, .. } => rule.clone(),
        Basis::NoRule => cx.text("blue_crypto.cov.no_rule").to_string(),
    }
}

/// Why the technique has its outcome, as a sentence.
fn why(cx: &Cx, row: &TechniqueCoverage) -> String {
    match &row.basis {
        Basis::Own => cx.text("blue_crypto.cov.why_own").to_string(),
        Basis::Rule { at_ms, result, .. } => cx.format(
            match result {
                RuleResult::Caught => "blue_crypto.cov.why_caught",
                RuleResult::Traffic => "blue_crypto.cov.why_traffic",
                RuleResult::NoHarmlessCase => "blue_crypto.cov.why_no_harmless_case",
                RuleResult::Missed => "blue_crypto.cov.why_missed",
                RuleResult::FalseAlarm => "blue_crypto.cov.why_false_alarm",
                RuleResult::CaseNotRun => "blue_crypto.cov.why_case_not_run",
                RuleResult::Nothing => "blue_crypto.cov.why_nothing",
            },
            &[("at", &ui::utc_stamp(*at_ms))],
        ),
        Basis::NoRule => cx.text("blue_crypto.cov.why_no_rule").to_string(),
    }
}

// ---- View ---------------------------------------------------------------------------------

fn cols<'a>(cx: &'a Cx) -> [Col<'a>; 5] {
    // As wide as its longest word: the tags are shown whole.
    let outcome = OUTCOMES
        .map(|o| ui::control_w(cx.theme(), cx.text(outcome_key(o)), false))
        .into_iter()
        .fold(92.0, f32::max);
    [
        Col::text(cx.text("blue_crypto.cov.technique"), 104.0),
        Col::fill(cx.text("blue_crypto.cov.name"), 140.0),
        Col::text(cx.text("blue_crypto.cov.outcome"), outcome),
        Col::fill(cx.text("blue_crypto.cov.decided_by"), 120.0).drops(1),
        Col::fill("D3FEND", 140.0).drops(2),
    ]
}

fn choose_at(app: &mut App, at: usize) {
    let st = &mut app.blue_crypto.coverage;
    if let Some(&place) = st.shown.get(at) {
        st.chosen = Some(st.rows()[place].id.clone());
        st.relist();
    }
}

fn row_of(app: &App, cx: &Cx, width: f32, at: usize) -> El<App> {
    let st = &app.blue_crypto.coverage;
    let Some(row) = st.shown.get(at).and_then(|&i| st.rows().get(i)) else {
        return col();
    };
    let ink = Ink::of(cx.theme());
    let d3fend = match row.d3fend.as_slice() {
        [] => cx.text("blue_crypto.cov.none").to_string(),
        some => some.iter().map(|d| d.1).collect::<Vec<_>>().join(", "),
    };
    Table::new(&ink, &cols(cx))
        .inset_end()
        .fit(width)
        .row(
            st.chosen.as_deref() == Some(row.id.as_str()),
            [
                Some(cells::mono(&ink, row.id.clone(), ink.strong)),
                Some(cells::words(&ink, name_of(cx, row), ink.body)),
                Some(outcome_tag(cx, row.outcome)),
                Some(cells::words(&ink, decided_by(cx, &row.basis), ink.body)),
                Some(cells::words(&ink, d3fend, ink.muted)),
            ],
        )
        .key(format!("blue-crypto-cov-row-{at}"))
        .label(format!(
            "{} {}, {}",
            row.id,
            name_of(cx, row),
            cx.text(outcome_key(row.outcome))
        ))
        .cursor(Cursor::Pointer)
        .on_press(move |app: &mut App| choose_at(app, at))
}

fn table_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let st = &app.blue_crypto.coverage;
    let count = st.shown.len();
    let part = ui::part("blue-crypto-cov-table");
    if count == 0 {
        return part
            .body([ui::empty_state(
                cx,
                "blue-crypto-cov-none",
                cx.text("blue_crypto.cov.no_blind_spots"),
                Some(cx.text("blue_crypto.cov.no_blind_spots_help")),
                None,
            )])
            .build(cx.theme());
    }
    let chosen = st
        .shown
        .iter()
        .position(|&i| Some(st.rows()[i].id.as_str()) == st.chosen.as_deref());
    let body = grid(
        cx,
        Grid {
            key: "blue-crypto-cov-grid",
            row_key: "blue-crypto-cov-row-",
            label: cx.text("blue_crypto.cov.techniques"),
            on: ui::Surface::Island,
            count,
            columns: cols(cx).len(),
            head: None,
            row: Rc::new(move |a, c, r| row_of(a, c, width, r)),
            chosen,
            choose: Some(choose_at),
        },
    );
    part.bar(
        Table::new(&Ink::of(cx.theme()), &cols(cx))
            .inset_end()
            .fit(width)
            .strip(cx.theme(), "blue-crypto-cov-columns"),
    )
    .body([body])
    .build(cx.theme())
}

/// The chosen technique: the person's verdict, why it stands as it does, what counters it, and
/// for a blind spot the rule to start from.
fn detail_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.blue_crypto.coverage;
    let part = ui::part("blue-crypto-cov-detail");
    let Some(row) = st.chosen() else {
        return part
            .title(cx.text("blue_crypto.detail"))
            .body([ui::empty_state(
                cx,
                "blue-crypto-cov-detail-empty",
                cx.text("blue_crypto.cov.choose_row"),
                None,
                None,
            )])
            .build(t);
    };
    let actions = if st.stub.is_some() {
        vec![
            ui::button(
                cx,
                "blue-crypto-cov-copy",
                cx.text("blue_crypto.cov.copy_rule"),
                Kind::Quiet,
            )
            .on_press(copy_stub)
            .build(cx),
            ui::button(
                cx,
                "blue-crypto-cov-save",
                cx.text("blue_crypto.cov.save_rule"),
                Kind::Quiet,
            )
            .on_press(|app: &mut App, _| save_stub(app))
            .build(cx),
        ]
    } else {
        Vec::new()
    };

    let own = (row.basis == Basis::Own).then_some(row.outcome);
    let labels = std::iter::once(cx.text("blue_crypto.cov.by_rules"))
        .chain(OUTCOMES.map(|o| cx.text(outcome_key(o))));
    let id = row.id.clone();
    let verdict = ui::segmented(
        "blue-crypto-cov-verdict",
        cx.text("blue_crypto.cov.verdict"),
        labels,
    )
    .selected(Some(own.map_or(0, |own| {
        1 + OUTCOMES.iter().position(|o| *o == own).unwrap_or(0)
    })))
    .on_select(move |app: &mut App, _, i| {
        let outcome = i.checked_sub(1).and_then(|i| OUTCOMES.get(i)).copied();
        judge(app, id.clone(), outcome);
    })
    .build(cx);

    let fact = |label: &str, value: String| form::fact(t, cx.text(label), value);
    let mut facts = col().w_full().gap(space::SM);
    if let Basis::Rule { rule, .. } = &row.basis {
        facts = facts.child(fact("blue_crypto.cov.rule", rule.clone()));
    }
    if let Some(finding) = &row.finding {
        facts = facts.child(fact(
            "blue_crypto.cov.seen_in",
            cx.plural(
                "blue_crypto.cov.findings",
                row.findings as f64,
                &[("count", &row.findings), ("title", finding)],
            ),
        ));
    }
    if row.d3fend.is_empty() {
        facts = facts.child(form::fact(
            t,
            "D3FEND",
            cx.text("blue_crypto.cov.no_countermeasure").to_string(),
        ));
    }
    for (id, name) in &row.d3fend {
        facts = facts.child(form::fact(t, id, (*name).to_string()));
    }
    if row.d3fend.len() == SHOWN_COUNTERMEASURES {
        facts = facts.child(
            ui::text::body(t, cx.text("blue_crypto.cov.some_countermeasures"))
                .key("blue-crypto-cov-d3fend-some")
                .w_full(),
        );
    }
    let mut content = ui::strip(cx, "blue-crypto-cov-facts")
        .gap(space::MD)
        .child(verdict)
        .child(
            ui::text::body(t, why(cx, row))
                .key("blue-crypto-cov-why")
                .w_full(),
        )
        .child(facts);
    if let Basis::Rule { rule, .. } = &row.basis {
        let rule = rule.clone();
        content = content.child(
            weft::row().w_full().child(
                ui::button(
                    cx,
                    "blue-crypto-cov-forget",
                    cx.text("blue_crypto.cov.forget"),
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| forget(app, rule.clone()))
                .build(cx)
                .tooltip(cx.text("blue_crypto.cov.forget_help")),
            ),
        );
    }
    if let Some(stub) = &st.stub {
        content = content.child(
            ui::code_view(
                "blue-crypto-cov-stub",
                Arc::clone(stub),
                ui::text_version(stub),
            )
            .max_height(STUB_MAX_H)
            .build(cx),
        );
    }
    let title = format!("{} {}", row.id, name_of(cx, row));
    part.bar(ui::part::title_strip(
        t,
        "blue-crypto-cov-detail-strip",
        Some(&title),
        None,
        None,
        actions,
    ))
    .body([col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "blue-crypto-cov-detail-scroll", ui::Surface::Island)
        .child(content)])
    .build(t)
}

/// Which techniques to list, Add, and the file of a rule for each blind spot.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.blue_crypto.coverage;
    if st.rows().is_empty() {
        return tools;
    }
    let labels = [cx.text("ui.all"), cx.text("blue_crypto.cov.blind_spots")];
    let width = labels
        .iter()
        .map(|l| ui::control_w(cx.theme(), l, false))
        .sum::<f32>()
        + space::SM;
    let show = ui::segmented(
        "blue-crypto-cov-show",
        cx.text("blue_crypto.cov.which"),
        labels,
    )
    .selected(Some(usize::from(st.blind_only)))
    .on_select(|app: &mut App, _, i| {
        let st = &mut app.blue_crypto.coverage;
        st.blind_only = i == 1;
        st.relist();
    })
    .chrome()
    .build(cx);
    let of = |o| st.rows().iter().filter(|r| r.outcome == o).count();
    tools
        .count(cx.format(
            "blue_crypto.cov.summary",
            &[
                ("detected", &of(DetectionOutcome::Detected)),
                ("logged", &of(DetectionOutcome::Logged)),
                ("blind", &of(DetectionOutcome::BlindSpot)),
            ],
        ))
        .control(show, width)
        .tool(
            "blue-crypto-cov-add",
            cx.text("blue_crypto.cov.add"),
            Builtin::Plus,
            false,
            |app: &mut App, _| open_add(app),
        )
        .more(MenuOption::new(cx.text("ui.refresh")).on_press(|app: &mut App, _| refresh(app)))
        .primary(
            "blue-crypto-cov-save-all",
            cx.text("blue_crypto.cov.save_all"),
            Some(Builtin::Save),
            st.blind_spots().next().is_none(),
            |app, _| save_all(app),
        )
}

fn open_add(app: &mut App) {
    app.blue_crypto.coverage.adding = Some((String::new(), DetectionOutcome::Detected));
}

fn add(app: &mut App) {
    let adding = app.blue_crypto.coverage.adding.take();
    if let Some((id, outcome)) = adding.and_then(|(text, o)| Some((attack_id(&text)?, o))) {
        app.blue_crypto.coverage.blind_only = false;
        judge(app, id, Some(outcome));
    }
}

fn add_dialog(cx: &Cx, text: &str, outcome: DetectionOutcome) -> Vec<El<App>> {
    let (technique, verdict) = (
        cx.text("blue_crypto.cov.technique"),
        cx.text("blue_crypto.cov.verdict"),
    );
    let known = attack_id(text).is_some();
    let mut dialog =
        ui::dialog("blue-crypto-cov-dialog", cx.text("blue_crypto.cov.add")).field(form::field(
            cx,
            "blue-crypto-cov-id-field",
            technique,
            ui::field(cx, "blue-crypto-cov-id", technique, text)
                .placeholder("T1059.004")
                .on_change(|app: &mut App, _, text| {
                    if let Some(adding) = &mut app.blue_crypto.coverage.adding {
                        adding.0 = text;
                    }
                })
                .build(cx),
        ));
    if !known && !text.trim().is_empty() {
        dialog = dialog.field(form::error(
            cx.theme(),
            "blue-crypto-cov-id-error",
            cx.text("blue_crypto.cov.bad_id"),
        ));
    }
    dialog
        .field(form::field(
            cx,
            "blue-crypto-cov-new-field",
            verdict,
            ui::segmented(
                "blue-crypto-cov-new",
                verdict,
                OUTCOMES.map(|o| cx.text(outcome_key(o))),
            )
            .selected(OUTCOMES.iter().position(|o| *o == outcome))
            .on_select(|app: &mut App, _, i| {
                if let (Some(adding), Some(&o)) =
                    (&mut app.blue_crypto.coverage.adding, OUTCOMES.get(i))
                {
                    adding.1 = o;
                }
            })
            .build(cx),
        ))
        .focus("blue-crypto-cov-id:input")
        .on_dismiss(|app: &mut App, _| app.blue_crypto.coverage.adding = None)
        .primary(cx.text("ui.add"), |app: &mut App, _| add(app))
        .primary_enabled(known)
        .build(cx)
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.blue_crypto.coverage;
    let mut out = col().key("blue-crypto-cov-root").w_full().h_full();
    if let Some(e) = &st.error {
        out = out.child(ui::error_line(
            cx,
            "blue-crypto-cov-error",
            e.clone(),
            |app: &mut App, _| refresh(app),
        ));
    }
    let body = if !st.rows().is_empty() {
        let span = app.body_box(cx, Pane::BlueCrypto);
        let split = ui::split(
            "blue-crypto-cov-split",
            cx.text("blue_crypto.cov.resize"),
            &st.split,
            span,
        )
        .over(0.5);
        let width = split.layout().first.0;
        split.build(cx, table_part(app, cx, width), detail_part(app, cx), |s| {
            &mut s.blue_crypto.coverage.split
        })
    } else if st.busy {
        ui::loading_state(
            cx,
            "blue-crypto-cov-loading",
            cx.text("blue_crypto.cov.loading"),
        )
    } else {
        ui::empty_state(
            cx,
            "blue-crypto-cov-empty",
            cx.text("blue_crypto.cov.empty"),
            Some(cx.text("blue_crypto.cov.empty_help")),
            Some(
                ui::button(
                    cx,
                    "blue-crypto-cov-add-first",
                    cx.text("blue_crypto.cov.add"),
                    Kind::Primary,
                )
                .on_press(|app: &mut App, _| open_add(app))
                .build(cx),
            ),
        )
    };
    out.child(body.w_full().grow(1.0).h(0.0)).children(
        st.adding
            .as_ref()
            .map(|(text, outcome)| add_dialog(cx, text, *outcome))
            .unwrap_or_default(),
    )
}
