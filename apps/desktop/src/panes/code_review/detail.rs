//! The chosen finding under the code: what it says, the rule's limits, its trace as steps to
//! walk, and the reviewer's decision (confirm, dismiss with a reason, link a Penta finding).
//! With nothing chosen, what the last scan covered and left out.

use domain::review::{DismissReason, RuleInfo, StepRole, TriageState, rule_info};
use weft::{Align, Cursor, Role, col, row};

use super::state::{Item, Status};
use super::viewer::{level_tone, level_word};
use super::*;

const TRACE_COLS: [grid::Col<'static>; 3] = [
    grid::Col::num("Step", 48.0),
    grid::Col::text("Role", 72.0),
    grid::Col::fill("Where", 160.0),
];

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let r = &app.code_review.review;
    let (title, body) = match r.selected_item() {
        Some(item) => (title_of(&item.f.rule_id), finding(app, cx, item)),
        None => ("Finding".to_string(), summary(app, cx)),
    };
    ui::region(
        cx,
        "code-review-detail-pane",
        &title,
        Vec::new(),
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "code-review-detail-scroll", ui::Surface::Island)
            .child(body),
    )
}

fn title_of(rule_id: &str) -> String {
    rule_info(rule_id).map_or_else(|| ident(rule_id), |r| r.title.to_string())
}

/// What the last scan covered, and what it left out and why.
fn summary(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let r = &app.code_review.review;
    let Some(sum) = &r.summary else {
        return ui::empty_state(
            cx,
            "code-review-detail-none",
            "No finding chosen",
            Some(
                "Choose a finding in the list or under a line of code. Its steps, the rule's limits and your decision show here.",
            ),
            None,
        );
    };
    let mut c = ui::strip(cx, "code-review-scan-summary").child(ui::text::body(
        t,
        format!(
            "{} scanned, {} left out{}.",
            ui::count_label(sum.scanned, "file", "files"),
            sum.skipped_total,
            sum.changed_files
                .map(|n| format!(" ({} changed in the range)", n))
                .unwrap_or_default()
        ),
    ));
    if sum.fixed > 0 {
        c = c.child(ui::text::caption(
            t,
            format!("{} no longer reported: shown as Fixed.", sum.fixed),
        ));
    }
    if sum.truncated {
        c = c.child(ui::text::caption(
            t,
            "The folder has more files than are listed; the rest were not scanned.",
        ));
    }
    for note in &sum.notes {
        c = c.child(ui::text::caption(t, note.clone()).max_lines(3));
    }
    if !sum.skipped.is_empty() {
        c = c.child(ui::text::label(t, "Left out"));
        for s in &sum.skipped {
            let line = format!("{}: {}", ident(&s.file), s.reason);
            c = c.child(
                ui::text::caption(t, line.clone())
                    .tooltip(line)
                    .max_lines(1),
            );
        }
        if sum.skipped_total > sum.skipped.len() {
            c = c.child(ui::text::caption(
                t,
                format!("and {} more", sum.skipped_total - sum.skipped.len()),
            ));
        }
    }
    c
}

fn finding(app: &App, cx: &Cx, item: &Item) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.code_review.review;
    let f = &item.f;
    let status = r.status_of(item);
    let fp = f.fingerprint.clone();
    let info = rule_info(&f.rule_id);

    let mut tags = vec![ui::tag(cx, level_word(f.level), level_tone(f.level))];
    match status {
        Status::Open => {}
        Status::Confirmed => tags.push(ui::tag(cx, "Confirmed", Tone::Success)),
        Status::Dismissed => tags.push(ui::tag(cx, "Dismissed", Tone::Neutral)),
        Status::Fixed => tags.push(ui::tag(cx, "Fixed", Tone::Neutral)),
    }
    tags.push(ui::tag(cx, f.engine.label(), Tone::Neutral));
    if let Some(cwe) = &f.cwe {
        tags.push(ui::tag(cx, cwe.clone(), Tone::Neutral));
    }
    if f.in_diff {
        tags.push(ui::tag(cx, "In the diff", Tone::Accent));
    }
    if let Some(s) = &f.suppression {
        tags.push(
            ui::tag(cx, "Suppressed in the imported report", Tone::Neutral).tooltip(format!(
                "The report says: {} ({}). This does not dismiss it here.",
                s.justification, s.status
            )),
        );
    }
    let place = format!("{}:{}:{}", ident(&f.file), f.line, f.col);
    let head = ui::strip_head(
        cx,
        vec![
            row().gap(tk.gap).children(tags),
            ui::text::data(t, place.clone())
                .min_w(0.0)
                .shrink(1.0)
                .tooltip(place),
        ],
        Vec::new(),
    );

    let decide = decision_row(app, cx, &fp, status);
    let mut out = ui::strip(cx, "code-review-finding-detail")
        .child(head)
        .child(ui::text::body(t, f.message.replace('`', "")))
        .child(decide);
    if let Some(note) = decision_words(app, &fp) {
        out = out.child(ui::text::caption(t, note).max_lines(4));
    }
    if let Some(info) = info {
        out = out.child(rule_note(t, info));
    }
    if !f.trace.is_empty() {
        out = out.child(trace(app, cx, item));
    }
    out
}

/// The reviewer's decision in words: the reason and note of a dismissal, a linked finding.
fn decision_words(app: &App, fp: &str) -> Option<String> {
    let t = app.code_review.review.triage.get(fp)?;
    let mut parts = Vec::new();
    if t.state == TriageState::Dismissed {
        parts.push(format!(
            "Dismissed: {}",
            t.reason.map_or("no reason", DismissReason::label)
        ));
    }
    if !t.note.is_empty() {
        parts.push(t.note.clone());
    }
    if let Some(id) = &t.linked_finding_id {
        parts.push(format!("Linked to Penta finding {id}"));
    }
    (!parts.is_empty()).then(|| parts.join(". "))
}

fn rule_note(t: &weft::Theme, info: &RuleInfo) -> El<App> {
    col()
        .key("code-review-rule-note")
        .w_full()
        .gap(space::XS)
        .child(ui::text::label(t, "What the rule does and does not see"))
        .child(ui::text::caption(t, info.what).max_lines(6))
        .child(ui::text::caption(t, format!("Limits: {}", info.limits)).max_lines(8))
}

/// Confirm, Dismiss, Create finding and Link, or Reopen once decided.
fn decision_row(app: &App, cx: &Cx, fp: &str, status: Status) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let r = &app.code_review.review;
    let mut actions: Vec<El<App>> = Vec::new();
    let fixed = status == Status::Fixed;
    if matches!(status, Status::Open | Status::Dismissed | Status::Fixed) {
        let f = fp.to_string();
        actions.push(
            ui::button(cx, "code-review-confirm", "Confirm", Kind::Primary)
                .icon(Builtin::Check)
                .disabled(fixed)
                .on_press(move |s: &mut App, _| scan::confirm(s, &f))
                .build(cx),
        );
    }
    if matches!(status, Status::Open | Status::Confirmed | Status::Fixed) {
        let f = fp.to_string();
        actions.push(
            ui::button(cx, "code-review-dismiss", "Dismiss…", Kind::Quiet)
                .icon(Builtin::CircleX)
                .on_press(move |s: &mut App, _| scan::ask_dismiss(s, &f))
                .build(cx),
        );
    }
    if matches!(status, Status::Confirmed | Status::Dismissed) {
        let f = fp.to_string();
        actions.push(
            ui::button(cx, "code-review-reopen", "Reopen", Kind::Ghost)
                .icon(Builtin::RotateCcw)
                .on_press(move |s: &mut App, _| scan::reopen(s, &f))
                .build(cx),
        );
    }
    let linked = r.linked(fp).is_some();
    let f = fp.to_string();
    actions.push(
        ui::button(
            cx,
            "code-review-make-finding",
            if linked {
                "Penta finding made"
            } else {
                "Create finding"
            },
            Kind::Ghost,
        )
        .icon(Builtin::Plus)
        .disabled(linked)
        .on_press(move |s: &mut App, _| scan::create_penta_finding(s, &f))
        .build(cx),
    );
    let f = fp.to_string();
    actions.push(
        ui::button(cx, "code-review-link", "Link…", Kind::Ghost)
            .icon(Builtin::Link)
            .on_press(move |s: &mut App, _| scan::ask_link(s, &f))
            .build(cx),
    );
    weft::wrap_row()
        .key("code-review-decision")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .children(actions)
}

/// The trace: a row per step that moves the viewer to it.
fn trace(app: &App, cx: &Cx, item: &Item) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let r = &app.code_review.review;
    let steps = &item.f.trace;
    let rows = steps.iter().enumerate().map(|(n, s)| {
        let role = match s.role {
            StepRole::Source => "Source",
            StepRole::Step => "Flows to",
            StepRole::Sink => "Sink",
        };
        let place = format!("{}:{}  {}", ident(&s.file), s.line, s.message);
        grid::Table::new(&ink, &TRACE_COLS)
            .row(
                r.step == Some(n),
                vec![
                    Some(grid::figure(&ink, (n + 1).to_string())),
                    Some(grid::words(&ink, role, ink.muted)),
                    Some(grid::mono(&ink, place.clone(), ink.body)),
                ],
            )
            .key(format!("code-review-step-{n}"))
            .role(Role::Row)
            .label(format!("Step {}: {role}", n + 1))
            .tooltip(place)
            .cursor(Cursor::Pointer)
            .on_press_with(move |s: &mut App, act| scan::select_step(s, act, n))
    });
    let go = |key: &'static str, label: &'static str, glyph: Builtin, delta: isize| {
        let (n, cur) = (steps.len(), r.step);
        let target = match (cur, delta) {
            (None, d) if d > 0 => Some(0),
            (None, _) => Some(n - 1),
            (Some(c), d) => c.checked_add_signed(d).filter(|x| *x < n),
        };
        ui::icon_button(cx, key, label, glyph)
            .disabled(target.is_none())
            .on_press(move |s: &mut App, act| {
                if let Some(x) = target {
                    scan::select_step(s, act, x);
                }
            })
            .build(cx)
    };
    col()
        .key("code-review-trace")
        .w_full()
        .gap(space::XS)
        .child(
            row()
                .w_full()
                .align(Align::Center)
                .gap(space::XS)
                .child(
                    ui::text::label(
                        t,
                        format!("Trace, {}", ui::count_label(steps.len(), "step", "steps")),
                    )
                    .grow(1.0),
                )
                .child(go(
                    "code-review-step-prev",
                    "Previous step",
                    Builtin::ChevronUp,
                    -1,
                ))
                .child(go(
                    "code-review-step-next",
                    "Next step",
                    Builtin::ChevronDown,
                    1,
                )),
        )
        .child(
            col()
                .w_full()
                .child(grid::Table::new(&ink, &TRACE_COLS).head())
                .children(rows),
        )
}
