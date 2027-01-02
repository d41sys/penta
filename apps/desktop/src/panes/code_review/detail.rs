//! The chosen finding under the code: what it says, the rule's limits, its trace as steps to
//! walk, and the reviewer's decision (confirm, dismiss with a reason, link a Penta finding).
//! With nothing chosen, what the last scan covered and left out.

use domain::review::{RuleInfo, StepRole, TriageState, rule_info};
use weft::{Align, Cursor, Role, col, row};

use super::state::{Item, Status};
use super::viewer::{level_key, level_tone};
use super::*;

fn trace_cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; 3] {
    [
        grid::Col::num(cx.text("code.trace.step"), 56.0),
        grid::Col::text(cx.text("code.trace.role"), 72.0),
        grid::Col::fill(cx.text("code.trace.where"), 160.0),
    ]
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let r = &app.code_review.review;
    let (title, body) = match r.selected_item() {
        Some(item) => (title_of(&item.f.rule_id), finding(app, cx, item)),
        None => (cx.text("code.col.finding").to_string(), summary(app, cx)),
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
            cx.text("code.detail.none"),
            Some(cx.text("code.detail.none_body")),
            None,
        );
    };
    let files = cx.plural(
        "code.count.files",
        sum.scanned as f64,
        &[("count", &sum.scanned)],
    );
    let covered = match sum.changed_files {
        Some(changed) => cx.format(
            "code.scan.covered_range",
            &[
                ("files", &files),
                ("left", &sum.skipped_total),
                ("changed", &changed),
            ],
        ),
        None => cx.format(
            "code.scan.covered",
            &[("files", &files), ("left", &sum.skipped_total)],
        ),
    };
    let mut c = ui::strip(cx, "code-review-scan-summary").child(ui::text::body(t, covered));
    if sum.fixed > 0 {
        c = c.child(ui::text::caption(
            t,
            cx.format("code.scan.fixed", &[("count", &sum.fixed)]),
        ));
    }
    if sum.incomplete {
        c = c.child(ui::text::caption(t, cx.text("code.scan.incomplete")).max_lines(3));
    }
    if sum.names_head {
        c = c.child(ui::text::caption(t, cx.text("code.scan.as_now")).max_lines(3));
    }
    if let Some((count, tool)) = &sum.left_out {
        let note = cx.format("code.sarif.left_out", &[("count", count), ("tool", tool)]);
        c = c.child(ui::text::caption(t, note).max_lines(3));
    }
    if !sum.skipped.is_empty() {
        c = c.child(ui::text::label(t, cx.text("code.scan.left_out")));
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
                cx.format(
                    "code.scan.and_more",
                    &[("count", &(sum.skipped_total - sum.skipped.len()))],
                ),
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

    let mut tags = vec![ui::tag(
        cx,
        cx.text(level_key(f.level)),
        level_tone(f.level),
    )];
    match status {
        Status::Open => {}
        Status::Confirmed => {
            tags.push(ui::tag(cx, cx.text("code.status.confirmed"), Tone::Success))
        }
        Status::Dismissed => {
            tags.push(ui::tag(cx, cx.text("code.status.dismissed"), Tone::Neutral))
        }
        Status::Fixed => tags.push(ui::tag(cx, cx.text("code.status.fixed"), Tone::Neutral)),
    }
    tags.push(ui::tag(cx, cx.text(engine_key(f.engine)), Tone::Neutral));
    if let Some(cwe) = &f.cwe {
        tags.push(ui::tag(cx, cwe.clone(), Tone::Neutral));
    }
    if f.in_diff {
        tags.push(ui::tag(cx, cx.text("code.detail.in_diff"), Tone::Accent));
    }
    if let Some(s) = &f.suppression {
        tags.push(
            ui::tag(cx, cx.text("code.detail.suppressed"), Tone::Neutral).tooltip(cx.format(
                "code.detail.report_says",
                &[("why", &s.justification), ("status", &s.status)],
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
    if let Some(note) = decision_words(app, cx, &fp) {
        out = out.child(ui::text::caption(t, note).max_lines(4));
    }
    if let Some(info) = info {
        out = out.child(rule_note(cx, info));
    }
    if !f.trace.is_empty() {
        out = out.child(trace(app, cx, item));
    }
    out
}

/// The reviewer's decision in words: the reason and note of a dismissal, a linked finding.
fn decision_words(app: &App, cx: &Cx, fp: &str) -> Option<String> {
    let t = app.code_review.review.triage.get(fp)?;
    let mut parts = Vec::new();
    if t.state == TriageState::Dismissed {
        let reason = cx.text(t.reason.map_or("code.reason.none", dismiss_reason_key));
        parts.push(cx.format("code.detail.dismissed", &[("reason", &reason)]));
    }
    if !t.note.is_empty() {
        parts.push(t.note.clone());
    }
    if let Some(id) = &t.linked_finding_id {
        parts.push(cx.format("code.detail.linked", &[("id", &id)]));
    }
    (!parts.is_empty()).then(|| parts.join(". "))
}

fn rule_note(cx: &Cx, info: &RuleInfo) -> El<App> {
    let t = cx.theme();
    col()
        .key("code-review-rule-note")
        .w_full()
        .gap(space::XS)
        .child(ui::text::label(t, cx.text("code.detail.rule_scope")))
        .child(ui::text::caption(t, info.what).max_lines(6))
        .child(
            ui::text::caption(
                t,
                cx.format("code.detail.limits", &[("limits", &info.limits)]),
            )
            .max_lines(8),
        )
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
            ui::button(
                cx,
                "code-review-confirm",
                cx.text("code.detail.confirm"),
                Kind::Primary,
            )
            .icon(Builtin::Check)
            .disabled(fixed)
            .on_press(move |s: &mut App, _| scan::confirm(s, &f))
            .build(cx),
        );
    }
    if matches!(status, Status::Open | Status::Confirmed | Status::Fixed) {
        let f = fp.to_string();
        actions.push(
            ui::button(
                cx,
                "code-review-dismiss",
                cx.text("code.detail.dismiss"),
                Kind::Quiet,
            )
            .icon(Builtin::CircleX)
            .on_press(move |s: &mut App, _| scan::ask_dismiss(s, &f))
            .build(cx),
        );
    }
    if matches!(status, Status::Confirmed | Status::Dismissed) {
        let f = fp.to_string();
        actions.push(
            ui::button(
                cx,
                "code-review-reopen",
                cx.text("code.detail.reopen"),
                Kind::Ghost,
            )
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
            cx.text(if linked {
                "code.detail.made"
            } else {
                "code.detail.create"
            }),
            Kind::Ghost,
        )
        .icon(Builtin::Plus)
        .disabled(linked)
        .on_press(move |s: &mut App, _| scan::create_penta_finding(s, &f))
        .build(cx),
    );
    let f = fp.to_string();
    actions.push(
        ui::button(
            cx,
            "code-review-link",
            cx.text("code.detail.link"),
            Kind::Ghost,
        )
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
    let cols = trace_cols(cx);
    let rows = steps.iter().enumerate().map(|(n, s)| {
        let role = cx.text(match s.role {
            StepRole::Source => "code.trace.source",
            StepRole::Step => "code.trace.flows_to",
            StepRole::Sink => "code.trace.sink",
        });
        let place = format!("{}:{}  {}", ident(&s.file), s.line, s.message);
        grid::Table::new(&ink, &cols)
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
            .label(cx.format("code.trace.step_of", &[("n", &(n + 1)), ("role", &role)]))
            .tooltip(place)
            .cursor(Cursor::Pointer)
            .on_press_with(move |s: &mut App, act| scan::select_step(s, act, n))
    });
    let go = |key: &'static str, label: &str, glyph: Builtin, delta: isize| {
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
                        cx.format(
                            "code.trace.title",
                            &[(
                                "steps",
                                &cx.plural(
                                    "code.count.steps",
                                    steps.len() as f64,
                                    &[("count", &steps.len())],
                                ),
                            )],
                        ),
                    )
                    .grow(1.0),
                )
                .child(go(
                    "code-review-step-prev",
                    cx.text("code.trace.prev"),
                    Builtin::ChevronUp,
                    -1,
                ))
                .child(go(
                    "code-review-step-next",
                    cx.text("code.trace.next"),
                    Builtin::ChevronDown,
                    1,
                )),
        )
        .child(
            col()
                .w_full()
                .child(grid::Table::new(&ink, &cols).head())
                .children(rows),
        )
}
