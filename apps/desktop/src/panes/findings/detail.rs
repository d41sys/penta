//! The chosen finding's detail: a part whose strip holds its title and Edit and Retest, and
//! whose body reads Description, Reproduction, Remediation and Notes between hairlines.
//! Evidence is its own part under it (`evidence::part`).

use agent::OwaspTop10;
use domain::{FindingLane, SlaPolicy, lookup_living_remediation};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, row, wrap_row};

use super::due_words;
use super::model::{
    SEVERITIES, extract_request_from_poc, owasp_class_of, severity_bucket, triage_label,
};
use super::{
    IssueRow, challenge_selected, edit, lane_label, lane_tone, now_ms, outcome_label,
    retest_selected, trace_selected, verdict_tone,
};
use crate::App;
use ui::{self, FadeScroll, Kind, Tokens, space, text as role};
use weft::col;

/// Whether Retest has something to replay for `issue`.
pub(super) fn can_retest(issue: &IssueRow) -> bool {
    issue
        .finding
        .poc_script
        .as_deref()
        .and_then(extract_request_from_poc)
        .is_some()
        || issue.finding.traffic_id.is_some()
}

/// A section of a detail: its title (and `trailing` controls) over its body, on
/// the inset.
pub(super) fn section(
    cx: &Cx,
    key: &str,
    title: &str,
    trailing: Vec<El<App>>,
    body: Vec<El<App>>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col().key(key).w_full().shrink(0.0).child(
        col()
            .w_full()
            .pad_xy(tk.inset, tk.block)
            .gap(space::SM)
            .child(
                row()
                    .w_full()
                    .min_h(tk.control_h)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(role::body_strong(t, title).min_w(0.0))
                    .child(weft::el().grow(1.0))
                    .children(trailing),
            )
            .children(body),
    )
}

/// The detail part of the chosen issue, or what to do to have one.
pub(super) fn part(app: &App, cx: &Cx, _width: f32) -> El<App> {
    let f = &app.findings;
    let t = cx.theme();
    let Some(issue) = f.selected_issue() else {
        return ui::part("findings-detail")
            .title("Detail")
            .body([ui::empty_state(
                cx,
                "findings-detail-empty",
                "Choose an issue",
                Some("Its description, evidence, reproduction steps, remediation and notes show here."),
                None,
            )])
            .build(t);
    };
    let finding = &issue.finding;
    let edit_btn = ui::button(cx, "findings-edit", "Edit", Kind::Quiet)
        .icon(Builtin::Pencil)
        .on_press(|app: &mut App, _| edit::edit_selected(app))
        .build(cx);
    let retest_btn = ui::button(
        cx,
        "findings-retest-btn",
        if f.retest_busy {
            "Retesting…"
        } else {
            "Retest"
        },
        Kind::Quiet,
    )
    .icon(Builtin::Refresh)
    .disabled(!can_retest(issue) || f.retest_busy)
    .on_press(|app: &mut App, _| retest_selected(app))
    .build(cx);
    let challenge_btn = ui::button(
        cx,
        "findings-challenge-btn",
        if f.challenge_busy {
            "Reviewing…"
        } else {
            "Challenge"
        },
        Kind::Quiet,
    )
    .icon(Builtin::Search)
    .disabled(f.challenge_busy)
    .on_press(|app: &mut App, _| challenge_selected(app))
    .build(cx);
    let strip = ui::part::title_strip(
        t,
        "findings-detail-strip",
        Some(&finding.title),
        None,
        None,
        [edit_btn, retest_btn, challenge_btn],
    );

    let description = section(
        cx,
        "findings-sec-description",
        "Description",
        Vec::new(),
        vec![if finding.summary.trim().is_empty() {
            role::body(t, "No description yet. Edit adds one.").color(t.colors.text_muted)
        } else {
            role::body(t, finding.summary.clone())
        }],
    );
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "findings-detail-scroll", ui::Surface::Island)
        .child(meta(cx, issue, &f.sla))
        .child(description)
        .child(reproduction(cx, issue))
        .child(root_cause_section(app, cx, issue))
        .child(review_section(cx, issue))
        .child(remediation(cx, issue))
        .child(notes(cx, issue, &f.sla));
    ui::part("findings-detail")
        .bar(strip)
        .body([scroll])
        .build(t)
}

/// What the finding is in a line: severity, lane, status, due, where, class and score.
pub(super) fn meta(cx: &Cx, issue: &IssueRow, sla: &SlaPolicy) -> El<App> {
    let t = cx.theme();
    let finding = &issue.finding;
    let host = issue.location_label();
    let now = now_ms();
    ui::strip(cx, "findings-detail-head").child(
        wrap_row()
            .key("findings-detail-meta")
            .w_full()
            .gap(space::SM)
            .align(Align::Center)
            .child(ui::tag(
                cx,
                SEVERITIES[severity_bucket(&finding.severity)],
                ui::tool::severity_tone(&finding.severity),
            ))
            .child(ui::tag(cx, lane_label(issue.lane), lane_tone(issue.lane)))
            .child(ui::tag(
                cx,
                triage_label(&issue.triage_state),
                Tone::Neutral,
            ))
            .children(due_words(issue, sla, now).map(|words| {
                role::label(t, words.clone())
                    .key("findings-detail-due")
                    .color(if issue.is_overdue(sla, now) {
                        t.colors.danger
                    } else {
                        t.colors.text_muted
                    })
                    .shrink(0.0)
            }))
            .child(role::data(t, host.clone()).tooltip(host).min_w(0.0))
            .children(
                (!finding.vuln_class.trim().is_empty())
                    .then(|| role::data_muted(t, finding.vuln_class.clone())),
            )
            .children(
                issue
                    .cvss_score
                    .map(|s| role::data_muted(t, format!("CVSS {s:.1}"))),
            ),
    )
}

/// The class of the OWASP Top 10 a finding falls in, in words.
pub(super) fn owasp_words(issue: &IssueRow) -> String {
    owasp_class_of(&issue.finding.vuln_class).map_or_else(
        || "Not in the OWASP Top 10 (no mapped CWE)".to_string(),
        |c: OwaspTop10| c.to_string(),
    )
}

/// What the independent reviewer concluded, newest first, with its reason.
fn review_section(cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let body = if issue.reviews.is_empty() {
        vec![
            role::body(
                t,
                "Not reviewed. Challenge has a second model with a fresh context try to refute the finding from its recorded evidence.",
            )
            .color(t.colors.text_muted),
        ]
    } else {
        issue
            .reviews
            .iter()
            .rev()
            .map(|r| {
                let tone = match r.verdict {
                    domain::RefuteVerdict::Confirm => Tone::Success,
                    domain::RefuteVerdict::Refute => Tone::Danger,
                    domain::RefuteVerdict::Unsure => Tone::Warning,
                };
                row()
                    .key(format!("findings-review-{}", r.id))
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Start)
                    .child(role::data_muted(t, ui::utc_stamp(r.ts_ms)).shrink(0.0))
                    .child(ui::tag(cx, r.verdict.as_str(), tone))
                    .child(
                        role::label(t, r.reason.clone())
                            .color(t.colors.text_body)
                            .min_w(0.0)
                            .grow(1.0),
                    )
                    .child(role::data_muted(t, r.reviewer_model.clone()).shrink(0.0))
            })
            .collect()
    };
    section(
        cx,
        "findings-sec-review",
        "Independent review",
        Vec::new(),
        body,
    )
}

/// The most a proof of concept's well is tall before it scrolls, px.
const POC_MAX_H: f32 = 160.0;

/// The proof of concept and what was replayed of it, under `title`: the PoC as a part of its
/// own (a strip with Copy PoC, the code on the well), then each retest's verdict.
pub(super) fn poc_section(cx: &Cx, key: &str, title: &str, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let poc = issue
        .finding
        .poc_script
        .as_deref()
        .filter(|s| !s.trim().is_empty());
    let mut sec = col().key(key).w_full().shrink(0.0);
    sec = match poc {
        Some(poc) => {
            // The well is as tall as the code up to POC_MAX_H, its words set in a MD all round.
            let line_h = tk.text.label.line + 2.0 * space::XXS;
            let words_h = poc.split('\n').count() as f32 * line_h + 2.0 * space::MD;
            let held = if tk.parts == ui::Parts::Surfaces {
                tk.gap + tk.inset
            } else {
                0.0
            };
            let h = tk.control_h + 2.0 * space::XS + held + words_h.min(POC_MAX_H);
            let part = ui::part(format!("{key}-poc"))
                .title(title)
                .actions(copy_poc(cx, issue))
                .well(
                    ui::code_view("findings-poc", poc.to_string(), ui::text_version(poc)).build(cx),
                )
                .build(t)
                .w_full()
                .shrink(0.0)
                .h(h);
            sec.child(part)
        }
        None => sec.child(section(
            cx,
            &format!("{key}-poc"),
            title,
            Vec::new(),
            vec![
                role::body(t, "No PoC recorded. Edit adds a curl command or script.")
                    .color(t.colors.text_muted),
            ],
        )),
    };
    let mut body: Vec<El<App>> = Vec::new();
    if issue.retests.is_empty() {
        body.push(
            role::body(
                t,
                "Not retested yet. Retest replays the PoC under the scope policy; a fixed verdict closes the finding.",
            )
            .color(t.colors.text_muted),
        );
    } else {
        body.push(role::label(t, "Retest history"));
        for rt in &issue.retests {
            // The replay's stored request and response, by content hash.
            let evidence = rt.evidence_blob_hash.as_deref().map_or_else(
                || "No evidence stored".to_string(),
                |h| format!("Evidence {}", h.chars().take(12).collect::<String>()),
            );
            let evidence_tip = rt
                .evidence_blob_hash
                .as_deref()
                .map_or_else(String::new, |h| format!("Evidence blob {h}"));
            body.push(
                row()
                    .key(format!("findings-retest-{}", rt.id))
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(role::data_muted(t, ui::utc_stamp(rt.timestamp_ms)).shrink(0.0))
                    .child(ui::tag(
                        cx,
                        outcome_label(&rt.verdict),
                        verdict_tone(&rt.verdict),
                    ))
                    .children(
                        rt.status_code
                            .map(|c| role::data(t, c.to_string()).shrink(0.0)),
                    )
                    .child(
                        role::label(t, rt.summary.clone())
                            .color(t.colors.text_body)
                            .tooltip(rt.summary.clone())
                            .min_w(0.0)
                            .grow(1.0),
                    )
                    .child(
                        role::data_muted(t, evidence)
                            .tooltip(evidence_tip)
                            .shrink(0.0),
                    ),
            );
        }
    }
    sec.child(
        col()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, tk.block)
            .gap(space::SM)
            .children(body),
    )
}

/// The PoC's Copy button, when there is a PoC.
fn copy_poc(cx: &Cx, issue: &IssueRow) -> Vec<El<App>> {
    issue
        .finding
        .poc_script
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|poc| {
            let copy = poc.to_string();
            ui::button(cx, "findings-copy-poc", "Copy PoC", Kind::Ghost)
                .icon(Builtin::Copy)
                .on_press(move |app: &mut App, act| {
                    act.copy(copy.clone());
                    // The user's own PoC, as written: nothing in it is redacted.
                    app.toast(Tone::Success, "Copied PoC (not redacted)");
                })
                .build(cx)
        })
        .into_iter()
        .collect()
}

fn reproduction(cx: &Cx, issue: &IssueRow) -> El<App> {
    poc_section(cx, "findings-sec-reproduction", "Reproduction", issue)
}

/// The root cause: the PoC followed to the code, each step a checked claim, with the action
/// that traces it.
fn root_cause_section(app: &App, cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let f = &app.findings;
    let trace_btn = ui::button(
        cx,
        "findings-trace-btn",
        if f.trace_busy {
            "Tracing…"
        } else {
            "Trace root cause"
        },
        Kind::Quiet,
    )
    .disabled(f.trace_busy)
    .on_press(|app: &mut App, _| trace_selected(app))
    .build(cx);
    let body = match f.traces.get(&issue.finding.id) {
        Some(trace) => {
            let mut lines: Vec<El<App>> = trace
                .lines
                .iter()
                .map(|l| role::body(t, l.clone()))
                .collect();
            if trace.dropped > 0 {
                lines.push(
                    role::body(
                        t,
                        format!(
                            "{} claim(s) left out: their citation did not hold when re-checked.",
                            trace.dropped
                        ),
                    )
                    .color(t.colors.text_muted),
                );
            }
            lines
        }
        None => vec![
            role::body(
                t,
                "Not traced yet. Trace root cause follows the PoC to the code that causes the bug; every step cites its evidence.",
            )
            .color(t.colors.text_muted),
        ],
    };
    section(
        cx,
        "findings-sec-root-cause",
        "Root cause",
        vec![trace_btn],
        body,
    )
}

fn remediation(cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let rem = lookup_living_remediation(&issue.finding.vuln_class);
    let mut body = vec![role::body(t, rem.remediation)];
    if !rem.verification_step.trim().is_empty() {
        body.push(
            role::body(t, format!("To verify: {}", rem.verification_step))
                .color(t.colors.text_muted),
        );
    }
    if !rem.standard_refs.is_empty() {
        let mut refs = wrap_row().w_full().gap(space::XS).align(Align::Center);
        for r in &rem.standard_refs {
            refs = refs.child(ui::tag(cx, r.to_string(), Tone::Neutral));
        }
        body.push(refs);
    }
    section(
        cx,
        "findings-sec-remediation",
        "Remediation",
        Vec::new(),
        body,
    )
}

fn notes(cx: &Cx, issue: &IssueRow, sla: &SlaPolicy) -> El<App> {
    let t = cx.theme();
    let note = if issue.verification_note.trim().is_empty() {
        role::body(t, "No verification note.").color(t.colors.text_muted)
    } else {
        role::body(t, issue.verification_note.clone())
    };
    let lifecycle = match (issue.due_ms(sla), issue.closed_at_ms) {
        (Some(due), _) => ui::form::fact(t, "Due", ui::utc_stamp(due)),
        (None, Some(closed)) => ui::form::fact(t, "Closed", ui::utc_stamp(closed)),
        (None, None) if issue.lane == FindingLane::Refuted => {
            ui::form::fact(t, "Due", "Not due: not exploitable".to_string())
        }
        (None, None) => ui::form::fact(t, "Closed", "No close time on record".to_string()),
    };
    section(
        cx,
        "findings-sec-notes",
        "Notes",
        Vec::new(),
        vec![
            note,
            ui::form::fact(t, "Lane", lane_label(issue.lane).to_string()),
            lifecycle,
            ui::form::fact(t, "PoE level", issue.poe_level.clone()),
            ui::form::fact(t, "Fingerprint", issue.fingerprint.clone()),
            ui::form::fact(
                t,
                "CVSS vector",
                issue
                    .cvss_vector
                    .clone()
                    .unwrap_or_else(|| "Not scored".to_string()),
            ),
            ui::form::fact(t, "Finding ID", issue.finding.id.clone()),
            ui::form::fact(t, "Updated", ui::utc_stamp(issue.updated_ms)),
        ],
    )
}
