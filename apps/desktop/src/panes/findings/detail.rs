//! The chosen finding's detail: a part whose strip holds its title and Edit and Retest, and
//! whose body reads one section after another: Description, Reproduction, Remediation, Evidence
//! (when no exchange is bound; else it is its own part under it, `evidence::part`), Notes and
//! Details.

use agent::OwaspTop10;
use domain::{FindingLane, SlaPolicy, lookup_living_remediation};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, row, wrap_row};

use super::due_words;
use super::model::{
    SEVERITIES, extract_request_from_poc, owasp_class_of, severity_bucket, triage_label,
    verdict_words,
};
use super::{
    IssueRow, edit, evidence, lane_label, lane_tone, now_ms, retest_selected, screenshots,
    verdict_tone,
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
pub(super) fn part(app: &App, cx: &Cx, width: f32) -> El<App> {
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
    let strip = ui::part::title_strip(
        t,
        "findings-detail-strip",
        Some(&finding.title),
        None,
        None,
        [edit_btn, retest_btn],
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
        .child(remediation(cx, issue))
        .children(evidence::empty(cx, issue, true))
        .child(screenshots::view(app, cx, issue, width))
        .child(notes(cx, issue))
        .child(details(cx, issue, &f.sla));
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
                let stamp = issue.due_ms(sla).map(ui::utc_stamp).unwrap_or_default();
                role::label(t, words.clone())
                    .key("findings-detail-due")
                    .tooltip(stamp)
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

/// The most a proof of concept's code is tall before it scrolls, px.
const POC_MAX_H: f32 = 160.0;

/// The proof of concept and what was replayed of it, as a section under `title`: Copy PoC on
/// its heading row, the code, then each retest's verdict.
pub(super) fn poc_section(cx: &Cx, key: &str, title: &str, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let poc = issue
        .finding
        .poc_script
        .as_deref()
        .filter(|s| !s.trim().is_empty());
    let mut body: Vec<El<App>> = Vec::new();
    body.push(match poc {
        Some(poc) => ui::code_view("findings-poc", poc.to_string(), ui::text_version(poc))
            .max_height(POC_MAX_H)
            .build(cx),
        None => role::body(t, "No PoC recorded. Edit adds a curl command or script.")
            .color(t.colors.text_muted),
    });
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
            let head = row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(role::data_muted(t, ui::utc_stamp(rt.timestamp_ms)).shrink(0.0))
                .child(ui::tag(
                    cx,
                    verdict_words(&rt.verdict).to_string(),
                    verdict_tone(&rt.verdict),
                ))
                .children(
                    rt.status_code
                        .map(|c| role::data(t, c.to_string()).shrink(0.0)),
                )
                .children(domain::given_by_words(&rt.given_by).map(|by| {
                    role::label(t, ui::text::capitalize(by))
                        .color(t.colors.text_muted)
                        .shrink(0.0)
                }))
                .child(
                    role::data_muted(t, evidence)
                        .tooltip(evidence_tip)
                        .min_w(0.0)
                        .grow(1.0),
                );
            // The reason and the next step, whole.
            body.push(
                col()
                    .key(format!("findings-retest-{}", rt.id))
                    .w_full()
                    .gap(space::XS)
                    .child(head)
                    .child(role::body(t, rt.summary.clone()).color(t.colors.text_body)),
            );
        }
    }
    section(cx, key, title, copy_poc(cx, issue), body)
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

fn notes(cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let note = if issue.verification_note.trim().is_empty() {
        role::body(t, "No verification note.").color(t.colors.text_muted)
    } else {
        role::body(t, issue.verification_note.clone())
    };
    section(cx, "findings-sec-notes", "Notes", Vec::new(), vec![note])
}

/// A labelled value of the details: plain words, or mono when `code` (an id, a hash, a vector).
fn fact(t: &weft::Theme, label: &str, value: String, code: bool) -> El<App> {
    if code {
        ui::form::fact(t, label, value)
    } else {
        row()
            .w_full()
            .gap(space::SM)
            .align(Align::Center)
            .child(role::label(t, label).w(112.0).shrink(0.0))
            .child(role::label(t, value).color(t.colors.text_body).min_w(0.0))
    }
}

/// What else is known of the finding: lane, when it closes or closed, PoE level, update time,
/// and its fingerprint, CVSS vector and id.
fn details(cx: &Cx, issue: &IssueRow, sla: &SlaPolicy) -> El<App> {
    let t = cx.theme();
    // A due date is in the summary line; here only what it does not say.
    let lifecycle = match (issue.due_ms(sla), issue.closed_at_ms) {
        (Some(_), _) => None,
        (None, Some(closed)) => Some(fact(t, "Closed", ui::utc_stamp(closed), false)),
        (None, None) if issue.lane == FindingLane::Refuted => Some(fact(
            t,
            "Due",
            "Not due: not exploitable".to_string(),
            false,
        )),
        (None, None) => Some(fact(
            t,
            "Closed",
            "No close time on record".to_string(),
            false,
        )),
    };
    section(
        cx,
        "findings-sec-details",
        "Details",
        Vec::new(),
        [fact(t, "Lane", lane_label(issue.lane).to_string(), false)]
            .into_iter()
            .chain(lifecycle)
            .chain(
                issue
                    .reopened_at_ms
                    .map(|at| fact(t, "Reopened", ui::utc_stamp(at), false)),
            )
            .chain([
                fact(t, "PoE level", issue.poe_level.clone(), false),
                fact(t, "Fingerprint", issue.fingerprint.clone(), true),
                fact(
                    t,
                    "CVSS vector",
                    issue
                        .cvss_vector
                        .clone()
                        .unwrap_or_else(|| "Not scored".to_string()),
                    true,
                ),
                fact(t, "Finding ID", issue.finding.id.clone(), true),
                fact(t, "Updated", ui::utc_stamp(issue.updated_ms), false),
            ])
            .collect(),
    )
}
