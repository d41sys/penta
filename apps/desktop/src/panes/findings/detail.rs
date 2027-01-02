//! The chosen finding's detail: one column that reads top to bottom (title and severity, where,
//! description, evidence, steps to reproduce, fix, retests, screenshots, notes, details) over
//! the bar of its actions.

use agent::OwaspTop10;
use domain::{FindingLane, SlaPolicy, lookup_living_remediation};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, row, wrap_row};

use super::due_words;
use super::issues::move_items;
use super::model::{extract_request_from_poc, owasp_class_of};
use super::verdict;
use super::words::{lane_key, severity_key, triage_key};
use super::{
    IssueRow, OpenMenu, delete_issues, edit, evidence, lane_tone, now_ms, retest_selected,
    screenshots, verdict_label, verdict_tone,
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

/// How tall the request and response stand in the detail's reading column.
const EVIDENCE_H: f32 = 360.0;

/// The detail of the chosen finding, `width` wide: it reads top to bottom (what and where,
/// evidence, steps, fix, retest), with its actions in the bar under it.
pub(super) fn part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let f = &app.findings;
    let t = cx.theme();
    let Some(issue) = f.selected_issue() else {
        return ui::empty_state(
            cx,
            "findings-detail-empty",
            cx.text("findings.detail.empty_title"),
            Some(cx.text("findings.detail.empty_help")),
            None,
        );
    };
    let finding = &issue.finding;
    let description = section(
        cx,
        "findings-sec-description",
        cx.text("findings.field.description"),
        Vec::new(),
        vec![if finding.summary.trim().is_empty() {
            role::body(t, cx.text("findings.detail.no_description")).color(t.colors.text_muted)
        } else {
            role::body(t, finding.summary.clone())
        }],
    );
    let bound = evidence::part(app, cx, width, issue, true).map(|part| {
        col()
            .w_full()
            .h(EVIDENCE_H)
            .shrink(0.0)
            .child(part.w_full().grow(1.0).h(0.0))
    });
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "findings-detail-scroll", ui::Surface::Island)
        .child(meta(cx, issue, &f.sla))
        .children(verdict::new_result(
            app,
            cx,
            "findings-sec-new-result",
            issue,
        ))
        .child(location(cx, issue))
        .child(description)
        .children(bound)
        .children(evidence::empty(cx, issue, true))
        .child(reproduction(cx, issue))
        .child(remediation(cx, issue))
        .child(retests_section(cx, "findings-sec-retests", issue))
        .child(verdict::history(cx, "findings-sec-verdicts", issue))
        .child(screenshots::view(app, cx, issue, width))
        .child(notes(cx, issue))
        .child(details(cx, issue, &f.sla));
    col()
        .key("findings-detail")
        .w_full()
        .h_full()
        .child(scroll)
        .child(actions(app, cx, issue))
}

/// Delete on the leading side; what moves it on, Edit and Retest on the trailing one.
fn actions(app: &App, cx: &Cx, issue: &IssueRow) -> El<App> {
    let f = &app.findings;
    let id = issue.finding.id.clone();
    let del = id.clone();
    let delete = ui::button(cx, "findings-delete", cx.text("ui.delete"), Kind::Danger)
        .icon(Builtin::Trash)
        .on_press(move |app: &mut App, _| delete_issues(app, vec![del.clone()]))
        .build(cx);
    let open = f.open_menu == Some(OpenMenu::Mark);
    let trigger = ui::button(
        cx,
        "findings-mark",
        cx.text("findings.detail.mark"),
        Kind::Quiet,
    )
    .trailing_icon(Builtin::ChevronDown)
    .build(cx);
    let mark = ui::dropdown(
        cx,
        "findings-mark",
        cx.text("findings.detail.mark"),
        trigger,
        open,
    )
    .items(if open {
        move_items(app, &id)
    } else {
        Vec::new()
    })
    .on_open(|app: &mut App, o| app.findings.open_menu = o.then_some(OpenMenu::Mark))
    .build(cx);
    let edit_btn = ui::button(cx, "findings-edit", cx.text("ui.edit"), Kind::Quiet)
        .icon(Builtin::Pencil)
        .on_press(|app: &mut App, _| edit::edit_selected(app))
        .build(cx);
    let retest_btn = ui::button(
        cx,
        "findings-retest-btn",
        if f.retest_busy {
            cx.text("findings.action.retesting")
        } else {
            cx.text("findings.action.retest")
        },
        Kind::Primary,
    )
    .icon(Builtin::Refresh)
    .disabled(!can_retest(issue) || f.retest_busy)
    .on_press(|app: &mut App, _| retest_selected(app))
    .build(cx);
    ui::action_bar(
        cx,
        "findings-detail-actions",
        [delete],
        [mark, edit_btn, retest_btn],
    )
}

/// The title, then what the finding is in a line: severity, state, status and due.
pub(super) fn meta(cx: &Cx, issue: &IssueRow, sla: &SlaPolicy) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let finding = &issue.finding;
    let now = now_ms();
    col()
        .key("findings-detail-head")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(role::title(t, finding.title.clone()).max_lines(3))
        .child(
            wrap_row()
                .key("findings-detail-meta")
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    cx.text(severity_key(&finding.severity)),
                    ui::tool::severity_tone(&finding.severity),
                ))
                .child(ui::tag(
                    cx,
                    cx.text(lane_key(issue.lane)),
                    lane_tone(issue.lane),
                ))
                .child(ui::tag(
                    cx,
                    cx.text(triage_key(&issue.triage_state)),
                    Tone::Neutral,
                ))
                .children(due_words(cx.strings(), issue, sla, now).map(|words| {
                    let stamp = issue.due_ms(sla).map(ui::utc_stamp).unwrap_or_default();
                    role::label(t, words)
                        .key("findings-detail-due")
                        .tooltip(stamp)
                        .color(if issue.is_overdue(sla, now) {
                            t.colors.danger
                        } else {
                            t.colors.text_muted
                        })
                        .shrink(0.0)
                })),
        )
}

/// Where the finding is: its location, class and score.
fn location(cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let finding = &issue.finding;
    let mut body = vec![fact(
        t,
        cx.text("findings.field.location"),
        issue.location_label(),
        true,
    )];
    body.push(fact(
        t,
        cx.text("findings.field.class"),
        owasp_words(cx, issue),
        false,
    ));
    if !finding.vuln_class.trim().is_empty() {
        body.push(fact(
            t,
            cx.text("findings.field.weakness"),
            finding.vuln_class.clone(),
            true,
        ));
    }
    if let Some(score) = issue.cvss_score {
        body.push(fact(t, "CVSS", format!("{score:.1}"), false));
    }
    section(
        cx,
        "findings-sec-where",
        cx.text("findings.detail.where"),
        open_in_reverse(cx, issue),
        body,
    )
}

/// Opens the binary a finding is in at its address.
fn open_in_reverse(cx: &Cx, issue: &IssueRow) -> Vec<El<App>> {
    issue
        .binary_place()
        .map(|place| {
            ui::button(
                cx,
                "findings-open-reverse",
                cx.text("findings.action.open_reverse"),
                Kind::Quiet,
            )
            .on_press(move |app: &mut App, act| {
                crate::panes::reverse::open_cited(app, act, place.clone());
            })
            .build(cx)
        })
        .into_iter()
        .collect()
}

/// The class of the OWASP Top 10 a finding falls in, in words.
pub(super) fn owasp_words(cx: &Cx, issue: &IssueRow) -> String {
    owasp_class_of(&issue.finding.vuln_class).map_or_else(
        || cx.text("findings.class.outside_top_10").to_string(),
        |c: OwaspTop10| c.to_string(),
    )
}

/// The most a proof of concept's code is tall before it scrolls, px.
const POC_MAX_H: f32 = 160.0;

/// The proof of concept and what was replayed of it, as a section under `title`: Copy PoC on
/// its heading row, then the code.
pub(super) fn poc_section(cx: &Cx, key: &str, title: &str, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let poc = issue
        .finding
        .poc_script
        .as_deref()
        .filter(|s| !s.trim().is_empty());
    let body = vec![match poc {
        Some(poc) => ui::code_view("findings-poc", poc.to_string(), ui::text_version(poc))
            .max_height(POC_MAX_H)
            .build(cx),
        None => role::body(t, cx.text("findings.detail.no_poc")).color(t.colors.text_muted),
    }];
    section(cx, key, title, copy_poc(cx, issue), body)
}

/// What Retest found, newest as stored, or that it has not run.
pub(super) fn retests_section(cx: &Cx, key: &str, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let mut body: Vec<El<App>> = Vec::new();
    if issue.retests.is_empty() {
        body.push(
            role::body(t, cx.text("findings.detail.not_retested")).color(t.colors.text_muted),
        );
    } else {
        for rt in &issue.retests {
            // The replay's stored request and response, by content hash.
            let evidence = rt.evidence_blob_hash.as_deref().map_or_else(
                || cx.text("findings.detail.no_evidence").to_string(),
                |h| {
                    let short: String = h.chars().take(12).collect();
                    cx.format("findings.detail.evidence_hash", &[("hash", &short)])
                },
            );
            let evidence_tip = rt
                .evidence_blob_hash
                .as_deref()
                .map_or_else(String::new, |h| {
                    cx.format("findings.detail.evidence_blob", &[("hash", &h)])
                });
            let head = wrap_row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(role::data_muted(t, ui::utc_stamp(rt.timestamp_ms)).shrink(0.0))
                .child(ui::tag(
                    cx,
                    verdict_label(cx.strings(), &rt.verdict).to_string(),
                    verdict_tone(&rt.verdict),
                ))
                .children(
                    rt.status_code
                        .map(|c| role::data(t, c.to_string()).shrink(0.0)),
                )
                .children(given_by_key(&rt.given_by).map(|by| {
                    role::label(t, cx.text(by))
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
    section(
        cx,
        key,
        cx.text("findings.detail.retests"),
        Vec::new(),
        body,
    )
}

/// Who gave a verdict, for the values `domain::given_by_words` says.
fn given_by_key(given_by: &str) -> Option<&'static str> {
    if given_by == domain::VerdictBy::Person.as_str() {
        Some("findings.detail.given_by_person")
    } else if given_by == domain::VerdictBy::Run.as_str() {
        Some("findings.detail.given_by_run")
    } else {
        None
    }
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
            ui::button(
                cx,
                "findings-copy-poc",
                cx.text("findings.action.copy_poc"),
                Kind::Ghost,
            )
            .icon(Builtin::Copy)
            .on_press(move |app: &mut App, act| {
                act.copy(copy.clone());
                // The user's own PoC, as written: nothing in it is redacted.
                app.toast(Tone::Success, app.text("findings.toast.copied_poc"));
            })
            .build(cx)
        })
        .into_iter()
        .collect()
}

fn reproduction(cx: &Cx, issue: &IssueRow) -> El<App> {
    poc_section(
        cx,
        "findings-sec-reproduction",
        cx.text("findings.detail.steps"),
        issue,
    )
}

fn remediation(cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let rem = lookup_living_remediation(&issue.finding.vuln_class).plain();
    let mut body = vec![role::body(t, rem.remediation)];
    if !rem.verification_step.trim().is_empty() {
        body.push(
            role::body(
                t,
                cx.format(
                    "findings.detail.to_verify",
                    &[("step", &rem.verification_step)],
                ),
            )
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
        cx.text("findings.detail.fix"),
        Vec::new(),
        body,
    )
}

fn notes(cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let note = if issue.verification_note.trim().is_empty() {
        role::body(t, cx.text("findings.detail.no_note")).color(t.colors.text_muted)
    } else {
        role::body(t, issue.verification_note.clone())
    };
    section(
        cx,
        "findings-sec-notes",
        cx.text("findings.field.notes"),
        Vec::new(),
        vec![note],
    )
}

/// A labelled value of the details: plain words, or mono when `code` (an id, a hash, a vector).
pub(super) fn fact(t: &weft::Theme, label: &str, value: String, code: bool) -> El<App> {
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
        (None, Some(closed)) => Some(fact(
            t,
            cx.text("findings.field.closed"),
            ui::utc_stamp(closed),
            false,
        )),
        (None, None) if issue.lane == FindingLane::Refuted => Some(fact(
            t,
            cx.text("findings.field.due"),
            cx.text("findings.detail.not_due").to_string(),
            false,
        )),
        (None, None) => Some(fact(
            t,
            cx.text("findings.field.closed"),
            cx.text("findings.detail.no_close_time").to_string(),
            false,
        )),
    };
    section(
        cx,
        "findings-sec-details",
        cx.text("findings.detail.details"),
        Vec::new(),
        [fact(
            t,
            cx.text("findings.field.state"),
            cx.text(lane_key(issue.lane)).to_string(),
            false,
        )]
        .into_iter()
        .chain(lifecycle)
        .chain(issue.reopened_at_ms.map(|at| {
            fact(
                t,
                cx.text("findings.field.reopened"),
                ui::utc_stamp(at),
                false,
            )
        }))
        .chain([
            fact(
                t,
                cx.text("findings.field.poe_level"),
                issue.poe_level.clone(),
                false,
            ),
            fact(
                t,
                cx.text("findings.field.fingerprint"),
                issue.fingerprint.clone(),
                true,
            ),
            fact(
                t,
                cx.text("findings.field.cvss_vector"),
                issue
                    .cvss_vector
                    .clone()
                    .unwrap_or_else(|| cx.text("findings.detail.not_scored").to_string()),
                true,
            ),
            fact(
                t,
                cx.text("findings.field.finding_id"),
                issue.finding.id.clone(),
                true,
            ),
            fact(
                t,
                cx.text("findings.field.updated"),
                ui::utc_stamp(issue.updated_ms),
                false,
            ),
        ])
        .collect(),
    )
}
