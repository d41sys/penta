//! The person's verdict on a finding, where the pane shows it: the row that asks about a newer
//! result that disagrees, the sign of that in a rail's row, and the verdict history.

use domain::{
    FindingVerdict, MachineResult, VerdictAnswer, VerdictEffect, VerdictSource,
    finding_verdict_label,
};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, row, wrap_row};

use super::detail::section;
use super::words::verdict_key;
use super::{IssueRow, reload};
use crate::App;
use ui::{self, Kind, Tokens, space, text as role};

const NEW_RESULT: &str = "findings.new.title";

/// Who gave a row of the history, as the history names it.
fn who_key(by: VerdictSource) -> &'static str {
    match by {
        VerdictSource::Person => "findings.history.you",
        VerdictSource::Retest => "findings.history.retest",
        VerdictSource::Proof => "findings.history.proof",
        VerdictSource::Scan => "findings.history.scan",
        VerdictSource::Import => "findings.history.import",
        VerdictSource::Agent => "findings.history.agent",
    }
}

/// The machine a newer result came from, as its sentence starts.
fn source_key(by: VerdictSource) -> &'static str {
    match by {
        // A person's row never disagrees with the person.
        VerdictSource::Person | VerdictSource::Retest => "findings.new.source_retest",
        VerdictSource::Proof => "findings.new.source_proof",
        VerdictSource::Scan => "findings.new.source_scan",
        VerdictSource::Import => "findings.new.source_import",
        VerdictSource::Agent => "findings.new.source_agent",
    }
}

/// What a newer result says, inside its sentence.
fn says_key(result: MachineResult) -> &'static str {
    match result {
        MachineResult::Shown => "findings.new.says_shown",
        MachineResult::Found => "findings.new.says_found",
        MachineResult::Gone => "findings.new.says_gone",
    }
}

/// What a result that changed nothing saw, as the history's tag.
fn saw_key(result: MachineResult) -> &'static str {
    match result {
        MachineResult::Shown => "findings.history.shown",
        MachineResult::Found => "findings.history.found",
        MachineResult::Gone => "findings.history.gone",
    }
}

/// The verdict in force on `issue`, in the window's words.
fn in_force<'a>(cx: &'a Cx, issue: &IssueRow) -> &'a str {
    cx.text(verdict_key(finding_verdict_label(
        &issue.finding.status,
        &issue.triage_state,
        issue.lane,
    )))
}

/// The row that asks about a newer result that disagrees with the person's verdict, while one
/// is open.
pub(super) fn new_result(app: &App, cx: &Cx, key: &str, issue: &IssueRow) -> Option<El<App>> {
    let new = issue.new_result.as_ref()?;
    let result = new.result?;
    let t = cx.theme();
    let when = ui::utc_stamp(new.at_ms);
    let words = cx.format(
        "findings.new.says",
        &[
            ("source", &cx.text(source_key(new.given_by))),
            ("when", &when),
            ("result", &cx.text(says_key(result))),
            ("verdict", &in_force(cx, issue)),
        ],
    );
    let button = |key: &str, label: &str, answer: VerdictAnswer| {
        let (id, seen) = (issue.finding.id.clone(), new.id);
        ui::button(cx, key, cx.text(label), Kind::Quiet)
            .disabled(app.findings.answer_busy)
            .on_press(move |app: &mut App, _| answer_new(app, id.clone(), seen, answer))
            .build(cx)
    };
    let buttons = wrap_row()
        .key("findings-new-result-answers")
        .w_full()
        .gap(Tokens::of(t).gap)
        .child(button(
            "findings-use-new",
            "findings.new.use",
            VerdictAnswer::UseNew,
        ))
        .child(button(
            "findings-keep-mine",
            "findings.new.keep",
            VerdictAnswer::KeepMine,
        ));
    Some(section(
        cx,
        key,
        cx.text(NEW_RESULT),
        Vec::new(),
        vec![
            role::body(t, words).key("findings-new-result-words"),
            buttons,
        ],
    ))
}

/// Answers the newer result `seen` of the finding `id` and says what came of it.
fn answer_new(app: &mut App, id: String, seen: i64, answer: VerdictAnswer) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.findings.answer_busy {
        return;
    }
    app.findings.answer_busy = true;
    app.spawn(
        host.findings_answer_new_result(id, seen, answer),
        move |app, _, result| {
            app.findings.answer_busy = false;
            match result {
                Ok(Some(label)) => {
                    let verdict = app.text(verdict_key(label));
                    let key = match answer {
                        VerdictAnswer::UseNew => "findings.toast.used_new",
                        VerdictAnswer::KeepMine => "findings.toast.kept",
                    };
                    app.toast(Tone::Success, app.format(key, &[("verdict", &verdict)]));
                }
                Ok(None) => app.toast(Tone::Warning, app.text("findings.toast.answer_stale")),
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("findings.toast.answer_failed", &[("error", &e)]),
                ),
            }
            reload(app);
        },
    );
}

/// A rail's row of `issue` with `tag` at its end; one with an open newer result also carries
/// a sign before the tag and says so in its name.
pub(super) fn rail_row(
    cx: &Cx,
    row_of: ui::RailRow<App>,
    issue: &IssueRow,
    tag: Option<El<App>>,
) -> El<App> {
    if issue.new_result.is_none() {
        return match tag {
            Some(tag) => row_of.trail(tag),
            None => row_of,
        }
        .build(cx);
    }
    let t = cx.theme();
    let said = cx.text(NEW_RESULT);
    let sign = weft::icon(Builtin::Warning)
        .size(Tokens::of(t).icon)
        .color(t.colors.warning)
        .el()
        .key(format!("findings-new-sign-{}", issue.finding.id))
        .label(said)
        .tooltip(said)
        .shrink(0.0);
    let name = cx.format(
        "findings.new.row_name",
        &[("title", &issue.finding.title), ("mark", &said)],
    );
    row_of
        .trail(
            row()
                .shrink(0.0)
                .gap(space::SM)
                .align(Align::Center)
                .child(sign)
                .children(tag),
        )
        .build(cx)
        .label(name)
}

/// Who said what of the finding and when, newest first.
pub(super) fn history(cx: &Cx, key: &str, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let body = if issue.verdicts.is_empty() {
        vec![role::body(t, cx.text("findings.history.none")).color(t.colors.text_muted)]
    } else {
        issue.verdicts.iter().rev().map(|v| entry(cx, v)).collect()
    };
    section(cx, key, cx.text("findings.history.title"), Vec::new(), body)
}

/// One row of the history: when, who, what and what came of it, over its note.
fn entry(cx: &Cx, v: &FindingVerdict) -> El<App> {
    let t = cx.theme();
    // A result that changed nothing is told by what it saw; every other row by the verdict it
    // left.
    let saw = v
        .result
        .filter(|_| v.effect != VerdictEffect::Applied)
        .map(saw_key);
    let what = saw
        .unwrap_or_else(|| verdict_key(finding_verdict_label(&v.status, &v.triage_status, v.lane)));
    let came = match v.effect {
        VerdictEffect::Agrees => Some("findings.history.agrees"),
        VerdictEffect::Disagrees => Some("findings.history.disagrees"),
        // Only "Keep mine" leaves a result on a person's row.
        VerdictEffect::Applied if v.given_by == VerdictSource::Person => {
            v.result.map(|_| "findings.history.kept")
        }
        VerdictEffect::Applied => None,
    };
    let head = wrap_row()
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(role::data_muted(t, ui::utc_stamp(v.at_ms)).shrink(0.0))
        .child(role::label(t, cx.text(who_key(v.given_by))).shrink(0.0))
        .child(ui::tag(cx, cx.text(what), Tone::Neutral))
        .children(came.map(|key| role::label(t, cx.text(key)).color(t.colors.text_muted)));
    let mut entry = col()
        .key(format!("findings-verdict-{}", v.id))
        .w_full()
        .gap(space::XS)
        .child(head);
    if !v.note.trim().is_empty() {
        entry = entry.child(role::body(t, v.note.clone()).color(t.colors.text_body));
    }
    entry
}
