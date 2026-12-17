//! The finding form: a new finding or an edit, as a part with Cancel and Save in its strip.

use penta_core::FindingRecord;
use weft::kit::Tone;
use weft::{Align, Cx, El, col, el, row};

use super::host::SaveOutcome;
use super::model::{
    POE_LEVELS, SEVERITIES, TRIAGE_STATES, severity_bucket, triage_bucket, triage_label,
};
use super::{FindingsTab, IssueRow, OpenMenu, reload};
use crate::App;
use crate::host::now_ms;
use crate::panes::message::Message;
use crate::ui::{self, FadeScroll, Kind, Size, Tokens, form, text as role};

/// A finding being written (`id` `None`) or edited, as the form holds it.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Draft {
    /// Which form this is: no other form open in the pane has had its number (see
    /// `State::open_draft`), so a result can tell whether the form it was asked from is still
    /// the one on screen.
    pub(super) serial: u64,
    pub(super) id: Option<String>,
    pub(super) title: String,
    /// Index into [`SEVERITIES`].
    pub(super) severity: usize,
    pub(super) cwe: String,
    pub(super) host: String,
    pub(super) summary: String,
    pub(super) poc: String,
    /// Index into [`TRIAGE_STATES`].
    pub(super) status: usize,
    /// Index into [`POE_LEVELS`].
    pub(super) poe: usize,
    pub(super) note: String,
    /// The recorded exchange the finding is raised on: its request/response evidence.
    pub(super) traffic_id: Option<i64>,
}

impl Draft {
    pub(super) fn new_finding() -> Draft {
        Draft {
            severity: 2,
            poe: 1,
            ..Draft::default()
        }
    }

    /// A new finding on the request `msg`: its URL and host, and its exchange as evidence.
    pub(super) fn from_message(msg: &Message) -> Draft {
        let target = if msg.method.is_empty() {
            msg.url.clone()
        } else {
            format!("{} {}", msg.method, msg.url)
        };
        let evidence = msg.record.map_or_else(
            || format!("Request from {}.", msg.source),
            |id| format!("Request and response: exchange #{id} ({}).", msg.source),
        );
        Draft {
            host: if msg.host.is_empty() {
                String::new()
            } else {
                format!("origin:{}", msg.host)
            },
            summary: format!("{target}\n\n{evidence}"),
            traffic_id: msg.record,
            ..Draft::new_finding()
        }
    }

    pub(super) fn of(issue: &IssueRow) -> Draft {
        let f = &issue.finding;
        Draft {
            serial: 0,
            id: Some(f.id.clone()),
            title: f.title.clone(),
            severity: severity_bucket(&f.severity),
            cwe: f.vuln_class.clone(),
            host: f.asset_id.clone().unwrap_or_default(),
            summary: f.summary.clone(),
            poc: f.poc_script.clone().unwrap_or_default(),
            status: triage_bucket(&issue.triage_state),
            poe: POE_LEVELS
                .iter()
                .position(|&p| p == issue.poe_level)
                .unwrap_or(1),
            note: issue.verification_note.clone(),
            traffic_id: f.traffic_id,
        }
    }

    /// The record to save: `base` is the finding being edited, `new_id` names a new one.
    pub(super) fn record(
        &self,
        base: Option<&FindingRecord>,
        new_id: String,
        now: i64,
    ) -> FindingRecord {
        let opt = |s: &str| (!s.trim().is_empty()).then(|| s.trim().to_string());
        FindingRecord {
            id: base.map_or(new_id, |b| b.id.clone()),
            title: self.title.trim().to_string(),
            severity: SEVERITIES[self.severity.min(4)].to_ascii_lowercase(),
            vuln_class: self.cwe.trim().to_string(),
            status: base.map_or_else(|| "candidate".to_string(), |b| b.status.clone()),
            asset_id: opt(&self.host),
            traffic_id: base.map_or(self.traffic_id, |b| b.traffic_id),
            summary: self.summary.trim().to_string(),
            poc_script: opt(&self.poc),
            created_at_ms: base.map_or(now, |b| b.created_at_ms),
        }
    }
}

/// The form's part: Cancel and Save in its strip, the fields under it.
pub(super) fn part(app: &App, cx: &Cx, size: Size, draft: &Draft) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    let creating = draft.id.is_none();

    let pick = |key: &str,
                label: &str,
                options: Vec<String>,
                at: usize,
                menu: OpenMenu,
                choose: fn(&mut Draft, usize)| {
        ui::form::field(
            cx,
            &format!("{key}-field"),
            label,
            ui::select(key, label)
                .options(options)
                .selected(Some(at))
                .open(f.open_menu == Some(menu))
                .on_open(move |app: &mut App, open| {
                    app.findings.open_menu = open.then_some(menu);
                })
                .on_choose(move |app: &mut App, i| {
                    app.findings.open_menu = None;
                    edit_draft(app, |d| choose(d, i));
                })
                .build(cx),
        )
    };
    let severity = pick(
        "findings-edit-severity",
        "Severity",
        SEVERITIES.iter().map(|s| s.to_string()).collect(),
        draft.severity,
        OpenMenu::EditSeverity,
        |d, i| d.severity = i,
    );
    let status = pick(
        "findings-edit-status",
        "Status",
        TRIAGE_STATES
            .iter()
            .map(|s| triage_label(s).to_string())
            .collect(),
        draft.status,
        OpenMenu::EditStatus,
        |d, i| d.status = i,
    );
    let poe = pick(
        "findings-edit-poe",
        "PoE level",
        POE_LEVELS.iter().map(|p| format!("PoE {p}")).collect(),
        draft.poe,
        OpenMenu::EditPoe,
        |d, i| d.poe = i,
    );
    let line =
        |key: &str, label: &str, value: &str, placeholder: &str, set: fn(&mut Draft, String)| {
            form::field(
                cx,
                &format!("{key}-field"),
                label,
                ui::field(cx, key, label, value.to_string())
                    .placeholder(placeholder)
                    .on_change(move |app: &mut App, _, v| edit_draft(app, |d| set(d, v)))
                    .build(cx)
                    .w_full(),
            )
            .w_full()
        };
    let well = |key: &str,
                label: &str,
                value: &str,
                placeholder: &str,
                mono: bool,
                set: fn(&mut Draft, String)| {
        let mut area = ui::text_area(key, label, value.to_string())
            .placeholder(placeholder)
            .min_height(84.0)
            .on_change(move |app: &mut App, _, v| edit_draft(app, |d| set(d, v)));
        if mono {
            area = area.mono();
        }
        form::field(cx, &format!("{key}-field"), label, area.build(cx)).w_full()
    };

    let save = ui::button(cx, "findings-edit-save", "Save", Kind::Primary)
        .disabled(f.save_busy || draft.title.trim().is_empty())
        .on_press(|app: &mut App, _| save_draft(app))
        .build(cx);
    let cancel = ui::button(cx, "findings-edit-cancel", "Cancel", Kind::Ghost)
        .on_press(|app: &mut App, _| {
            app.findings.draft = None;
            app.findings.open_menu = None;
        })
        .build(cx);
    let pickers = if size == Size::Compact {
        col()
            .w_full()
            .gap(tk.block)
            .child(severity)
            .child(status)
            .child(poe)
    } else {
        row()
            .w_full()
            .gap(tk.inset)
            .align(Align::Start)
            .child(severity)
            .child(status)
            .child(poe)
    };
    let ids = if size == Size::Compact {
        col()
            .w_full()
            .gap(tk.block)
            .child(line(
                "findings-edit-cwe",
                "CWE",
                &draft.cwe,
                "CWE-639",
                |d, v| d.cwe = v,
            ))
            .child(line(
                "findings-edit-host",
                "Host or asset",
                &draft.host,
                "origin:shop.example",
                |d, v| d.host = v,
            ))
    } else {
        row()
            .w_full()
            .gap(tk.inset)
            .align(Align::Start)
            .child(el().w(0.0).grow(1.0).child(line(
                "findings-edit-cwe",
                "CWE",
                &draft.cwe,
                "CWE-639",
                |d, v| d.cwe = v,
            )))
            .child(el().w(0.0).grow(2.0).child(line(
                "findings-edit-host",
                "Host or asset",
                &draft.host,
                "origin:shop.example",
                |d, v| d.host = v,
            )))
    };

    let body = col()
        .key("findings-edit-form")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .children(
            draft
                .traffic_id
                .filter(|_| creating)
                .map(|id| role::label(t, format!("Evidence: exchange #{id}"))),
        )
        .child(line(
            "findings-edit-title",
            "Title",
            &draft.title,
            "IDOR on /api/invoices/{id}",
            |d, v| d.title = v,
        ))
        .child(pickers)
        .child(ids)
        .child(well(
            "findings-edit-summary",
            "Description",
            &draft.summary,
            "What is wrong, where, and what it lets an attacker do",
            false,
            |d, v| d.summary = v,
        ))
        .child(well(
            "findings-edit-poc",
            "Reproduction",
            &draft.poc,
            "curl -i https://shop.example/api/invoices/102",
            true,
            |d, v| d.poc = v,
        ))
        .child(well(
            "findings-edit-note",
            "Notes",
            &draft.note,
            "How it was verified",
            false,
            |d, v| d.note = v,
        ));

    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "findings-edit-scroll", ui::Surface::Island)
        .child(body);
    ui::part("findings-edit")
        .title(if creating {
            "New finding"
        } else {
            "Edit finding"
        })
        .actions([cancel, save])
        .body([scroll])
        .build(t)
}

pub(super) fn new_finding(app: &mut App) {
    app.findings.tab = FindingsTab::Issues;
    app.findings.open_draft(Draft::new_finding());
    app.findings.open_menu = None;
}

pub(super) fn edit_selected(app: &mut App) {
    if let Some(draft) = app.findings.selected_issue().map(Draft::of) {
        app.findings.open_draft(draft);
        app.findings.open_menu = None;
    }
}

pub(super) fn edit_draft(app: &mut App, f: impl FnOnce(&mut Draft)) {
    if let Some(d) = app.findings.draft.as_mut() {
        f(d);
    }
}

pub(super) fn save_draft(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(draft) = app.findings.draft.clone() else {
        return;
    };
    if draft.title.trim().is_empty() {
        app.toast(Tone::Warning, "Give the finding a title.");
        return;
    }
    let base = match draft.id.as_deref() {
        None => None,
        Some(id) => match app.findings.issues.iter().find(|i| i.finding.id == id) {
            Some(issue) => Some(issue.finding.clone()),
            None => {
                // Saving would make a second, new finding out of one that is gone.
                app.toast(
                    Tone::Warning,
                    format!("Finding {id} is no longer in this workspace, so it was not saved."),
                );
                return;
            }
        },
    };
    let new_id = app.findings.next_id("F-manual");
    let rec = draft.record(base.as_ref(), new_id, now_ms());
    let poe = POE_LEVELS[draft.poe.min(POE_LEVELS.len() - 1)].to_string();
    let status = TRIAGE_STATES[draft.status.min(TRIAGE_STATES.len() - 1)].to_string();
    let serial = draft.serial;
    app.findings.save_busy = true;
    app.spawn(
        host.findings_save(rec, poe, status, draft.note.trim().to_string()),
        move |app, _, result| {
            app.findings.save_busy = false;
            let stored = result.is_ok();
            // The result belongs to the form it was asked from: another one opened since
            // (another finding, a new one) is not theirs to close or to point elsewhere.
            let open = app
                .findings
                .draft
                .as_ref()
                .is_some_and(|d| d.serial == serial);
            let (draft, selected, tone, words) =
                settle_save(open.then(|| app.findings.draft.take()).flatten(), result);
            if open {
                app.findings.draft = draft;
                if selected.is_some() {
                    app.findings.selected_id = selected;
                }
            }
            app.toast(tone, words);
            if stored {
                reload(app);
            }
        },
    );
}

/// What a save leaves: the form (closed once all is stored; kept and pointed at the stored finding
/// when only its triage failed, so saving again updates it instead of adding a copy), the issue
/// to select, and the toast.
pub(super) fn settle_save(
    draft: Option<Draft>,
    result: Result<SaveOutcome, String>,
) -> (Option<Draft>, Option<String>, Tone, String) {
    match result {
        Ok(SaveOutcome::Saved(rec)) => (
            None,
            Some(rec.id),
            Tone::Success,
            format!("Saved {}.", rec.title),
        ),
        Ok(SaveOutcome::TriageNotSaved(rec, e)) => {
            let draft = draft.map(|d| Draft {
                id: Some(rec.id.clone()),
                ..d
            });
            (
                draft,
                Some(rec.id),
                Tone::Warning,
                format!(
                    "Saved {}, but not its status, PoE level or note: {e}",
                    rec.title
                ),
            )
        }
        Err(e) => (draft, None, Tone::Danger, format!("Finding not saved: {e}")),
    }
}
