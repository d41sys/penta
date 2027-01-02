//! The finding form: a new finding or an edit, as a part with Cancel and Save in its strip.

use domain::FindingRecord;
use weft::kit::Tone;
use weft::{Cx, El, col, row};

use super::host::SaveOutcome;
use super::model::{POE_LEVELS, SEVERITIES, TRIAGE_STATES, severity_bucket};
use super::words::{severity_key, triage_key};
use super::{FindingsTab, IssueRow, OpenMenu, reload};
use crate::App;
use crate::host::now_ms;
use crate::panes::message::Message;
use ui::{self, FadeScroll, Kind, Tokens, form, text as role};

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
    /// The triage state: one of [`TRIAGE_STATES`], or the finding's own. Empty is new.
    pub(super) status: String,
    /// Index into [`POE_LEVELS`].
    pub(super) poe: usize,
    pub(super) note: String,
    /// What an edit was opened with: only what differs from it is saved.
    pub(super) opened: Option<Opened>,
    /// The recorded exchange the finding is raised on: its request/response evidence.
    pub(super) traffic_id: Option<i64>,
}

/// The triage state, PoE level and note a form was opened with.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Opened {
    status: String,
    poe: usize,
    note: String,
}

/// What a person set on a form, to store beside the finding; `None` is left as it is.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Set {
    pub(super) triage: Option<String>,
    pub(super) poe: Option<String>,
    pub(super) note: Option<String>,
}

impl Draft {
    pub(super) fn set_by_hand(&self) -> Set {
        let poe = || POE_LEVELS[self.poe.min(POE_LEVELS.len() - 1)].to_string();
        let note = self.note.trim();
        match &self.opened {
            Some(opened) => Set {
                triage: (self.status != opened.status).then(|| self.status.clone()),
                poe: (self.poe != opened.poe).then(poe),
                note: (note != opened.note.trim()).then(|| note.to_string()),
            },
            // A new finding: it is new (`pending`) until the person says otherwise.
            None => Set {
                triage: (!self.status.is_empty() && self.status != TRIAGE_STATES[0])
                    .then(|| self.status.clone()),
                poe: Some(poe()),
                note: (!note.is_empty()).then(|| note.to_string()),
            },
        }
    }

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
        let mut evidence = msg.record.map_or_else(
            || format!("Request from {}.", msg.source),
            |id| format!("Request and response: exchange #{id} ({}).", msg.source),
        );
        if msg.remade {
            evidence.push_str("\n\n");
            evidence.push_str(&crate::i18n::text("findings.edit.remade"));
        }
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
        let state = issue.triage_state.trim().to_ascii_lowercase();
        let status = if state.is_empty() {
            TRIAGE_STATES[0].to_string()
        } else {
            state
        };
        let poe = POE_LEVELS
            .iter()
            .position(|&p| p == issue.poe_level)
            .unwrap_or(1);
        Draft {
            serial: 0,
            id: Some(f.id.clone()),
            title: f.title.clone(),
            severity: severity_bucket(&f.severity),
            cwe: f.vuln_class.clone(),
            host: f.asset_id.clone().unwrap_or_default(),
            summary: f.summary.clone(),
            poc: f.poc_script.clone().unwrap_or_default(),
            opened: Some(Opened {
                status: status.clone(),
                poe,
                note: issue.verification_note.clone(),
            }),
            status,
            poe,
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
pub(super) fn part(app: &App, cx: &Cx, width: f32, draft: &Draft) -> El<App> {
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
                .build(cx)
                .w_full()
                .min_w(0.0),
        )
    };
    let severity = pick(
        "findings-edit-severity",
        cx.text("findings.field.severity"),
        SEVERITIES
            .iter()
            .map(|s| cx.text(severity_key(s)).to_string())
            .collect(),
        draft.severity,
        OpenMenu::EditSeverity,
        |d, i| d.severity = i,
    );
    // The finding's own state is offered as itself when it is not one of the usual ones.
    let mut states: Vec<String> = TRIAGE_STATES.iter().map(ToString::to_string).collect();
    if let Some(opened) = &draft.opened
        && !states.contains(&opened.status)
    {
        states.push(opened.status.clone());
    }
    let status_at = states.iter().position(|s| *s == draft.status).unwrap_or(0);
    let labels: Vec<String> = states
        .iter()
        .map(|s| cx.text(triage_key(s)).to_string())
        .collect();
    let status = ui::form::field(
        cx,
        "findings-edit-status-field",
        cx.text("findings.field.status"),
        ui::select("findings-edit-status", cx.text("findings.field.status"))
            .options(labels)
            .selected(Some(status_at))
            .open(f.open_menu == Some(OpenMenu::EditStatus))
            .on_open(|app: &mut App, open| {
                app.findings.open_menu = open.then_some(OpenMenu::EditStatus);
            })
            .on_choose(move |app: &mut App, i| {
                app.findings.open_menu = None;
                if let Some(state) = states.get(i) {
                    edit_draft(app, |d| d.status.clone_from(state));
                }
            })
            .build(cx)
            .w_full()
            .min_w(0.0),
    );
    let poe = pick(
        "findings-edit-poe",
        cx.text("findings.field.poe_level"),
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

    let save = ui::button(cx, "findings-edit-save", cx.text("ui.save"), Kind::Primary)
        .disabled(f.save_busy || draft.title.trim().is_empty())
        .on_press(|app: &mut App, _| save_draft(app))
        .build(cx);
    let cancel = ui::button(
        cx,
        "findings-edit-cancel",
        cx.text("ui.cancel"),
        Kind::Ghost,
    )
    .on_press(|app: &mut App, _| {
        app.findings.draft = None;
        app.findings.open_menu = None;
    })
    .build(cx);
    let inner = (width - 2.0 * tk.inset).max(0.0);
    let fields = form::grid(
        cx,
        inner,
        vec![
            (form::Width::Short, severity),
            (form::Width::Short, status),
            (form::Width::Short, poe),
            (
                form::Width::Short,
                line("findings-edit-cwe", "CWE", &draft.cwe, "CWE-639", |d, v| {
                    d.cwe = v;
                }),
            ),
            (
                form::Width::Full,
                line(
                    "findings-edit-host",
                    cx.text("findings.edit.host"),
                    &draft.host,
                    "origin:shop.example",
                    |d, v| d.host = v,
                ),
            ),
        ],
    );

    let body = col()
        .key("findings-edit-form")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .children(
            draft
                .traffic_id
                .filter(|_| creating)
                .map(|id| role::label(t, cx.format("findings.edit.evidence", &[("id", &id)]))),
        )
        .child(line(
            "findings-edit-title",
            cx.text("findings.edit.title"),
            &draft.title,
            "IDOR on /api/invoices/{id}",
            |d, v| d.title = v,
        ))
        .child(fields)
        .child(well(
            "findings-edit-summary",
            cx.text("findings.field.description"),
            &draft.summary,
            cx.text("findings.edit.description_hint"),
            false,
            |d, v| d.summary = v,
        ))
        .child(well(
            "findings-edit-poc",
            cx.text("findings.edit.reproduction"),
            &draft.poc,
            "curl -i https://shop.example/api/invoices/102",
            true,
            |d, v| d.poc = v,
        ))
        .child(well(
            "findings-edit-note",
            cx.text("findings.field.notes"),
            &draft.note,
            cx.text("findings.edit.notes_hint"),
            false,
            |d, v| d.note = v,
        ));

    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "findings-edit-scroll", ui::Surface::Island)
        .child(body);
    let head = row()
        .key("findings-edit-head")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .child(role::title(
            t,
            if creating {
                cx.text("findings.action.new")
            } else {
                cx.text("findings.edit.heading")
            },
        ));
    col()
        .key("findings-edit")
        .w_full()
        .h_full()
        .child(head)
        .child(scroll)
        .child(ui::action_bar(
            cx,
            "findings-edit-actions",
            [],
            [cancel, save],
        ))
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
        app.toast(Tone::Warning, app.text("findings.edit.need_title"));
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
                    app.format("findings.edit.gone", &[("id", &id)]),
                );
                return;
            }
        },
    };
    let new_id = app.findings.next_id("F-manual");
    let rec = draft.record(base.as_ref(), new_id, now_ms());
    let Set { triage, poe, note } = draft.set_by_hand();
    let serial = draft.serial;
    app.findings.save_busy = true;
    app.spawn(
        host.findings_save(rec, poe, triage, note),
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
            let was = open.then(|| app.findings.draft.take()).flatten();
            let (draft, selected, tone, words) = settle_save(app, was, result);
            if open {
                app.findings.draft = draft;
                if selected.is_some() {
                    app.findings.selected_id = selected;
                }
            }
            app.toast(tone, words);
            if stored {
                reload(app);
                super::export::changed(app);
            }
        },
    );
}

/// What a save leaves: the form (closed once all is stored; kept and pointed at the stored finding
/// when only its triage failed, so saving again updates it instead of adding a copy), the issue
/// to select, and the toast.
pub(super) fn settle_save(
    app: &App,
    draft: Option<Draft>,
    result: Result<SaveOutcome, String>,
) -> (Option<Draft>, Option<String>, Tone, String) {
    match result {
        Ok(SaveOutcome::Saved(rec)) => (
            None,
            Some(rec.id),
            Tone::Success,
            app.format("findings.edit.saved", &[("title", &rec.title)]),
        ),
        Ok(SaveOutcome::TriageNotSaved(rec, e)) => {
            let draft = draft.map(|d| Draft {
                id: Some(rec.id.clone()),
                ..d
            });
            let words = app.format(
                "findings.edit.saved_partly",
                &[("title", &rec.title), ("error", &e)],
            );
            (draft, Some(rec.id), Tone::Warning, words)
        }
        Err(e) => (
            draft,
            None,
            Tone::Danger,
            app.format("findings.edit.not_saved", &[("error", &e)]),
        ),
    }
}
