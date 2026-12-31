//! The evidence of what is chosen: the exchange it stands on as the shared message pair
//! ([`editor::pair`], as History shows an exchange), which of a finding's exchanges is shown,
//! and the dialog that binds one more.

use weft::kit::Tone;
use weft::{Cx, El};

use super::model::POE_LEVELS;
use super::{OpenMenu, Panel, pick_evidence, reload};
use crate::App;
use crate::panes::editor::pair::{Half, Pair, Which};
use crate::panes::history::{self};
use crate::panes::message::{self, MenuKind, Message};
use ui::{self, form, text as role};

/// One exchange a finding stands on.
pub(super) struct Exchange {
    pub id: i64,
    /// The PoE level it was bound at; `None` for the exchange the finding was raised on.
    pub poe: Option<String>,
    pub note: String,
}

/// The exchanges `issue` stands on: the one it was raised on, then each bound to it.
pub(super) fn exchanges_of(issue: &super::IssueRow) -> Vec<Exchange> {
    issue
        .finding
        .traffic_id
        .map(|id| Exchange {
            id,
            poe: None,
            note: "Exchange the finding was raised on".to_string(),
        })
        .into_iter()
        .chain(issue.evidence.iter().map(|e| Exchange {
            id: e.traffic_id,
            poe: Some(e.poe_level.clone()),
            note: e.note.clone(),
        }))
        .collect()
}

/// The exchange of `issue` at `pick` (the last one when `pick` is past the end).
pub(super) fn exchange_at(issue: &super::IssueRow, pick: usize) -> Option<i64> {
    let all = exchanges_of(issue);
    all.get(pick.min(all.len().saturating_sub(1))).map(|e| e.id)
}

/// The pair of the exchange the evidence on screen is about, `width` wide. `none` says why
/// there is nothing to show when no exchange is asked for.
pub(super) fn exchange_pair(app: &App, cx: &Cx, width: f32, none: &str) -> El<App> {
    let f = &app.findings;
    let want = f.exchange_want;
    let shown = f
        .exchange
        .as_ref()
        .filter(|d| want == Some(d.detail.record.id));
    let failed = f
        .exchange_error
        .as_ref()
        .filter(|(id, _)| want == Some(*id))
        .map(|(_, e)| cx.format("findings.evidence.read_failed", &[("error", e)]));
    let msg = shown.map(|d| Message::from_detail(&d.detail, "Findings"));
    let half = |which: Which| {
        let (reading, model, get): (&str, _, fn(&mut App) -> &mut weft::kit::ContextMenuModel) =
            match which {
                Which::Request => (
                    cx.text("findings.evidence.reading_request"),
                    &f.request_menu,
                    |app| &mut app.findings.request_menu,
                ),
                Which::Response => (
                    cx.text("findings.evidence.reading_response"),
                    &f.response_menu,
                    |app| &mut app.findings.response_menu,
                ),
            };
        let words = if want.is_none() {
            none
        } else if let Some(e) = &failed {
            e.as_str()
        } else if shown.is_some() {
            cx.text("findings.evidence.no_response")
        } else {
            reading
        };
        match (shown, &msg) {
            (Some(d), Some(msg)) => {
                let items = if model.is_open() {
                    message::menu(app, cx, msg, MenuKind::default())
                } else {
                    Vec::new()
                };
                Half::read(&d.view, which, f.exchange_rev, words)
                    .status(history::detail::status_of(
                        cx,
                        &d.detail.record,
                        d.detail.request_body.len(),
                        &history::detail::Timing::default(),
                        which,
                    ))
                    .menu(model, get, items)
            }
            _ => Half::empty(words),
        }
    };
    Pair::new("findings", &f.pair, |app| &mut app.findings.pair)
        .width(width)
        .request(half(Which::Request))
        .response(half(Which::Response))
        .build(app, cx)
        .grow(1.0)
        .h(0.0)
}

/// The label of the exchange `ex` in the chooser: its number, method and path.
fn exchange_label(app: &App, ex: &Exchange) -> String {
    match app.findings.exchanges.get(&ex.id) {
        Some(r) => format!("#{} {} {}", ex.id, r.method, r.path),
        None => format!("#{}", ex.id),
    }
}

/// The Bind button of the evidence of an issue, in the issue list.
fn bind_button(cx: &Cx) -> El<App> {
    ui::button(
        cx,
        "findings-bind",
        cx.text("findings.evidence.bind_exchange"),
        ui::Kind::Quiet,
    )
    .icon(weft::Builtin::Plus)
    .on_press(|app: &mut App, _| app.findings.panel = Some(Panel::Bind))
    .build(cx)
}

/// The evidence of `issue` when no exchange is bound: a section of the detail like its others
/// (title, how many exchanges, Bind in the issue list, and a line saying so). `None` when there
/// is an exchange: `part` shows it.
pub(super) fn empty(cx: &Cx, issue: &super::IssueRow, bind: bool) -> Option<El<App>> {
    if !exchanges_of(issue).is_empty() {
        return None;
    }
    let t = cx.theme();
    let mut actions = vec![
        role::label(
            t,
            cx.plural("findings.count.exchanges", 0.0, &[("count", &0)]),
        )
        .color(t.colors.text_muted)
        .shrink(0.0),
    ];
    let words = if bind {
        actions.push(bind_button(cx));
        cx.text("findings.evidence.bind_by_number")
    } else {
        cx.text("findings.evidence.none_bound")
    };
    Some(super::detail::section(
        cx,
        "findings-evidence",
        cx.text("findings.evidence.title"),
        actions,
        vec![
            role::body(t, words)
                .color(t.colors.text_muted)
                .key("findings-evidence-none"),
        ],
    ))
}

/// The evidence part of `issue` when it stands on an exchange: a strip with the exchange
/// chooser (when it stands on several) and, in the issue list, Bind; the pair of the chosen
/// exchange under it. `None` when no exchange is bound (see `empty`).
pub(super) fn part(
    app: &App,
    cx: &Cx,
    width: f32,
    issue: &super::IssueRow,
    bind: bool,
) -> Option<El<App>> {
    let t = cx.theme();
    let f = &app.findings;
    let all = exchanges_of(issue);
    if all.is_empty() {
        return None;
    }
    let pick = f.evidence_pick.min(all.len() - 1);
    let mut actions = Vec::new();
    if all.len() > 1 {
        actions.push(
            ui::select("findings-evidence-pick", cx.text("findings.evidence.shown"))
                .options(all.iter().map(|e| exchange_label(app, e)))
                .selected(Some(pick))
                .open(f.open_menu == Some(OpenMenu::EvidencePick))
                .on_open(|app: &mut App, open| {
                    app.findings.open_menu = open.then_some(OpenMenu::EvidencePick);
                })
                .on_choose(|app: &mut App, i| {
                    app.findings.open_menu = None;
                    pick_evidence(app, i);
                })
                .max_w(280.0)
                .build(cx),
        );
    }
    if bind {
        actions.push(bind_button(cx));
    }
    let count = cx.plural(
        "findings.count.exchanges",
        all.len() as f64,
        &[("count", &all.len())],
    );
    let strip = ui::part::title_strip(
        t,
        "findings-evidence-strip",
        Some(cx.text("findings.evidence.title")),
        Some(&count),
        all.get(pick)
            .and_then(|e| e.poe.as_ref())
            .map(|p| (format!("PoE {p}"), Tone::Neutral)),
        actions,
    );
    // What a bound exchange proves, in the words it was bound with.
    let note = all
        .get(pick)
        .filter(|e| e.poe.is_some() && !e.note.trim().is_empty())
        .map(|e| {
            ui::strip(cx, "findings-evidence-note").child(
                role::label(t, e.note.clone())
                    .tooltip(e.note.clone())
                    .max_lines(2),
            )
        });
    Some(
        ui::part("findings-evidence")
            .bar(strip)
            .body(note.into_iter().chain([exchange_pair(app, cx, width, "")]))
            .build(t),
    )
}

/// Bind an exchange to the chosen finding: its History number, the PoE level it proves and a
/// note.
pub(super) fn bind_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let f = &app.findings;
    let poe_at = POE_LEVELS
        .iter()
        .position(|&p| p == f.bind_poe_level.as_str())
        .unwrap_or(1);
    let tid = ui::field(
        cx,
        "findings-bind-tid",
        cx.text("findings.evidence.number"),
        f.bind_traffic_id.clone(),
    )
    .placeholder("12")
    .on_change(|app: &mut App, _, v| app.findings.bind_traffic_id = v)
    .on_submit(|app: &mut App, _| bind_evidence(app))
    .build(cx)
    .w_full();
    let poe = ui::select("findings-bind-poe", cx.text("findings.evidence.poe_level"))
        .options(POE_LEVELS.map(|p| format!("PoE {p}")))
        .selected(Some(poe_at))
        .open(f.open_menu == Some(OpenMenu::BindPoe))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::BindPoe);
        })
        .on_choose(|app: &mut App, i| {
            app.findings.open_menu = None;
            if let Some(&p) = POE_LEVELS.get(i) {
                app.findings.bind_poe_level = p.to_string();
            }
        })
        .build(cx);
    let note = ui::field(
        cx,
        "findings-bind-note",
        cx.text("findings.evidence.note"),
        f.bind_note.clone(),
    )
    .placeholder(cx.text("findings.evidence.note_hint"))
    .on_change(|app: &mut App, _, v| app.findings.bind_note = v)
    .on_submit(|app: &mut App, _| bind_evidence(app))
    .build(cx)
    .w_full();
    ui::dialog(
        "findings-bind-dialog",
        cx.text("findings.evidence.bind_title"),
    )
    .field(form::field(
        cx,
        "findings-bind-tid-field",
        cx.text("findings.evidence.number"),
        tid,
    ))
    .field(form::field(
        cx,
        "findings-bind-poe-field",
        cx.text("findings.field.poe_level"),
        poe,
    ))
    .field(form::field(
        cx,
        "findings-bind-note-field",
        cx.text("ui.note"),
        note,
    ))
    .focus("findings-bind-tid:input")
    .primary(cx.text("findings.evidence.bind"), |app: &mut App, _| {
        bind_evidence(app)
    })
    .on_dismiss(|app: &mut App, _| {
        app.findings.panel = None;
        app.findings.open_menu = None;
    })
    .build(cx)
}

pub(super) fn bind_evidence(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(finding_id) = app.findings.selected_id.clone() else {
        return;
    };
    let Ok(tid) = app.findings.bind_traffic_id.trim().parse::<i64>() else {
        app.toast(Tone::Warning, app.text("findings.evidence.bad_id"));
        return;
    };
    if tid <= 0 {
        app.toast(Tone::Warning, app.text("findings.evidence.id_positive"));
        return;
    }
    let poe = app.findings.bind_poe_level.clone();
    let note = {
        let trimmed = app.findings.bind_note.trim();
        if trimmed.is_empty() {
            "Captured traffic proof".to_string()
        } else {
            trimmed.to_string()
        }
    };
    app.spawn(
        host.findings_bind_evidence(finding_id, tid, poe, note),
        |app, _, result| match result {
            Ok(rec) => {
                app.findings.bind_note.clear();
                app.findings.panel = None;
                app.toast(
                    Tone::Success,
                    app.format(
                        "findings.evidence.bound",
                        &[("id", &rec.traffic_id), ("level", &rec.poe_level)],
                    ),
                );
                reload(app);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("findings.evidence.bind_failed", &[("error", &e)]),
            ),
        },
    );
}
