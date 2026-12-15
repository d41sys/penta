//! Findings pane: verified & candidate issues with PoE evidence, triage, lanes (candidate,
//! exploited, refuted), one-click HTTP retest with its verdict history, remediation SLA due
//! dates and MTTR, the exploitation queue, live Passive Security Scanner alerts with promotion,
//! the Coverage ledger, and secret-redacted multi-format report export (`HTML`, `PDF`,
//! `Markdown`, `JSON`, `CSV`, `SARIF`, attestation).
//!
//! Issues is master-detail: one toolbar row, the issue table, then the chosen issue's detail in
//! sections (Description, Evidence, Reproduction, Remediation, Notes), edited through a form.
//! The exploitation queue lists open candidates by OWASP Top 10 class, most severe first.
//!
//! Other panes open findings through [`record_issue`], [`show_finding`] and
//! [`show_passive_alert`].

mod host;
mod model;

use std::collections::{HashMap, HashSet};

use penta_agent::CANONICAL_COVERAGE_OUTCOMES;
use penta_core::{
    CoverageEntryRecord, EventKind, FindingLane, FindingRecord, PassiveAlertRecord, SlaPolicy,
    TrafficRecord, WorkspaceEvent, lookup_living_remediation,
};
use weft::kit::{CodeEditor, ContextMenu, ContextMenuModel, MenuOption, Tone};
use weft::{
    Act, Align, Builtin, ContextEvent, Cursor, Cx, El, Role, TextAlign, col, el, row, wrap_row,
};

use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::panes::dashboard::utc_stamp;
use crate::panes::message::{self, MenuKind, Message, Part};
use crate::panes::refresh::{Due, Refresh};
use crate::ui::{
    self, FadeScroll, Item, Kind, Size, Tokens, color, form, grid, space, text as role, text_w,
};
use host::SaveOutcome;

pub(crate) use model::{
    DAY_MS, IssueRow, Mttr, WeekCount, load_issue_rows, mttr_by_severity, weekly_trend,
};
use model::{
    ExportFormat, FindingsTab, POE_LEVELS, RedactedExport, SEVERITIES, TRIAGE_STATES,
    exploitation_queue, extract_request_from_poc, filter_issues, filter_passive_alerts,
    lane_bucket, severity_bucket, sla_days, triage_bucket, triage_label, validate_coverage_entry,
    with_sla_days,
};
#[cfg(test)]
use model::{promote_passive_alert_in_store, render_redacted_export, validated_report_path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenMenu {
    EditSeverity,
    EditStatus,
    EditPoe,
    BindPoe,
    CovOutcome,
    ExportFormat,
}

/// The toolbar panel that is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Panel {
    Filter,
    Columns,
    Sla,
}

/// What another pane asked to be shown, kept until the findings have loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reveal {
    Finding(String),
    PassiveAlert(i64),
}

/// A finding being written (`id` `None`) or edited, as the form holds it.
#[derive(Clone, Debug, Default, PartialEq)]
struct Draft {
    id: Option<String>,
    title: String,
    /// Index into [`SEVERITIES`].
    severity: usize,
    cwe: String,
    host: String,
    summary: String,
    poc: String,
    /// Index into [`TRIAGE_STATES`].
    status: usize,
    /// Index into [`POE_LEVELS`].
    poe: usize,
    note: String,
    /// The recorded exchange the finding is raised on: its request/response evidence.
    traffic_id: Option<i64>,
}

impl Draft {
    fn new_finding() -> Draft {
        Draft {
            severity: 2,
            poe: 1,
            ..Draft::default()
        }
    }

    /// A new finding on the request `msg`: its URL and host, and its exchange as evidence.
    fn from_message(msg: &Message) -> Draft {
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

    fn of(issue: &IssueRow) -> Draft {
        let f = &issue.finding;
        Draft {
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
    fn record(&self, base: Option<&FindingRecord>, new_id: String, now: i64) -> FindingRecord {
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

/// A column of the issue table. The title column takes the room the others leave.
struct Col {
    id: &'static str,
    title: &'static str,
    w: f32,
    numeric: bool,
}

const COLS: [Col; 8] = [
    Col {
        id: "severity",
        title: "Severity",
        w: 96.0,
        numeric: false,
    },
    Col {
        id: "title",
        title: "Title",
        w: 0.0,
        numeric: false,
    },
    Col {
        id: "host",
        title: "Host",
        w: 184.0,
        numeric: false,
    },
    Col {
        id: "cwe",
        title: "CWE",
        w: 96.0,
        numeric: false,
    },
    Col {
        id: "lane",
        title: "Lane",
        w: 104.0,
        numeric: false,
    },
    Col {
        id: "status",
        title: "Status",
        w: 112.0,
        numeric: false,
    },
    Col {
        id: "due",
        title: "Due",
        w: 104.0,
        numeric: true,
    },
    Col {
        id: "updated",
        title: "Updated",
        w: 136.0,
        numeric: true,
    },
];
const NCOLS: usize = COLS.len();
const TITLE_COL: usize = 1;
const DEFAULT_COLS: [bool; NCOLS] = [true, true, true, false, true, true, true, false];
/// The columns that give way, in order, when the title would get less than its least width.
const YIELDING_COLS: [usize; 5] = [3, 7, 2, 6, 5];
const TITLE_MIN_W: f32 = 200.0;
/// The checkbox column: the inset, the box, a cell's padding.
const CHECK_W: f32 = 44.0;

/// The columns drawn in `width`: `(column, width)`, the title taking what the others leave.
fn fit_columns(shown: &[bool; NCOLS], width: f32) -> Vec<(usize, f32)> {
    let mut on = *shown;
    on[TITLE_COL] = true;
    let fixed = |on: &[bool; NCOLS]| -> f32 {
        CHECK_W
            + COLS
                .iter()
                .zip(on)
                .filter(|(_, o)| **o)
                .map(|(c, _)| c.w)
                .sum::<f32>()
    };
    for drop in YIELDING_COLS {
        if width - fixed(&on) >= TITLE_MIN_W {
            break;
        }
        on[drop] = false;
    }
    let title_w = (width - fixed(&on)).max(TITLE_MIN_W);
    (0..COLS.len())
        .filter(|&i| on[i])
        .map(|i| (i, if i == TITLE_COL { title_w } else { COLS[i].w }))
        .collect()
}

pub struct State {
    tab: FindingsTab,
    open_menu: Option<OpenMenu>,
    panel: Option<Panel>,
    issues: Vec<IssueRow>,
    passive_alerts: Vec<PassiveAlertRecord>,
    coverage: Vec<CoverageEntryRecord>,
    /// The recorded exchanges the issues point at, by id.
    exchanges: HashMap<i64, TrafficRecord>,
    severities: [bool; 5],
    states: [bool; 5],
    lanes: [bool; 3],
    columns: [bool; NCOLS],
    /// The workspace's remediation SLA, as stored.
    sla: SlaPolicy,
    /// The SLA panel's day fields, in [`SEVERITIES`] order, while it is open.
    sla_fields: [String; 5],
    /// What another pane asked to show before the findings had loaded.
    reveal: Option<Reveal>,
    issues_search: String,
    passive_search: String,
    selected_id: Option<String>,
    selected_alert: Option<i64>,
    checked: HashSet<String>,
    /// The form open in the detail, when one is.
    draft: Option<Draft>,
    save_busy: bool,
    // Evidence binding draft
    bind_traffic_id: String,
    bind_poe_level: String,
    bind_note: String,
    retest_busy: bool,
    // The row menus
    issue_menu: ContextMenuModel,
    issue_menu_row: Option<String>,
    message_menu: ContextMenuModel,
    menu_message: Option<Message>,
    // Coverage ledger draft
    cov_surface: String,
    cov_risk: String,
    cov_outcome: String,
    cov_reason: String,
    // Export state
    export_format: ExportFormat,
    export_preview: Option<RedactedExport>,
    /// The issue list's share of the issues body (its width beside the detail, its height over it).
    issues_split: ui::SplitState,
    /// The passive table's share of the height over the chosen alert.
    passive_split: ui::SplitState,
    export_filename: String,
    export_busy: bool,
    /// Number of the last render asked for; only its result is shown.
    export_seq: u64,
    last_saved_path: Option<String>,
    // Lifecycle
    next_seq: u64,
    loaded: bool,
    loading: bool,
    pub(crate) refresh: Refresh,
    load_error: Option<String>,
    pending_reload: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            tab: FindingsTab::Issues,
            open_menu: None,
            panel: None,
            issues: Vec::new(),
            passive_alerts: Vec::new(),
            coverage: Vec::new(),
            exchanges: HashMap::new(),
            severities: [true; 5],
            states: [true; 5],
            lanes: [true; 3],
            columns: DEFAULT_COLS,
            sla: SlaPolicy::default(),
            sla_fields: Default::default(),
            reveal: None,
            issues_search: String::new(),
            passive_search: String::new(),
            selected_id: None,
            selected_alert: None,
            checked: HashSet::new(),
            draft: None,
            save_busy: false,
            bind_traffic_id: "1".to_string(),
            bind_poe_level: "L2".to_string(),
            bind_note: String::new(),
            retest_busy: false,
            issue_menu: ContextMenuModel::new(),
            issue_menu_row: None,
            message_menu: ContextMenuModel::new(),
            menu_message: None,
            cov_surface: String::new(),
            cov_risk: "Authorization (IDOR)".to_string(),
            cov_outcome: "no_issue_found".to_string(),
            cov_reason: String::new(),
            export_format: ExportFormat::Html,
            export_preview: None,
            issues_split: ui::SplitState::new(0.5),
            passive_split: ui::SplitState::new(0.7),
            export_filename: ExportFormat::Html.default_filename(now_ms()),
            export_busy: false,
            export_seq: 0,
            last_saved_path: None,
            next_seq: 0,
            loaded: false,
            loading: false,
            refresh: Refresh::default(),
            load_error: None,
            pending_reload: false,
        }
    }
}

impl State {
    /// Starts a render of `format`; returns the number its result must carry.
    fn begin_export(&mut self, format: ExportFormat, now: i64) -> u64 {
        if self.export_format != format {
            // Another format's preview must not be copied or saved under this one's name.
            self.export_preview = None;
        }
        self.export_format = format;
        self.export_filename = format.default_filename(now);
        self.export_busy = true;
        self.export_seq += 1;
        self.export_seq
    }

    /// Takes the result of render `seq`; a render asked for since makes it stale.
    fn finish_export(
        &mut self,
        seq: u64,
        result: Result<RedactedExport, String>,
    ) -> Result<(), String> {
        if seq != self.export_seq {
            return Ok(());
        }
        self.export_busy = false;
        self.export_preview = Some(result?);
        Ok(())
    }

    /// The preview of the format chosen now, the only one Copy and Save may use.
    fn current_export(&self) -> Option<&RedactedExport> {
        self.export_preview
            .as_ref()
            .filter(|p| p.format == self.export_format)
    }

    /// The id of the finding chosen in the list (Notes attach to it).
    pub(crate) fn selected_finding(&self) -> Option<&str> {
        self.selected_id.as_deref()
    }

    fn selected_issue(&self) -> Option<&IssueRow> {
        let id = self.selected_id.as_deref()?;
        self.issues.iter().find(|i| i.finding.id == id)
    }

    /// How many filter groups hide something.
    fn active_filters(&self) -> usize {
        usize::from(self.severities.contains(&false))
            + usize::from(self.states.contains(&false))
            + usize::from(self.lanes.contains(&false))
    }

    fn next_id(&mut self, prefix: &str) -> String {
        self.next_seq = self.next_seq.saturating_add(1);
        format!("{prefix}-{}-{}", now_ms(), self.next_seq)
    }
}

// ---- Lifecycle & live events -------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.findings.loaded && !app.findings.loading {
        reload(app);
    } else if app.findings.refresh.opened() {
        read_again(app);
    }
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if matches!(
        ev.kind,
        EventKind::FindingCandidate
            | EventKind::FindingVerified
            | EventKind::TrafficExchangeCaptured
            | EventKind::SecretLeakDetected
    ) {
        on_lag(app);
    }
}

/// What an event that outdates the findings does: read it again at once, a little later, or when
/// it is next on screen (`panes::refresh`).
pub fn on_lag(app: &mut App) {
    if !app.findings.loaded {
        return;
    }
    match app
        .findings
        .refresh
        .outdated(app.pane_visible(Pane::Findings))
    {
        Due::Now => read_again(app),
        Due::Later(wait) => app.spawn(
            async move { tokio::time::sleep(wait).await },
            |app, _, ()| read_again(app),
        ),
        Due::Never => {}
    }
}

fn read_again(app: &mut App) {
    if app.findings.loading {
        app.findings.pending_reload = true;
    } else {
        reload(app);
    }
}

pub fn reload(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.findings.loading = true;
    app.findings.pending_reload = false;
    app.findings.refresh.started();
    app.spawn(host.findings_load(), |app, _, result| {
        app.findings.loading = false;
        app.findings.loaded = true;
        match result {
            Ok(snap) => {
                let f = &mut app.findings;
                f.load_error = None;
                f.issues = snap.issues;
                f.passive_alerts = snap.passive_alerts;
                f.coverage = snap.coverage;
                f.exchanges = snap.exchanges;
                f.sla = snap.sla;
                let valid_ids: HashSet<&str> =
                    f.issues.iter().map(|i| i.finding.id.as_str()).collect();
                f.checked.retain(|id| valid_ids.contains(id.as_str()));
                let keep_sel = f
                    .selected_id
                    .as_deref()
                    .is_some_and(|id| valid_ids.contains(id));
                if !keep_sel {
                    f.selected_id = f.issues.first().map(|i| i.finding.id.clone());
                }
                if f.selected_alert
                    .is_some_and(|id| !f.passive_alerts.iter().any(|a| a.id == id))
                {
                    f.selected_alert = None;
                }
            }
            Err(e) => app.findings.load_error = Some(e),
        }
        if app.findings.load_error.is_none()
            && let Some(reveal) = app.findings.reveal.take()
        {
            apply_reveal(app, reveal);
        }
        if app.findings.pending_reload {
            app.findings.pending_reload = false;
            on_lag(app);
        }
    });
}

// ---- Entry points for other panes --------------------------------------------------------

/// Open Findings with the new-finding form filled from the request `msg`: its URL, host and
/// exchange as evidence, in the candidate lane.
pub fn record_issue(app: &mut App, act: &mut Act, msg: &Message) {
    if app.tool_host().is_none() {
        return;
    }
    app.findings.tab = FindingsTab::Issues;
    app.findings.panel = None;
    app.findings.open_menu = None;
    app.findings.draft = Some(Draft::from_message(msg));
    app.open_pane(act, Pane::Findings);
}

/// Open Findings on the issue `id` and select it.
pub fn show_finding(app: &mut App, act: &mut Act, id: &str) {
    reveal(app, act, Reveal::Finding(id.to_string()));
}

/// Open Findings on the passive alert `alert_id` and select it.
pub fn show_passive_alert(app: &mut App, act: &mut Act, alert_id: i64) {
    reveal(app, act, Reveal::PassiveAlert(alert_id));
}

fn reveal(app: &mut App, act: &mut Act, what: Reveal) {
    if app.tool_host().is_none() {
        return;
    }
    app.findings.panel = None;
    app.findings.open_menu = None;
    app.findings.tab = match what {
        Reveal::Finding(_) => FindingsTab::Issues,
        Reveal::PassiveAlert(_) => FindingsTab::PassiveAlerts,
    };
    if app.findings.loaded && !app.findings.loading {
        apply_reveal(app, what);
    } else {
        // The load's result shows the row.
        app.findings.reveal = Some(what);
        if !app.findings.loading {
            reload(app);
        }
    }
    app.open_pane(act, Pane::Findings);
}

/// Select what `what` names in the loaded findings, or say it is not there.
fn apply_reveal(app: &mut App, what: Reveal) {
    let f = &mut app.findings;
    match what {
        Reveal::Finding(id) => {
            if f.issues.iter().any(|i| i.finding.id == id) {
                // Shown even when the filter or the search would hide it.
                f.severities = [true; 5];
                f.states = [true; 5];
                f.lanes = [true; 3];
                f.issues_search.clear();
                select_issue(app, id);
            } else {
                app.toast(
                    Tone::Warning,
                    format!("Finding {id} is not in this workspace."),
                );
            }
        }
        Reveal::PassiveAlert(aid) => {
            if f.passive_alerts.iter().any(|a| a.id == aid) {
                f.passive_search.clear();
                f.selected_alert = Some(aid);
            } else {
                app.toast(
                    Tone::Warning,
                    format!("Passive alert #{aid} is not among the latest 500 alerts."),
                );
            }
        }
    }
}

// ---- Actions -----------------------------------------------------------------------------

fn select_issue(app: &mut App, id: String) {
    if app.findings.selected_id.as_deref() != Some(id.as_str()) {
        app.findings.draft = None;
        app.findings.open_menu = None;
    }
    app.findings.selected_id = Some(id);
}

fn set_panel(app: &mut App, panel: Panel, open: bool) {
    app.findings.panel = open.then_some(panel);
}

fn new_finding(app: &mut App) {
    app.findings.tab = FindingsTab::Issues;
    app.findings.draft = Some(Draft::new_finding());
    app.findings.open_menu = None;
}

fn edit_selected(app: &mut App) {
    if let Some(issue) = app.findings.selected_issue() {
        app.findings.draft = Some(Draft::of(issue));
        app.findings.open_menu = None;
    }
}

fn edit_draft(app: &mut App, f: impl FnOnce(&mut Draft)) {
    if let Some(d) = app.findings.draft.as_mut() {
        f(d);
    }
}

fn save_draft(app: &mut App) {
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
    let base = draft
        .id
        .as_deref()
        .and_then(|id| app.findings.issues.iter().find(|i| i.finding.id == id))
        .map(|i| i.finding.clone());
    let new_id = app.findings.next_id("F-manual");
    let rec = draft.record(base.as_ref(), new_id, now_ms());
    let poe = POE_LEVELS[draft.poe.min(POE_LEVELS.len() - 1)].to_string();
    let status = TRIAGE_STATES[draft.status.min(TRIAGE_STATES.len() - 1)].to_string();
    app.findings.save_busy = true;
    app.spawn(
        host.findings_save(rec, poe, status, draft.note.trim().to_string()),
        |app, _, result| {
            app.findings.save_busy = false;
            let stored = result.is_ok();
            let (draft, selected, tone, words) = settle_save(app.findings.draft.take(), result);
            app.findings.draft = draft;
            if selected.is_some() {
                app.findings.selected_id = selected;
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
fn settle_save(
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

fn set_triage(app: &mut App, ids: Vec<String>, state: &'static str) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if ids.is_empty() {
        return;
    }
    app.spawn(
        host.findings_set_triage_state(ids, state.to_string()),
        move |app, _, result| match result {
            Ok(changed) => {
                let noun = if changed == 1 { "issue" } else { "issues" };
                app.toast(
                    Tone::Success,
                    format!("Marked {changed} {noun} {}.", triage_label(state)),
                );
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Triage failed: {e}")),
        },
    );
}

fn bulk_triage(app: &mut App, state: &'static str) {
    let ids: Vec<String> = app.findings.checked.iter().cloned().collect();
    set_triage(app, ids, state);
}

fn set_lane(app: &mut App, ids: Vec<String>, lane: FindingLane) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if ids.is_empty() {
        return;
    }
    app.spawn(
        host.findings_set_lane(ids, lane),
        move |app, _, result| match result {
            Ok(changed) => {
                let noun = if changed == 1 { "issue" } else { "issues" };
                app.toast(
                    Tone::Success,
                    format!(
                        "Moved {changed} {noun} to {}.",
                        lane.label().to_ascii_lowercase()
                    ),
                );
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Lane not changed: {e}")),
        },
    );
}

fn bulk_lane(app: &mut App, lane: FindingLane) {
    let ids: Vec<String> = app.findings.checked.iter().cloned().collect();
    set_lane(app, ids, lane);
}

/// Open the SLA panel, its fields filled from the stored policy.
fn open_sla_panel(app: &mut App) {
    app.findings.sla_fields = sla_fields_of(&app.findings.sla);
    set_panel(app, Panel::Sla, true);
}

/// The SLA panel's day fields for `sla`, in [`SEVERITIES`] order.
fn sla_fields_of(sla: &SlaPolicy) -> [String; 5] {
    std::array::from_fn(|i| sla_days(sla, SEVERITIES[i]).to_string())
}

/// The SLA the panel's fields name, or the first field that is not a whole number of days.
fn sla_from_fields(base: SlaPolicy, fields: &[String; 5]) -> Result<SlaPolicy, String> {
    let mut policy = base;
    for (i, raw) in fields.iter().enumerate() {
        let days = raw
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|d| (1..=3650).contains(d))
            .ok_or_else(|| {
                format!(
                    "{} needs a whole number of days from 1 to 3650.",
                    SEVERITIES[i]
                )
            })?;
        policy = with_sla_days(policy, i, days);
    }
    Ok(policy)
}

/// Close the SLA panel, storing its days when they changed.
fn close_sla_panel(app: &mut App) {
    app.findings.panel = None;
    let policy = match sla_from_fields(app.findings.sla, &app.findings.sla_fields) {
        Ok(p) => p,
        Err(e) => {
            app.toast(Tone::Warning, format!("Remediation SLA not saved: {e}"));
            return;
        }
    };
    if policy == app.findings.sla {
        return;
    }
    let Some(host) = app.host.clone() else {
        return;
    };
    let before = app.findings.sla;
    app.findings.sla = policy;
    app.spawn(host.findings_save_sla(policy), move |app, _, result| {
        if let Err(e) = result {
            app.findings.sla = before;
            app.toast(Tone::Danger, format!("Remediation SLA not saved: {e}"));
        }
    });
}

fn delete_issues(app: &mut App, ids: Vec<String>) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if ids.is_empty() {
        return;
    }
    app.spawn(host.findings_delete(ids), |app, _, result| match result {
        Ok(deleted) => {
            app.findings.checked.clear();
            app.findings.draft = None;
            let noun = if deleted == 1 { "issue" } else { "issues" };
            app.toast(Tone::Success, format!("Deleted {deleted} {noun}."));
            reload(app);
        }
        Err(e) => app.toast(Tone::Danger, format!("Delete failed: {e}")),
    });
}

fn bulk_delete(app: &mut App) {
    let ids: Vec<String> = app.findings.checked.iter().cloned().collect();
    delete_issues(app, ids);
}

fn bind_evidence(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(finding_id) = app.findings.selected_id.clone() else {
        return;
    };
    let Ok(tid) = app.findings.bind_traffic_id.trim().parse::<i64>() else {
        app.toast(Tone::Warning, "Enter a valid numeric traffic ID.");
        return;
    };
    if tid <= 0 {
        app.toast(Tone::Warning, "Traffic ID must be a positive integer.");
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
                app.toast(
                    Tone::Success,
                    format!(
                        "Bound traffic #{} ({}) as evidence.",
                        rec.traffic_id, rec.poe_level
                    ),
                );
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to bind evidence: {e}")),
        },
    );
}

fn retest_selected(app: &mut App) {
    if let Some(id) = app.findings.selected_id.clone() {
        retest(app, id);
    }
}

/// Replay the finding `finding_id`; the store records the verdict, a `fixed` verdict closing
/// the finding and a `reproduced` one moving it to the exploited lane.
fn retest(app: &mut App, finding_id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.findings.retest_busy {
        return;
    }
    app.findings.retest_busy = true;
    app.spawn(host.findings_retest(finding_id), |app, _, result| {
        app.findings.retest_busy = false;
        match result {
            Ok(rt) => {
                let tone = match rt.verdict.as_str() {
                    "fixed" => Tone::Success,
                    "reproduced" => Tone::Danger,
                    _ => Tone::Warning,
                };
                app.toast(tone, format!("Retest {}: {}", rt.verdict, rt.summary));
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Retest failed: {e}")),
        }
    });
}

fn promote_passive(app: &mut App, alert_id: i64) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(
        host.findings_promote_passive(alert_id),
        |app, _, result| match result {
            Ok((rec, created)) => {
                app.toast(
                    Tone::Success,
                    if created {
                        format!("Promoted {} to Findings ({}).", rec.title, rec.id)
                    } else {
                        format!("Linked passive alert to existing finding {}.", rec.id)
                    },
                );
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Promote failed: {e}")),
        },
    );
}

fn add_coverage(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let id = app.findings.next_id("cov");
    let entry = match validate_coverage_entry(
        id,
        app.findings.cov_surface.clone(),
        app.findings.cov_risk.clone(),
        &app.findings.cov_outcome,
        String::new(),
        if app.findings.cov_reason.trim().is_empty() {
            "Verified manually".to_string()
        } else {
            app.findings.cov_reason.clone()
        },
    ) {
        Ok(rec) => rec,
        Err(err) => {
            app.toast(Tone::Warning, err);
            return;
        }
    };
    app.spawn(
        host.findings_upsert_coverage(entry),
        |app, _, result| match result {
            Ok(saved) => {
                app.findings.cov_surface.clear();
                app.findings.cov_reason.clear();
                app.toast(
                    Tone::Success,
                    format!("Recorded coverage for {}.", saved.surface),
                );
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Coverage save failed: {e}")),
        },
    );
}

fn generate_export(app: &mut App, format: ExportFormat) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let seq = app.findings.begin_export(format, now_ms());
    app.spawn(
        host.findings_generate_export(format),
        move |app, _, result| {
            let result = result.map_err(|e| e.to_string());
            if let Err(e) = app.findings.finish_export(seq, result) {
                app.toast(Tone::Danger, format!("Export failed: {e}"));
            }
        },
    );
}

fn open_export(app: &mut App) {
    app.findings.tab = FindingsTab::Export;
    if app.findings.current_export().is_none() {
        let fmt = app.findings.export_format;
        generate_export(app, fmt);
    }
}

fn copy_export(app: &mut App, act: &mut Act) {
    let Some(preview) = app.findings.current_export() else {
        return;
    };
    act.copy(preview.content.clone());
    let msg = format!("Copied redacted export ({} bytes).", preview.content.len());
    app.toast(Tone::Success, msg);
}

fn save_export_file(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(preview) = app.findings.current_export() else {
        app.toast(Tone::Warning, "Generate an export preview first.");
        return;
    };
    let file_name = app.findings.export_filename.trim().to_string();
    let content = preview.content.clone();
    app.spawn(
        host.findings_save_report(file_name, content),
        |app, _, result| match result {
            Ok(path) => {
                app.findings.last_saved_path = Some(path.clone());
                app.toast(Tone::Success, format!("Saved redacted report to {path}"));
            }
            Err(e) => app.toast(Tone::Danger, format!("Save report failed: {e}")),
        },
    );
}

/// The message menu on `msg`, at the pointer.
fn open_message_menu(app: &mut App, msg: Message, ev: ContextEvent) {
    app.findings.menu_message = Some(msg);
    app.findings.message_menu.open_at(ev.at);
}

/// The message of a recorded exchange the snapshot holds, or one the menu reads on use.
fn exchange_message(exchanges: &HashMap<i64, TrafficRecord>, id: i64) -> Message {
    match exchanges.get(&id) {
        Some(r) => Message::from_record(r, "Findings"),
        None => Message {
            url: format!("Exchange #{id}"),
            record: Some(id),
            source: "Findings".to_string(),
            ..Message::default()
        },
    }
}

/// A passive alert's exchange, when it has one.
fn alert_message(alert: &PassiveAlertRecord) -> Option<Message> {
    let id = alert.traffic_id?;
    Some(Message {
        url: format!("{}{}", alert.host, alert.path),
        host: alert.host.clone(),
        record: Some(id),
        source: "Findings".to_string(),
        ..Message::default()
    })
}

// ---- Helpers -----------------------------------------------------------------------------

fn severity_tone(sev: &str) -> Tone {
    match severity_bucket(sev) {
        0 | 1 => Tone::Danger,
        2 => Tone::Warning,
        3 => Tone::Accent,
        _ => Tone::Neutral,
    }
}

fn lane_tone(lane: FindingLane) -> Tone {
    match lane {
        FindingLane::Exploited => Tone::Danger,
        FindingLane::Candidate => Tone::Neutral,
        FindingLane::Refuted => Tone::Success,
    }
}

/// An open finding's due day under `sla`, and whether it has passed at `now`.
fn due_of(issue: &IssueRow, sla: &SlaPolicy, now: i64) -> Option<(String, bool)> {
    let due = issue.due_ms(sla)?;
    let day: String = utc_stamp(due).chars().take(10).collect();
    Some((day, now > due))
}

/// "Overdue by 3 days" or "Due in 12 days".
fn due_words(issue: &IssueRow, sla: &SlaPolicy, now: i64) -> Option<String> {
    let due = issue.due_ms(sla)?;
    let days = (due - now).abs() / DAY_MS;
    let span = plural(usize::try_from(days).unwrap_or(0), "day", "days");
    Some(if now > due {
        format!("Overdue by {span}")
    } else {
        format!("Due in {span}")
    })
}

fn verdict_tone(verdict: &str) -> Tone {
    match verdict {
        "fixed" => Tone::Success,
        "reproduced" => Tone::Danger,
        _ => Tone::Warning,
    }
}

fn coverage_tone(outcome: &str) -> Tone {
    match outcome.trim().to_ascii_lowercase().as_str() {
        "reported" => Tone::Danger,
        "needs_followup" => Tone::Warning,
        "no_issue_found" => Tone::Success,
        _ => Tone::Neutral,
    }
}

fn button_w(t: &weft::Theme, label: &str) -> f32 {
    let tk = Tokens::of(t);
    text_w(tk.text.label.size, label) + 2.0 * space::MD + space::XS
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A region: its title and body on the inset, parted from its neighbours by space.
fn region(cx: &Cx, key: &str, title: &str, trailing: Vec<El<App>>, body: Vec<El<App>>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(key)
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(
            row()
                .w_full()
                .min_h(tk.control_h)
                .gap(tk.gap)
                .align(Align::Center)
                .child(role::body_strong(t, title).role(Role::Heading).min_w(0.0))
                .child(el().grow(1.0))
                .children(trailing),
        )
        .children(body)
}

/// A labelled value of the Notes section: the label, then the value in mono.
fn fact(t: &weft::Theme, label: &str, value: String) -> El<App> {
    row()
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(role::label(t, label).w(112.0).shrink(0.0))
        .child(role::data(t, value.clone()).tooltip(value).min_w(0.0))
}

/// A grid head: `cells` are `(label, width, numeric)`, the first column's words on the inset.
fn grid_head(
    t: &weft::Theme,
    lead: Option<El<App>>,
    cells: impl IntoIterator<Item = (&'static str, f32, bool)>,
) -> El<App> {
    let ink = grid::Ink::of(t);
    let mut head = row()
        .role(Role::Row)
        .w_full()
        .h(ink.row_h)
        .shrink(0.0)
        .align(Align::Center);
    let mut d = 0;
    if let Some(lead) = lead {
        head = head.child(grid::cell(&ink, 0, CHECK_W, Some(lead)));
        d = 1;
    }
    for (label, w, numeric) in cells {
        head = head.child(grid::header_cell(&ink, d, w, label, numeric));
        d += 1;
    }
    head.child(
        el().absolute()
            .left(0.0)
            .right(0.0)
            .bottom(0.0)
            .h(1.0)
            .fill(ink.line),
    )
}

/// Sans words of a cell (names, titles): the cell's width, then "…".
fn cell_words(t: &weft::Theme, s: impl Into<String>) -> El<App> {
    let s = s.into();
    role::label(t, s.clone())
        .color(t.colors.text_body)
        .tooltip(s)
        .w(0.0)
        .grow(1.0)
}

/// Loading, error or empty: what stands in a region's place, `None` when it has rows.
fn issues_placeholder(app: &App, cx: &Cx) -> Option<El<App>> {
    let f = &app.findings;
    if let Some(err) = &f.load_error {
        return Some(ui::empty_state(
            cx,
            "findings-load-error",
            "Findings did not load",
            Some(err.as_str()),
            Some(
                ui::button(cx, "findings-retry", "Try again", Kind::Quiet)
                    .icon(Builtin::Refresh)
                    .on_press(|app: &mut App, _| reload(app))
                    .build(cx),
            ),
        ));
    }
    if !f.loaded {
        return Some(ui::empty_state(
            cx,
            "findings-loading",
            "Loading findings…",
            None,
            None,
        ));
    }
    None
}

// ---- View --------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections(
        "findings-tabs",
        FindingsTab::ALL.map(FindingsTab::label),
        FindingsTab::ALL
            .iter()
            .position(|&x| x == app.findings.tab)
            .unwrap_or(0),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.findings.open_menu = None;
    app.findings.panel = None;
    if let Some(&tab) = FindingsTab::ALL.get(index) {
        app.findings.tab = tab;
        if tab == FindingsTab::Export {
            open_export(app);
        }
    }
}

/// The island header's actions (`panes::header_actions`): New finding, Remediation SLA and
/// Refresh.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let f = &app.findings;
    let mut out = Vec::new();
    if f.tab == FindingsTab::Issues {
        out.push(
            ui::chrome_button("findings-new", "New finding", Builtin::Plus)
                .disabled(f.draft.as_ref().is_some_and(|d| d.id.is_none()))
                .on_press(|app: &mut App, _| new_finding(app))
                .build(cx)
                .tooltip("New finding"),
        );
    }
    if matches!(f.tab, FindingsTab::Issues | FindingsTab::Queue) {
        let open = f.panel == Some(Panel::Sla);
        out.push(
            ui::chrome_button("findings-sla", "Remediation SLA", Builtin::Settings)
                .on_press(move |app: &mut App, _| {
                    if open {
                        close_sla_panel(app);
                    } else {
                        open_sla_panel(app);
                    }
                })
                .build(cx)
                .tooltip("Remediation SLA"),
        );
    }
    out.push(
        ui::chrome_button("findings-refresh", "Refresh", Builtin::Refresh)
            .disabled(f.loading)
            .on_press(|app: &mut App, _| reload(app))
            .build(cx)
            .tooltip("Refresh"),
    );
    out
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Findings);
    let size = Size::of(width);
    let body = match app.findings.tab {
        FindingsTab::Issues => issues_view(app, cx, size, width),
        FindingsTab::Queue => queue_view(app, cx, width),
        FindingsTab::PassiveAlerts => passive_view(app, cx, width),
        FindingsTab::Coverage => coverage_view(app, cx, size, width),
        FindingsTab::Export => export_view(app, cx, size, width),
    };
    col()
        .key("findings-pane")
        .w_full()
        .h_full()
        .child(body)
        .children((app.findings.panel == Some(Panel::Sla)).then(|| sla_panel(app, cx)))
}

/// The remediation SLA: days to fix per severity, stored per workspace, with the MTTR so far.
fn sla_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    let mttr = mttr_by_severity(&f.issues);
    let mut panel = ui::popover_panel("findings-sla-panel", "findings-sla", "Remediation SLA")
        .child(
            role::body(
                t,
                "Days to fix an open finding, counted from when it was raised.",
            )
            .color(t.colors.text_muted),
        );
    for (i, name) in SEVERITIES.iter().enumerate() {
        let key = format!("findings-sla-{}", name.to_ascii_lowercase());
        let field = ui::field(
            cx,
            &key,
            &format!("{name} SLA days"),
            f.sla_fields[i].clone(),
        )
        .placeholder("Days")
        .on_change(move |app: &mut App, _, v| {
            if let Some(slot) = app.findings.sla_fields.get_mut(i) {
                *slot = v;
            }
        })
        .on_submit(|app: &mut App, _| close_sla_panel(app))
        .build(cx)
        .w(72.0);
        let mttr_words = mttr[i].map_or_else(
            || "No fixes yet".to_string(),
            |m| format!("MTTR {}", mttr_days(m)),
        );
        panel = panel.child(
            row()
                .key(format!("{key}-row"))
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    role::label(t, *name)
                        .color(t.colors.text_body)
                        .w(72.0)
                        .shrink(0.0),
                )
                .child(field)
                .child(role::label(t, "days").shrink(0.0))
                .child(el().grow(1.0))
                .child(role::data_muted(t, mttr_words).shrink(0.0)),
        );
    }
    let defaults = sla_fields_of(&SlaPolicy::default());
    panel
        .on_reset(f.sla_fields != defaults, move |app: &mut App, _| {
            app.findings.sla_fields = defaults.clone();
        })
        .on_close(|app: &mut App, _| close_sla_panel(app))
        .build(cx)
}

/// A mean time to remediate in days, one decimal.
pub(crate) fn mttr_days(m: Mttr) -> String {
    let tenths = (m.mean_ms + DAY_MS / 20) / (DAY_MS / 10);
    format!("{}.{} days", tenths / 10, tenths % 10)
}

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let f = &app.findings;
    let mut sev = ui::option_list("findings-filter-sev", "Severity");
    for (i, name) in SEVERITIES.iter().enumerate() {
        let n = f
            .issues
            .iter()
            .filter(|r| severity_bucket(&r.finding.severity) == i)
            .count();
        sev = sev.option(
            format!("findings-filter-sev-{}", name.to_ascii_lowercase()),
            *name,
            plural(n, "issue", "issues"),
            f.severities[i],
        );
    }
    let sev = sev
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(slot) = app.findings.severities.get_mut(i) {
                *slot = on;
            }
        })
        .on_all(|app: &mut App, _, on| app.findings.severities = [on; 5])
        .build(cx);
    let mut states = ui::option_list("findings-filter-state", "Status");
    for (i, state) in TRIAGE_STATES.iter().enumerate() {
        states = states.option(
            format!("findings-filter-state-{state}"),
            triage_label(state),
            "",
            f.states[i],
        );
    }
    let states = states
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(slot) = app.findings.states.get_mut(i) {
                *slot = on;
            }
        })
        .on_all(|app: &mut App, _, on| app.findings.states = [on; 5])
        .build(cx);
    let mut lanes = ui::option_list("findings-filter-lane", "Lane");
    for (i, lane) in FindingLane::ALL.iter().enumerate() {
        let n = f.issues.iter().filter(|r| lane_bucket(r.lane) == i).count();
        lanes = lanes.option(
            format!("findings-filter-lane-{}", lane.as_str()),
            lane.label(),
            plural(n, "issue", "issues"),
            f.lanes[i],
        );
    }
    let lanes = lanes
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(slot) = app.findings.lanes.get_mut(i) {
                *slot = on;
            }
        })
        .on_all(|app: &mut App, _, on| app.findings.lanes = [on; 3])
        .build(cx);
    ui::popover_panel("findings-filter-panel", "findings-filter", "Filter")
        .child(sev)
        .child(lanes)
        .child(states)
        .on_reset(f.active_filters() > 0, |app: &mut App, _| {
            app.findings.severities = [true; 5];
            app.findings.states = [true; 5];
            app.findings.lanes = [true; 3];
        })
        .on_close(|app: &mut App, _| app.findings.panel = None)
        .build(cx)
}

fn columns_panel(app: &App, cx: &Cx) -> El<App> {
    let f = &app.findings;
    let cols: Vec<ui::Column<'_>> = COLS
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != TITLE_COL)
        .map(|(i, c)| ui::Column {
            id: c.id,
            title: c.title,
            shown: f.columns[i],
        })
        .collect();
    ui::popover_panel(
        "findings-columns-panel",
        "findings-columns",
        "Table settings",
    )
    .width(space::XXL * 7.0)
    .child(ui::table_settings(
        cx,
        "findings-col",
        &cols,
        |app: &mut App, _, i| {
            // The title column is not listed.
            let at = if i >= TITLE_COL { i + 1 } else { i };
            if let Some(slot) = app.findings.columns.get_mut(at) {
                *slot = !*slot;
            }
        },
    ))
    .on_reset(f.columns != DEFAULT_COLS, |app: &mut App, _| {
        app.findings.columns = DEFAULT_COLS;
    })
    .on_close(|app: &mut App, _| app.findings.panel = None)
    .build(cx)
}

fn issues_toolbar(app: &App, cx: &Cx, width: f32, visible: usize) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    let search_w = (width * 0.36).clamp(200.0, 360.0);
    let search = ui::field(
        cx,
        "findings-search",
        "Search issues",
        f.issues_search.clone(),
    )
    .placeholder("Search title, CWE, host, path…")
    .on_change(|app: &mut App, _, v| app.findings.issues_search = v)
    .build(cx)
    .w(search_w);
    let count_words = if visible == f.issues.len() {
        plural(visible, "issue", "issues")
    } else {
        format!("{visible} of {}", f.issues.len())
    };
    let count_w = text_w(tk.text.label.size, &count_words) + space::XS;
    let count = role::label(t, count_words)
        .key("findings-count")
        .tabular_nums();
    let none = f.checked.is_empty();
    let filter = (f.panel == Some(Panel::Filter)).then(|| filter_panel(app, cx));
    let columns = (f.panel == Some(Panel::Columns)).then(|| columns_panel(app, cx));
    let mark = |label: &str, state: &'static str| {
        MenuOption::new(label)
            .disabled(none)
            .on_press(move |app: &mut App, _| bulk_triage(app, state))
    };
    let lane = |label: &str, lane: FindingLane| {
        MenuOption::new(label)
            .disabled(none)
            .on_press(move |app: &mut App, _| bulk_lane(app, lane))
    };
    ui::toolbar("findings-issues-bar", width)
        .start(Item::new(search, search_w))
        .end(Item::new(count, count_w))
        .filter(
            cx,
            "findings-filter",
            f.active_filters(),
            |app: &mut App, on| set_panel(app, Panel::Filter, on),
            filter,
        )
        .table_settings(
            cx,
            "findings-columns",
            |app: &mut App, on| set_panel(app, Panel::Columns, on),
            columns,
        )
        .more(mark("Mark checked confirmed", "confirmed"))
        .more(mark("Mark checked false positive", "false_positive"))
        .more(mark("Mark checked fixed", "fixed"))
        .more(MenuOption::separator())
        .more(lane("Mark checked exploited", FindingLane::Exploited))
        .more(lane("Refute checked", FindingLane::Refuted))
        .more(lane(
            "Move checked back to candidates",
            FindingLane::Candidate,
        ))
        .more(
            MenuOption::new("Delete checked")
                .icon(Builtin::Trash)
                .danger(true)
                .disabled(none)
                .on_press(|app: &mut App, _| bulk_delete(app)),
        )
        .more(MenuOption::separator())
        .more(
            MenuOption::new("Export report…")
                .icon(Builtin::Download)
                .on_press(|app: &mut App, _| open_export(app)),
        )
        .build(app, cx)
}

fn issue_menu_items(app: &App) -> Vec<MenuOption<App>> {
    let Some(id) = app.findings.issue_menu_row.clone() else {
        return Vec::new();
    };
    let mut marks = Vec::new();
    for state in TRIAGE_STATES {
        let id = id.clone();
        marks.push(
            MenuOption::new(triage_label(state))
                .on_press(move |app: &mut App, _| set_triage(app, vec![id.clone()], state)),
        );
    }
    let current = app
        .findings
        .issues
        .iter()
        .find(|i| i.finding.id == id)
        .map(|i| i.lane);
    let lanes = FindingLane::ALL
        .iter()
        .map(|&lane| {
            let id = id.clone();
            MenuOption::new(lane.label())
                .disabled(current == Some(lane))
                .on_press(move |app: &mut App, _| set_lane(app, vec![id.clone()], lane))
        })
        .collect();
    let del = id.clone();
    vec![
        MenuOption::new("Edit")
            .icon(Builtin::Pencil)
            .on_press(|app: &mut App, _| edit_selected(app)),
        MenuOption::new("Retest")
            .icon(Builtin::Refresh)
            .disabled(app.findings.retest_busy)
            .on_press(|app: &mut App, _| retest_selected(app)),
        MenuOption::new("Mark as").submenu(marks),
        MenuOption::new("Lane").submenu(lanes),
        MenuOption::separator(),
        MenuOption::new("Delete")
            .icon(Builtin::Trash)
            .danger(true)
            .on_press(move |app: &mut App, _| delete_issues(app, vec![del.clone()])),
    ]
}

fn issue_table(app: &App, cx: &Cx, visible: &[&IssueRow], width: f32) -> El<App> {
    let t = cx.theme();
    let f = &app.findings;
    let ink = grid::Ink::of(t);
    let cols = fit_columns(&f.columns, width);
    let now = now_ms();
    let ids: Vec<String> = visible.iter().map(|r| r.finding.id.clone()).collect();
    let all_checked = !ids.is_empty() && ids.iter().all(|id| f.checked.contains(id));
    let select_all = ui::checkbox("findings-select-all", "Select all shown")
        .hide_label()
        .state(all_checked)
        .on_change(move |app: &mut App, _, c| {
            for id in &ids {
                if c.is_on() {
                    app.findings.checked.insert(id.clone());
                } else {
                    app.findings.checked.remove(id);
                }
            }
        })
        .build(cx);
    let head = grid_head(
        t,
        Some(select_all),
        cols.iter()
            .map(|&(ci, w)| (COLS[ci].title, w, COLS[ci].numeric)),
    );

    let mut body = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "findings-issue-rows",
        ui::Surface::Island,
    );
    if f.issues.is_empty() {
        // Only while the first finding's form is open.
        body = body.child(ui::empty_state(
            cx,
            "findings-issues-empty",
            "No findings yet",
            Some("The one being written shows here once saved."),
            None,
        ));
    } else if visible.is_empty() {
        body = body.child(ui::empty_state(
            cx,
            "findings-filtered-empty",
            "No issues match",
            Some("Clear the search or turn severities and states back on in Filter."),
            None,
        ));
    }
    for issue in visible {
        let id = issue.finding.id.clone();
        let chosen = f.selected_id.as_deref() == Some(id.as_str());
        let id_check = id.clone();
        let check = ui::checkbox(
            format!("findings-chk-{id}"),
            format!("Check {}", issue.finding.title),
        )
        .hide_label()
        .state(f.checked.contains(&id))
        .on_change(move |app: &mut App, _, c| {
            if c.is_on() {
                app.findings.checked.insert(id_check.clone());
            } else {
                app.findings.checked.remove(&id_check);
            }
        })
        .build(cx);
        let mut cells = vec![grid::cell(&ink, 0, CHECK_W, Some(check))];
        for (d, &(ci, w)) in cols.iter().enumerate() {
            let inner = match COLS[ci].id {
                "severity" => ui::tag(
                    cx,
                    SEVERITIES[severity_bucket(&issue.finding.severity)],
                    severity_tone(&issue.finding.severity),
                ),
                "title" => cell_words(t, issue.finding.title.clone()),
                "host" => {
                    let host = issue.location_label();
                    grid::data(&ink, host.clone(), ink.body).tooltip(host)
                }
                "cwe" => grid::data(&ink, issue.finding.vuln_class.clone(), ink.body)
                    .tooltip(issue.finding.vuln_class.clone()),
                "lane" => ui::tag(cx, issue.lane.label(), lane_tone(issue.lane)),
                "status" => cell_words(t, triage_label(&issue.triage_state)),
                "due" => match due_of(issue, &f.sla, now) {
                    Some((day, overdue)) => {
                        grid::data(&ink, day, if overdue { t.colors.danger } else { ink.body })
                            .text_align(TextAlign::End)
                            .tooltip(due_words(issue, &f.sla, now).unwrap_or_default())
                    }
                    None => grid::data(&ink, String::new(), ink.muted),
                },
                _ => grid::data(&ink, utc_stamp(issue.updated_ms), ink.muted)
                    .text_align(TextAlign::End),
            };
            cells.push(grid::cell(&ink, d + 1, w, Some(inner)));
        }
        let (pick, menu) = (id.clone(), id.clone());
        body = body.child(
            grid::row_of(&ink, chosen, None, 0.0, cells)
                .key(format!("findings-row-{id}"))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| select_issue(app, pick.clone()))
                .on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                    select_issue(app, menu.clone());
                    app.findings.issue_menu_row = Some(menu.clone());
                    app.findings.issue_menu.open_at(ev.at);
                }),
        );
    }
    let body = ContextMenu::new("findings-issue-menu", body)
        .items(issue_menu_items(app))
        .bind(&f.issue_menu, |s: &mut App| &mut s.findings.issue_menu)
        .build(cx);
    col()
        .key("findings-table")
        .role(Role::Grid)
        .w_full()
        .h_full()
        .child(head)
        .child(body)
}

fn issues_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let f = &app.findings;
    let visible = filter_issues(
        &f.issues,
        &f.severities,
        &f.states,
        &f.lanes,
        &f.issues_search,
    );
    let toolbar = issues_toolbar(app, cx, width, visible.len());

    let content = if let Some(stand_in) = issues_placeholder(app, cx) {
        stand_in
    } else if f.issues.is_empty() && f.draft.is_none() {
        ui::empty_state(
            cx,
            "findings-issues-empty",
            "No findings yet",
            Some(
                "Findings come from scanner verification, agent PoC replay, scan ingestion and promoted passive alerts, or write one yourself.",
            ),
            Some(
                ui::button(cx, "findings-empty-new", "New finding", Kind::Quiet)
                    .icon(Builtin::Plus)
                    .on_press(|app: &mut App, _| new_finding(app))
                    .build(cx),
            ),
        )
    } else {
        // Side by side when wide, the list over the detail otherwise; the divider resizes.
        let split = ui::split(
            "findings-split",
            "Resize the issue list and the detail",
            &f.issues_split,
            (width, app.below_toolbar(cx, Pane::Findings)),
        )
        .stack(size != Size::Wide)
        .bounds(0.2, 0.8);
        let list_w = split.layout().first.0;
        col().w_full().grow(1.0).h(0.0).child(split.build(
            cx,
            issue_table(app, cx, &visible, list_w),
            detail(app, cx, size),
            |s| &mut s.findings.issues_split,
        ))
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(toolbar)
        .child(content)
}

/// The chosen issue, or the form when one is open.
fn detail(app: &App, cx: &Cx, size: Size) -> El<App> {
    let f = &app.findings;
    if let Some(draft) = &f.draft {
        return edit_form(app, cx, size, draft);
    }
    let Some(issue) = f.selected_issue() else {
        return ui::empty_state(
            cx,
            "findings-detail-empty",
            "Choose an issue",
            Some("Its description, evidence, reproduction steps, remediation and notes show here."),
            None,
        );
    };
    let t = cx.theme();
    let tk = Tokens::of(t);
    let finding = &issue.finding;

    let retestable = can_retest(issue);
    let edit_btn = ui::button(cx, "findings-edit", "Edit", Kind::Quiet)
        .icon(Builtin::Pencil)
        .on_press(|app: &mut App, _| edit_selected(app))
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
    .disabled(!retestable || f.retest_busy)
    .on_press(|app: &mut App, _| retest_selected(app))
    .build(cx);

    let title = row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            role::title(t, finding.title.clone())
                .role(Role::Heading)
                .tooltip(finding.title.clone())
                .min_w(0.0)
                .grow(1.0),
        )
        .child(edit_btn)
        .child(retest_btn);
    let host = issue.location_label();
    let meta = wrap_row()
        .key("findings-detail-meta")
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::tag(
            cx,
            SEVERITIES[severity_bucket(&finding.severity)],
            severity_tone(&finding.severity),
        ))
        .child(ui::tag(cx, issue.lane.label(), lane_tone(issue.lane)))
        .child(ui::tag(
            cx,
            triage_label(&issue.triage_state),
            Tone::Neutral,
        ))
        .children(due_words(issue, &f.sla, now_ms()).map(|words| {
            let overdue = issue.is_overdue(&f.sla, now_ms());
            role::label(t, words.clone())
                .key("findings-detail-due")
                .color(if overdue {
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
        .child(role::data_muted(t, format!("CVSS {:.1}", issue.cvss_score)));
    let head = col()
        .key("findings-detail-head")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(title)
        .child(meta);

    let description = region(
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

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "findings-detail-scroll", ui::Surface::Island)
        .child(head)
        .child(description)
        .child(evidence_section(app, cx, issue, size))
        .child(reproduction_section(app, cx, issue))
        .child(remediation_section(cx, issue))
        .child(notes_section(cx, issue, &f.sla))
}

fn evidence_section(app: &App, cx: &Cx, issue: &IssueRow, size: Size) -> El<App> {
    let t = cx.theme();
    let f = &app.findings;
    // The finding's own exchange first, then what was bound to it.
    let mut rows: Vec<(String, i64, Option<String>, String)> = Vec::new();
    if let Some(id) = issue.finding.traffic_id {
        rows.push((
            format!("findings-evidence-origin-{id}"),
            id,
            None,
            "Exchange the finding was raised on".to_string(),
        ));
    }
    for ev in &issue.evidence {
        rows.push((
            format!("findings-evidence-{}", ev.id),
            ev.traffic_id,
            Some(ev.poe_level.clone()),
            ev.note.clone(),
        ));
    }
    let mut body: Vec<El<App>> = Vec::new();
    if rows.is_empty() {
        body.push(
            role::body(
                t,
                "No exchange bound yet. Bind one from History by its number.",
            )
            .color(t.colors.text_muted),
        );
    }
    for (key, id, poe, note) in rows {
        let msg = exchange_message(&f.exchanges, id);
        let record = f.exchanges.get(&id);
        let (send, menu) = (msg.clone(), msg);
        let line = row()
            .key(key)
            .w_full()
            .h(Tokens::of(t).row_h)
            .gap(space::SM)
            .align(Align::Center)
            .hover_fill(color::hover(t))
            .cursor(Cursor::Pointer)
            .on_double_click_with(move |app: &mut App, act| {
                message::send_read(app, act, Pane::Repeater, &send, Part::Request);
            })
            .on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                open_message_menu(app, menu.clone(), ev);
            })
            .child(role::data_muted(t, format!("#{id}")).shrink(0.0))
            .children(record.map(|r| role::method(t, &r.method).shrink(0.0)))
            .child({
                let url = record.map_or_else(|| format!("Exchange #{id}"), crate::host::record_url);
                role::data(t, url.clone()).tooltip(url).min_w(0.0).grow(1.0)
            })
            .children(record.filter(|r| r.status_code > 0).map(|r| {
                role::data(t, r.status_code.to_string())
                    .color(crate::theme::status_color(t, Some(r.status_code)))
                    .shrink(0.0)
            }))
            .children(poe.map(|p| ui::tag(cx, format!("PoE {p}"), Tone::Neutral)))
            .tooltip(note);
        body.push(line);
    }

    let bind_poe_idx = POE_LEVELS
        .iter()
        .position(|&p| p == f.bind_poe_level.as_str())
        .unwrap_or(2);
    let tid = ui::field(
        cx,
        "findings-bind-tid",
        "Exchange number",
        f.bind_traffic_id.clone(),
    )
    .placeholder("#")
    .on_change(|app: &mut App, _, v| app.findings.bind_traffic_id = v)
    .build(cx)
    .w(88.0);
    let poe = ui::select("findings-bind-poe", "Evidence PoE level")
        .options(POE_LEVELS.map(|p| format!("PoE {p}")))
        .selected(Some(bind_poe_idx))
        .open(f.open_menu == Some(OpenMenu::BindPoe))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::BindPoe);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&p) = POE_LEVELS.get(i) {
                app.findings.bind_poe_level = p.to_string();
            }
        })
        .build(cx);
    let note = ui::field(
        cx,
        "findings-bind-note",
        "Evidence note",
        f.bind_note.clone(),
    )
    .placeholder("What this exchange proves")
    .on_change(|app: &mut App, _, v| app.findings.bind_note = v)
    .on_submit(|app: &mut App, _| bind_evidence(app))
    .build(cx);
    let bind = ui::button(cx, "findings-bind-btn", "Bind", Kind::Quiet)
        .on_press(|app: &mut App, _| bind_evidence(app))
        .build(cx);
    body.push(if size == Size::Compact {
        col()
            .w_full()
            .gap(space::SM)
            .child(row().gap(space::SM).child(tid).child(poe).child(bind))
            .child(note.w_full())
    } else {
        row()
            .key("findings-bind-row")
            .w_full()
            .gap(space::SM)
            .align(Align::Center)
            .child(tid)
            .child(poe)
            .child(note.min_w(0.0).grow(1.0))
            .child(bind)
    });

    let count = issue.evidence.len() + usize::from(issue.finding.traffic_id.is_some());
    let section = region(
        cx,
        "findings-sec-evidence",
        "Evidence",
        vec![role::label(t, plural(count, "exchange", "exchanges")).tabular_nums()],
        body,
    );
    let items = f
        .menu_message
        .as_ref()
        .map(|m| message::menu(app, cx, m, MenuKind::default()))
        .unwrap_or_default();
    ContextMenu::new("findings-evidence-menu", section)
        .items(items)
        .bind(&f.message_menu, |s: &mut App| &mut s.findings.message_menu)
        .build(cx)
}

fn reproduction_section(app: &App, cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let poc = issue
        .finding
        .poc_script
        .as_deref()
        .filter(|s| !s.trim().is_empty());
    let trailing = poc
        .map(|poc| {
            let copy = poc.to_string();
            vec![
                ui::button(cx, "findings-copy-poc", "Copy PoC", Kind::Ghost)
                    .icon(Builtin::Copy)
                    .on_press(move |app: &mut App, act| {
                        act.copy(copy.clone());
                        app.toast(Tone::Success, "Copied the PoC.");
                    })
                    .build(cx),
            ]
        })
        .unwrap_or_default();
    let mut body: Vec<El<App>> = vec![match poc {
        Some(poc) => ui::code_view("findings-poc", poc.to_string(), ui::text_version(poc))
            .max_height(160.0)
            .build(cx),
        None => role::body(t, "No PoC recorded. Edit adds a curl command or script.")
            .color(t.colors.text_muted),
    }];
    if issue.retests.is_empty() {
        body.push(role::label(
            t,
            "Not retested yet. Retest replays the PoC under the scope policy; a fixed verdict closes the finding.",
        ));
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
                    .child(role::data_muted(t, utc_stamp(rt.timestamp_ms)).shrink(0.0))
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
    let _ = app;
    region(
        cx,
        "findings-sec-reproduction",
        "Reproduction",
        trailing,
        body,
    )
}

fn remediation_section(cx: &Cx, issue: &IssueRow) -> El<App> {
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
    region(
        cx,
        "findings-sec-remediation",
        "Remediation",
        Vec::new(),
        body,
    )
}

fn notes_section(cx: &Cx, issue: &IssueRow, sla: &SlaPolicy) -> El<App> {
    let t = cx.theme();
    let note = if issue.verification_note.trim().is_empty() {
        role::body(t, "No verification note.").color(t.colors.text_muted)
    } else {
        role::body(t, issue.verification_note.clone())
    };
    let lifecycle = match (issue.due_ms(sla), issue.closed_at_ms) {
        (Some(due), _) => fact(t, "Due", utc_stamp(due)),
        (None, Some(closed)) => fact(t, "Closed", utc_stamp(closed)),
        (None, None) if issue.lane == FindingLane::Refuted => {
            fact(t, "Due", "Not due: refuted".to_string())
        }
        (None, None) => fact(t, "Closed", "No close time on record".to_string()),
    };
    region(
        cx,
        "findings-sec-notes",
        "Notes",
        Vec::new(),
        vec![
            note,
            fact(t, "Lane", issue.lane.label().to_string()),
            lifecycle,
            fact(t, "PoE level", issue.poe_level.clone()),
            fact(t, "Fingerprint", issue.fingerprint.clone()),
            fact(t, "CVSS vector", issue.cvss_vector.clone()),
            fact(t, "Finding ID", issue.finding.id.clone()),
            fact(t, "Updated", utc_stamp(issue.updated_ms)),
        ],
    )
}

fn edit_form(app: &App, cx: &Cx, size: Size, draft: &Draft) -> El<App> {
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
    let head = row()
        .key("findings-edit-head")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            role::title(
                t,
                if creating {
                    "New finding"
                } else {
                    "Edit finding"
                },
            )
            .role(Role::Heading),
        )
        .child(el().grow(1.0))
        .child(cancel)
        .child(save);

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
                .map(|id| fact(t, "Evidence", format!("Exchange #{id}"))),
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

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "findings-edit-scroll", ui::Surface::Island)
        .child(head)
        .child(body)
}

// ---- Exploitation queue --------------------------------------------------------------------

const QUEUE_LOC_W: f32 = 240.0;

/// Whether Retest has something to replay for `issue`.
fn can_retest(issue: &IssueRow) -> bool {
    issue
        .finding
        .poc_script
        .as_deref()
        .and_then(extract_request_from_poc)
        .is_some()
        || issue.finding.traffic_id.is_some()
}

fn queue_view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    if let Some(stand_in) = issues_placeholder(app, cx) {
        return stand_in;
    }
    let groups = exploitation_queue(&f.issues);
    if groups.is_empty() {
        return ui::empty_state(
            cx,
            "findings-queue-empty",
            "No candidates to exploit",
            Some(
                "Open candidate findings show here by OWASP Top 10 class. Passive checks, imports and new findings start as candidates.",
            ),
            Some(
                ui::button(cx, "findings-queue-open-issues", "Open issues", Kind::Quiet)
                    .on_press(|app: &mut App, _| app.findings.tab = FindingsTab::Issues)
                    .build(cx),
            ),
        );
    }
    let ink = grid::Ink::of(t);
    let actions_w = button_w(t, "Retest")
        + button_w(t, "Mark exploited")
        + button_w(t, "Refute")
        + 2.0 * space::XS
        + 2.0 * space::SM;
    let wide = width >= 1000.0;
    let loc_w = if wide { QUEUE_LOC_W } else { 0.0 };
    let title_w = (width - PASSIVE_SEV_W - loc_w - actions_w).max(TITLE_MIN_W);
    let mut list = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "findings-queue-list",
        ui::Surface::Island,
    );
    for (class, rows) in &groups {
        let (key, heading) = match class {
            Some(c) => (c.id().replace(':', "-"), c.to_string()),
            None => (
                "unmapped".to_string(),
                "Not in the OWASP Top 10 (no mapped CWE)".to_string(),
            ),
        };
        list = list.child(
            row()
                .key(format!("findings-queue-group-{key}"))
                .w_full()
                .min_h(tk.control_h)
                .pad_xy(tk.inset, space::SM)
                .gap(tk.gap)
                .align(Align::Center)
                .child(role::body_strong(t, heading).role(Role::Heading).min_w(0.0))
                .child(el().grow(1.0))
                .child(
                    role::label(t, plural(rows.len(), "candidate", "candidates")).tabular_nums(),
                ),
        );
        for issue in rows {
            let id = issue.finding.id.clone();
            let (rt, ex, rf, pick) = (id.clone(), id.clone(), id.clone(), id.clone());
            let actions = row()
                .gap(space::XS)
                .align(Align::Center)
                .child(
                    ui::button(
                        cx,
                        &format!("findings-queue-retest-{id}"),
                        "Retest",
                        Kind::Ghost,
                    )
                    .disabled(f.retest_busy || !can_retest(issue))
                    .on_press(move |app: &mut App, _| retest(app, rt.clone()))
                    .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("findings-queue-exploited-{id}"),
                        "Mark exploited",
                        Kind::Ghost,
                    )
                    .on_press(move |app: &mut App, _| {
                        set_lane(app, vec![ex.clone()], FindingLane::Exploited);
                    })
                    .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("findings-queue-refute-{id}"),
                        "Refute",
                        Kind::Ghost,
                    )
                    .on_press(move |app: &mut App, _| {
                        set_lane(app, vec![rf.clone()], FindingLane::Refuted);
                    })
                    .build(cx),
                );
            let mut cells = vec![
                grid::cell(
                    &ink,
                    0,
                    PASSIVE_SEV_W,
                    Some(ui::tag(
                        cx,
                        SEVERITIES[severity_bucket(&issue.finding.severity)],
                        severity_tone(&issue.finding.severity),
                    )),
                ),
                grid::cell(
                    &ink,
                    1,
                    title_w,
                    Some(cell_words(t, issue.finding.title.clone())),
                ),
            ];
            if wide {
                let loc = issue.location_label();
                cells.push(grid::cell(
                    &ink,
                    2,
                    loc_w,
                    Some(grid::data(&ink, loc.clone(), ink.body).tooltip(loc)),
                ));
            }
            cells.push(grid::cell(&ink, cells.len(), actions_w, Some(actions)));
            list = list.child(
                grid::row_of(&ink, false, None, 0.0, cells)
                    .key(format!("findings-queue-row-{id}"))
                    .on_double_click_with(move |app: &mut App, _| {
                        app.findings.tab = FindingsTab::Issues;
                        select_issue(app, pick.clone());
                    })
                    .tooltip("Double-click to open the issue"),
            );
        }
    }
    col()
        .key("findings-queue")
        .role(Role::Grid)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(list)
}

// ---- Passive alerts ------------------------------------------------------------------------

const PASSIVE_SEV_W: f32 = 96.0;
const PASSIVE_RULE_W: f32 = 168.0;
const PASSIVE_LOC_W: f32 = 240.0;
const PASSIVE_ACTION_W: f32 = 112.0;

fn passive_view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    let visible = filter_passive_alerts(&f.passive_alerts, &f.passive_search);

    let search_w = (width * 0.36).clamp(200.0, 360.0);
    let search = ui::field(
        cx,
        "findings-passive-search",
        "Search passive alerts",
        f.passive_search.clone(),
    )
    .placeholder("Search rule, host, path, severity…")
    .on_change(|app: &mut App, _, v| app.findings.passive_search = v)
    .build(cx)
    .w(search_w);
    let count_words = if visible.len() == f.passive_alerts.len() {
        plural(visible.len(), "alert", "alerts")
    } else {
        format!("{} of {}", visible.len(), f.passive_alerts.len())
    };
    let count_w = text_w(tk.text.label.size, &count_words) + space::XS;
    let toolbar = ui::toolbar("findings-passive-bar", width)
        .start(Item::new(search, search_w))
        .end(Item::new(
            role::label(t, count_words)
                .key("findings-passive-count")
                .tabular_nums(),
            count_w,
        ))
        .build(app, cx);

    let content = if let Some(stand_in) = issues_placeholder(app, cx) {
        stand_in
    } else if visible.is_empty() {
        ui::empty_state(
            cx,
            "findings-passive-empty",
            if f.passive_alerts.is_empty() {
                "No passive alerts yet"
            } else {
                "No alerts match"
            },
            Some(if f.passive_alerts.is_empty() {
                "Every proxied or replayed exchange is checked for missing security headers, permissive CORS, weak cookies, stack traces and exposed tokens."
            } else {
                "Clear the search to see every alert."
            }),
            None,
        )
    } else {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(passive_table(app, cx, &visible, width))
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(toolbar)
        .child(content)
}

fn passive_table(app: &App, cx: &Cx, visible: &[&PassiveAlertRecord], width: f32) -> El<App> {
    let t = cx.theme();
    let f = &app.findings;
    let ink = grid::Ink::of(t);
    let wide = width >= 1100.0;
    let title_w = (width
        - PASSIVE_SEV_W
        - PASSIVE_ACTION_W
        - if wide {
            PASSIVE_RULE_W + PASSIVE_LOC_W
        } else {
            PASSIVE_LOC_W
        })
    .max(TITLE_MIN_W);
    let mut heads = vec![
        ("Severity", PASSIVE_SEV_W, false),
        ("Title", title_w, false),
    ];
    if wide {
        heads.push(("Rule", PASSIVE_RULE_W, false));
    }
    heads.push(("Location", PASSIVE_LOC_W, false));
    heads.push(("", PASSIVE_ACTION_W, false));
    let head = grid_head(t, None, heads.clone());

    let mut body = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "findings-passive-list",
        ui::Surface::Island,
    );
    for alert in visible {
        let aid = alert.id;
        let loc = format!("{}{}", alert.host, alert.path);
        let mut cells = vec![
            ui::tag(
                cx,
                SEVERITIES[severity_bucket(&alert.severity)],
                severity_tone(&alert.severity),
            ),
            cell_words(t, alert.title.clone()),
        ];
        if wide {
            cells.push(
                grid::data(&ink, alert.rule_id.clone(), ink.muted).tooltip(alert.rule_id.clone()),
            );
        }
        cells.push(grid::data(&ink, loc.clone(), ink.body).tooltip(loc));
        cells.push(match &alert.promoted_finding_id {
            Some(fid) => cell_words(t, "Promoted").tooltip(format!("Finding {fid}")),
            None => ui::button(
                cx,
                &format!("findings-promote-{aid}"),
                "Promote",
                Kind::Ghost,
            )
            .on_press(move |app: &mut App, _| promote_passive(app, aid))
            .build(cx)
            .tooltip("Promote to a finding"),
        });
        let cells = cells
            .into_iter()
            .zip(&heads)
            .enumerate()
            .map(|(d, (inner, (_, w, _)))| grid::cell(&ink, d, *w, Some(inner)));
        let menu = alert_message(alert);
        let chosen = f.selected_alert == Some(aid);
        let mut line = grid::row_of(&ink, chosen, None, 0.0, cells)
            .key(format!("findings-passive-row-{aid}"))
            .cursor(Cursor::Pointer)
            .on_press(move |app: &mut App| app.findings.selected_alert = Some(aid))
            .tooltip(alert.evidence.clone());
        if let Some(msg) = menu {
            line = line.on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                app.findings.selected_alert = Some(aid);
                open_message_menu(app, msg.clone(), ev);
            });
        }
        body = body.child(line);
    }
    let items = f
        .menu_message
        .as_ref()
        .map(|m| {
            let promote = f.selected_alert;
            message::menu(
                app,
                cx,
                m,
                MenuKind::default().extra(
                    promote
                        .into_iter()
                        .map(|aid| {
                            MenuOption::new("Promote to finding")
                                .on_press(move |app: &mut App, _| promote_passive(app, aid))
                        })
                        .collect(),
                ),
            )
        })
        .unwrap_or_default();
    let body = ContextMenu::new("findings-passive-menu", body)
        .items(items)
        .bind(&f.message_menu, |s: &mut App| &mut s.findings.message_menu)
        .build(cx);

    let selected = f
        .selected_alert
        .and_then(|id| visible.iter().find(|a| a.id == id));
    let table = col()
        .key("findings-passive-table")
        .role(Role::Grid)
        .w_full()
        .h_full()
        .child(head)
        .child(body);
    if let Some(alert) = selected {
        let tk = Tokens::of(t);
        let detail = col()
            .w_full()
            .h_full()
            .fade_scroll_y(cx, "findings-passive-detail-scroll", ui::Surface::Island)
            .child(
                col()
                    .key("findings-passive-detail")
                    .w_full()
                    .pad_xy(tk.inset, tk.block)
                    .gap(space::SM)
                    .child(role::body_strong(t, alert.title.clone()).tooltip(alert.title.clone()))
                    .child(
                        row()
                            .gap(space::SM)
                            .align(Align::Center)
                            .child(role::data_muted(t, alert.rule_id.clone()))
                            .child(role::data(t, format!("{}{}", alert.host, alert.path)))
                            .children(
                                alert
                                    .traffic_id
                                    .map(|id| role::data_muted(t, format!("#{id}"))),
                            ),
                    )
                    .child(role::body(t, alert.evidence.clone()).max_lines(3)),
            );
        return ui::split(
            "findings-passive-split",
            "Resize the alert table and the alert",
            &f.passive_split,
            (width, app.below_toolbar(cx, Pane::Findings)),
        )
        .axis(ui::Axis::Vertical)
        .bounds(0.2, 0.85)
        .build(cx, table, detail, |s| &mut s.findings.passive_split);
    }
    table
}

// ---- Coverage ------------------------------------------------------------------------------

fn coverage_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let f = &app.findings;

    let surface = ui::field(
        cx,
        "findings-cov-surface",
        "Tested surface",
        f.cov_surface.clone(),
    )
    .placeholder("Tested surface, e.g. /api/v1/orders/{id}")
    .on_change(|app: &mut App, _, v| app.findings.cov_surface = v)
    .build(cx);
    let risk = ui::field(cx, "findings-cov-risk", "Risk area", f.cov_risk.clone())
        .placeholder("Risk area")
        .on_change(|app: &mut App, _, v| app.findings.cov_risk = v)
        .build(cx);
    let outcome_idx = CANONICAL_COVERAGE_OUTCOMES
        .iter()
        .position(|&o| o == f.cov_outcome.as_str())
        .unwrap_or(1);
    let outcome = ui::select("findings-cov-outcome", "Outcome")
        .options(CANONICAL_COVERAGE_OUTCOMES.iter().map(|o| outcome_label(o)))
        .selected(Some(outcome_idx))
        .open(f.open_menu == Some(OpenMenu::CovOutcome))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::CovOutcome);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&o) = CANONICAL_COVERAGE_OUTCOMES.get(i) {
                app.findings.cov_outcome = o.to_string();
            }
        })
        .build(cx);
    let reason = ui::field(cx, "findings-cov-reason", "Note", f.cov_reason.clone())
        .placeholder("How it was tested")
        .on_change(|app: &mut App, _, v| app.findings.cov_reason = v)
        .on_submit(|app: &mut App, _| add_coverage(app))
        .build(cx);
    let record = ui::button(cx, "findings-cov-record", "Record", Kind::Primary)
        .disabled(f.cov_surface.trim().is_empty())
        .on_press(|app: &mut App, _| add_coverage(app))
        .build(cx);

    let form = if size == Size::Wide {
        row()
            .key("findings-cov-form")
            .w_full()
            .shrink(0.0)
            .gap(space::SM)
            .align(Align::Center)
            .child(surface.min_w(0.0).grow(2.0))
            .child(risk.w(184.0).shrink(0.0))
            .child(outcome)
            .child(reason.min_w(0.0).grow(1.0))
            .child(record)
    } else {
        col()
            .key("findings-cov-form")
            .w_full()
            .shrink(0.0)
            .gap(space::SM)
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(surface.min_w(0.0).grow(2.0))
                    .child(risk.min_w(0.0).grow(1.0)),
            )
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(outcome)
                    .child(reason.min_w(0.0).grow(1.0))
                    .child(record),
            )
    };

    let list = if let Some(stand_in) = issues_placeholder(app, cx) {
        stand_in
    } else if f.coverage.is_empty() {
        ui::empty_state(
            cx,
            "findings-cov-empty",
            "Nothing recorded yet",
            Some(
                "Record what you tested and found clean, so untested gaps stay visible in the report.",
            ),
            None,
        )
    } else {
        let ink = grid::Ink::of(t);
        let (out_w, risk_w, when_w) = (136.0, 184.0, 136.0);
        let rest = (width - out_w - risk_w - when_w).max(2.0 * TITLE_MIN_W);
        let (surface_w, note_w) = ((rest * 0.5).floor(), (rest * 0.5).floor());
        let widths = [out_w, surface_w, risk_w, note_w, when_w];
        let head = grid_head(
            t,
            None,
            [
                ("Outcome", out_w, false),
                ("Surface", surface_w, false),
                ("Risk area", risk_w, false),
                ("Note", note_w, false),
                ("Updated", when_w, true),
            ],
        );
        let mut rows = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
            cx,
            "findings-cov-list",
            ui::Surface::Island,
        );
        for c in &f.coverage {
            let cells = [
                ui::tag(cx, outcome_label(&c.outcome), coverage_tone(&c.outcome)),
                grid::data(&ink, c.surface.clone(), ink.body).tooltip(c.surface.clone()),
                cell_words(t, c.risk_area.clone()),
                cell_words(t, c.reason.clone()),
                grid::data(&ink, utc_stamp(c.updated_at_ms), ink.muted).text_align(TextAlign::End),
            ];
            let cells = cells
                .into_iter()
                .zip(widths)
                .enumerate()
                .map(|(d, (inner, w))| grid::cell(&ink, d, w, Some(inner)));
            rows = rows.child(
                grid::row_of(&ink, false, None, 0.0, cells)
                    .key(format!("findings-cov-row-{}", c.id)),
            );
        }
        col()
            .key("findings-cov-table")
            .role(Role::Grid)
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(head)
            .child(rows)
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(region(
            cx,
            "findings-cov-form-region",
            "Record coverage",
            Vec::new(),
            vec![form],
        ))
        .child(list)
}

/// A coverage outcome in words: `no_issue_found` reads "No issue found".
fn outcome_label(outcome: &str) -> String {
    let words = outcome.replace('_', " ");
    let mut chars = words.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

// ---- Export --------------------------------------------------------------------------------

fn export_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;

    let fmt_idx = ExportFormat::ALL
        .iter()
        .position(|&x| x == f.export_format)
        .unwrap_or(0);
    let fmt_select = ui::select("findings-export-format", "Export format")
        .options(ExportFormat::ALL.map(ExportFormat::label))
        .selected(Some(fmt_idx))
        .open(f.open_menu == Some(OpenMenu::ExportFormat))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::ExportFormat);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&fmt) = ExportFormat::ALL.get(i) {
                generate_export(app, fmt);
            }
        })
        .build(cx);
    let file_w = match size {
        Size::Compact => 184.0,
        Size::Regular => 240.0,
        Size::Wide => 320.0,
    };
    let file_field = ui::field(
        cx,
        "findings-export-filename",
        "Report file name",
        f.export_filename.clone(),
    )
    .placeholder("penta-findings.html")
    .on_change(|app: &mut App, _, v| app.findings.export_filename = v)
    .build(cx)
    .w(file_w);
    let render = |app: &mut App| {
        let fmt = app.findings.export_format;
        generate_export(app, fmt);
    };
    let render_btn = ui::button(
        cx,
        "findings-export-render",
        if f.export_busy {
            "Rendering…"
        } else {
            "Render"
        },
        Kind::Quiet,
    )
    .disabled(f.export_busy)
    .on_press(move |app: &mut App, _| render(app))
    .build(cx);
    let copy_btn = ui::button(cx, "findings-export-copy", "Copy", Kind::Quiet)
        .icon(Builtin::Copy)
        .disabled(f.current_export().is_none())
        .on_press(copy_export)
        .build(cx);
    let save_btn = ui::button(cx, "findings-export-save", "Save to reports", Kind::Primary)
        .disabled(f.current_export().is_none() || f.export_filename.trim().is_empty())
        .on_press(|app: &mut App, _| save_export_file(app))
        .build(cx);
    let fmt_w = ExportFormat::ALL
        .iter()
        .map(|f| text_w(tk.text.label.size, f.label()))
        .fold(0.0, f32::max)
        + 2.0 * space::MD
        + tk.icon
        + space::SM;
    let controls_bar = ui::toolbar("findings-export-bar", width)
        .start(Item::new(fmt_select, fmt_w))
        .start(Item::new(file_field, file_w))
        .end(
            Item::new(render_btn, button_w(t, "Rendering…")).fold(
                2,
                MenuOption::new("Render")
                    .disabled(f.export_busy)
                    .on_press(move |app: &mut App, _| render(app)),
            ),
        )
        .end(
            Item::new(copy_btn, button_w(t, "Copy") + tk.icon + space::XS).fold(
                1,
                MenuOption::new("Copy")
                    .disabled(f.current_export().is_none())
                    .on_press(copy_export),
            ),
        )
        .end(Item::new(save_btn, button_w(t, "Save to reports")))
        .build(app, cx);

    let mut strip = row()
        .key("findings-export-status")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.inset)
        .align(Align::Center)
        .child(role::label(
            t,
            "Secrets are redacted before anything is shown or saved",
        ));
    if let Some(preview) = f.current_export() {
        strip = strip
            .child(
                role::label(t, plural(preview.findings_count, "finding", "findings"))
                    .tabular_nums(),
            )
            .child(role::data_muted(
                t,
                format!("{} bytes", preview.content.len()),
            ))
            .children((preview.secrets_redacted > 0).then(|| {
                role::label(
                    t,
                    plural(
                        preview.secrets_redacted,
                        "secret redacted",
                        "secrets redacted",
                    ),
                )
                .color(t.colors.warning)
            }));
    }
    if let Some(path) = &f.last_saved_path {
        strip = strip.child(
            role::data_muted(t, path.clone())
                .tooltip(format!("Saved to {path}"))
                .min_w(0.0)
                .grow(1.0),
        );
    }

    let preview_area = match f.current_export() {
        Some(preview) => {
            let editor = CodeEditor::new(
                "findings-export-preview",
                "Redacted export preview",
                preview.content.clone(),
            )
            .language(preview.format.code_language())
            .read_only(true);
            ui::code_editor(cx, "findings-export-preview", editor)
        }
        None if f.export_busy => ui::empty_state(
            cx,
            "findings-export-rendering",
            "Rendering the report…",
            None,
            None,
        ),
        None => ui::empty_state(
            cx,
            "findings-export-empty",
            "No preview yet",
            Some("Render shows the secret-redacted report in the chosen format."),
            None,
        ),
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(controls_bar)
        .child(strip)
        .child(preview_area)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::path::Path;

    use penta_core::{
        FindingEvidenceRecord, FindingRecord, FindingTriageRecord, PassiveAlertRecord,
        TrafficRecord, WorkspaceStore,
    };

    use super::*;

    #[test]
    fn a_save_whose_triage_failed_keeps_the_form_on_the_stored_finding() {
        let draft = Draft {
            title: "IDOR on invoices".to_string(),
            ..Draft::default()
        };
        let rec = issue("F-manual-1", "IDOR on invoices", "high", "pending").finding;

        let (kept, selected, tone, words) = settle_save(
            Some(draft.clone()),
            Ok(SaveOutcome::TriageNotSaved(
                rec.clone(),
                "disk full".to_string(),
            )),
        );
        // Saving again must update F-manual-1, not insert a second copy.
        assert_eq!(kept.and_then(|d| d.id), Some("F-manual-1".to_string()));
        assert_eq!(selected.as_deref(), Some("F-manual-1"));
        assert_eq!(tone, Tone::Warning);
        assert!(words.contains("not its status") && words.contains("disk full"));

        let (closed, _, tone, _) = settle_save(Some(draft.clone()), Ok(SaveOutcome::Saved(rec)));
        assert!(closed.is_none());
        assert_eq!(tone, Tone::Success);

        let (unchanged, selected, tone, _) = settle_save(Some(draft.clone()), Err("locked".into()));
        assert_eq!(unchanged, Some(draft));
        assert!(selected.is_none());
        assert_eq!(tone, Tone::Danger);
    }

    fn issue(id: &str, title: &str, severity: &str, state: &str) -> IssueRow {
        IssueRow {
            finding: FindingRecord {
                id: id.to_string(),
                title: title.to_string(),
                severity: severity.to_string(),
                vuln_class: "CWE-639".to_string(),
                status: "candidate".to_string(),
                asset_id: Some("origin:127.0.0.1:3000".to_string()),
                traffic_id: None,
                summary: String::new(),
                poc_script: None,
                created_at_ms: 1,
            },
            triage_state: state.to_string(),
            poe_level: "L0".to_string(),
            verification_note: String::new(),
            fingerprint: String::new(),
            host: None,
            path: None,
            evidence: Vec::new(),
            retests: Vec::new(),
            cvss_score: 0.0,
            cvss_vector: String::new(),
            updated_ms: 1,
            lane: FindingLane::Candidate,
            closed_at_ms: None,
        }
    }

    fn lane_issue(id: &str, severity: &str, vuln_class: &str, lane: FindingLane) -> IssueRow {
        let mut row = issue(id, id, severity, "pending");
        row.finding.vuln_class = vuln_class.to_string();
        row.lane = lane;
        row
    }

    #[test]
    fn filter_issues_hides_lanes_turned_off() {
        let issues = vec![
            lane_issue("f-c", "high", "CWE-79", FindingLane::Candidate),
            lane_issue("f-e", "high", "CWE-79", FindingLane::Exploited),
            lane_issue("f-r", "high", "CWE-79", FindingLane::Refuted),
        ];
        let all = [true; 5];
        let only_exploited = [false, true, false];
        let ids: Vec<&str> = filter_issues(&issues, &all, &all, &only_exploited, "")
            .iter()
            .map(|r| r.finding.id.as_str())
            .collect();
        assert_eq!(ids, ["f-e"]);
    }

    #[test]
    fn exploitation_queue_groups_open_candidates_by_owasp_class_most_severe_first() {
        let mut fixed = lane_issue("f-fixed", "critical", "CWE-89", FindingLane::Candidate);
        fixed.triage_state = "fixed".to_string();
        let issues = vec![
            lane_issue("f-xss-low", "low", "CWE-79", FindingLane::Candidate),
            lane_issue("f-idor", "medium", "CWE-639", FindingLane::Candidate),
            lane_issue("f-xss-crit", "critical", "CWE-79", FindingLane::Candidate),
            lane_issue("f-csp", "high", "missing-csp", FindingLane::Candidate),
            // An active-check finding names its check slug, not a CWE.
            lane_issue(
                "f-sqli",
                "high",
                "sql_injection_error",
                FindingLane::Candidate,
            ),
            lane_issue("f-proven", "critical", "CWE-89", FindingLane::Exploited),
            lane_issue("f-refuted", "critical", "CWE-89", FindingLane::Refuted),
            fixed,
        ];
        let queue = exploitation_queue(&issues);
        let shape: Vec<(Option<&str>, Vec<&str>)> = queue
            .iter()
            .map(|(class, rows)| {
                (
                    class.map(penta_agent::OwaspTop10::id),
                    rows.iter().map(|r| r.finding.id.as_str()).collect(),
                )
            })
            .collect();
        assert_eq!(
            shape,
            [
                (Some("A01:2021"), vec!["f-idor"]),
                (Some("A03:2021"), vec!["f-xss-crit", "f-sqli", "f-xss-low"]),
                (None, vec!["f-csp"]),
            ]
        );
    }

    #[test]
    fn sla_due_dates_overdue_and_mttr_come_from_real_times() {
        let sla = SlaPolicy::default();
        let mut open = issue("f-open", "Open high", "high", "pending");
        open.finding.created_at_ms = 0;
        assert_eq!(open.due_ms(&sla), Some(30 * DAY_MS));
        assert!(!open.is_overdue(&sla, 30 * DAY_MS));
        assert!(open.is_overdue(&sla, 30 * DAY_MS + 1));
        assert_eq!(
            due_words(&open, &sla, 33 * DAY_MS).as_deref(),
            Some("Overdue by 3 days")
        );

        let mut refuted = open.clone();
        refuted.lane = FindingLane::Refuted;
        assert_eq!(refuted.due_ms(&sla), None, "refuted findings are not due");

        let mut fixed_a = issue("f-a", "a", "high", "fixed");
        fixed_a.finding.created_at_ms = 0;
        fixed_a.closed_at_ms = Some(2 * DAY_MS);
        let mut fixed_b = issue("f-b", "b", "high", "fixed");
        fixed_b.finding.created_at_ms = DAY_MS;
        fixed_b.closed_at_ms = Some(5 * DAY_MS);
        // Closed with no time on record: left out of MTTR rather than guessed.
        let untimed = issue("f-c", "c", "high", "fixed");
        assert_eq!(fixed_a.due_ms(&sla), None);
        let mttr = mttr_by_severity(&[open, fixed_a, fixed_b, untimed]);
        assert_eq!(
            mttr[1],
            Some(Mttr {
                mean_ms: 3 * DAY_MS,
                fixed: 2
            })
        );
        assert_eq!(mttr_days(mttr[1].unwrap()), "3.0 days");
        assert_eq!(mttr[0], None);
    }

    #[test]
    fn weekly_trend_counts_opened_and_closed_per_monday_week() {
        // 2024-01-01 was a Monday.
        let monday = 1_704_067_200_000;
        let mut a = issue("f-a", "a", "high", "fixed");
        a.finding.created_at_ms = monday + DAY_MS;
        a.closed_at_ms = Some(monday + 8 * DAY_MS);
        let mut b = issue("f-b", "b", "low", "pending");
        b.finding.created_at_ms = monday + 9 * DAY_MS;
        let mut old = issue("f-old", "old", "low", "pending");
        old.finding.created_at_ms = monday - 30 * DAY_MS;
        let weeks = weekly_trend(&[a, b, old], monday + 10 * DAY_MS, 2);
        assert_eq!(
            weeks,
            [
                WeekCount {
                    start_ms: monday,
                    opened: 1,
                    closed: 0
                },
                WeekCount {
                    start_ms: monday + 7 * DAY_MS,
                    opened: 1,
                    closed: 1
                },
            ]
        );
    }

    #[test]
    fn sla_fields_parse_to_a_policy_or_name_the_bad_severity() {
        let fields = ["3", "14", "60", "120", "365"].map(String::from);
        let p = sla_from_fields(SlaPolicy::default(), &fields).unwrap();
        assert_eq!((p.critical_days, p.high_days, p.info_days), (3, 14, 365));
        assert_eq!(p.kev_days, SlaPolicy::default().kev_days);
        let bad = ["3", "soon", "60", "120", "365"].map(String::from);
        assert!(
            sla_from_fields(SlaPolicy::default(), &bad)
                .unwrap_err()
                .starts_with("High")
        );
        let zero = ["0", "14", "60", "120", "365"].map(String::from);
        assert!(sla_from_fields(SlaPolicy::default(), &zero).is_err());
    }

    #[test]
    fn a_finding_recorded_from_a_message_carries_its_url_host_and_exchange() {
        let msg = Message {
            method: "POST".to_string(),
            url: "https://shop.example/api/cart".to_string(),
            host: "shop.example".to_string(),
            record: Some(42),
            source: "History".to_string(),
            ..Message::default()
        };
        let draft = Draft::from_message(&msg);
        assert_eq!(draft.host, "origin:shop.example");
        assert!(
            draft
                .summary
                .starts_with("POST https://shop.example/api/cart")
        );
        assert!(draft.summary.contains("exchange #42"));
        let rec = draft.record(None, "F-new".to_string(), 7);
        assert_eq!(rec.traffic_id, Some(42));
        assert_eq!(rec.status, "candidate");

        let store = WorkspaceStore::open_in_memory().unwrap();
        store.upsert_finding(&rec).unwrap();
        let rows = load_issue_rows(&store).unwrap();
        assert_eq!(rows[0].lane, FindingLane::Candidate);
    }

    #[test]
    fn a_fixed_retest_closes_the_finding_and_a_reproduced_one_proves_it() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let mut rec = issue("F-rt", "Retested", "high", "pending").finding;
        rec.created_at_ms = 10;
        store.upsert_finding(&rec).unwrap();
        store
            .record_finding_retest(
                "F-rt",
                20,
                "reproduced",
                Some(200),
                "Still open",
                Some("abc"),
            )
            .unwrap();
        let row = load_issue_rows(&store).unwrap().remove(0);
        assert_eq!(row.lane, FindingLane::Exploited);
        assert!(row.is_open());
        store
            .record_finding_retest("F-rt", 30, "fixed", Some(403), "Now denied", Some("def"))
            .unwrap();
        let row = load_issue_rows(&store).unwrap().remove(0);
        assert!(!row.is_open(), "a fixed verdict closes the finding");
        assert_eq!(row.closed_at_ms, Some(30));
        let hashes: Vec<_> = row
            .retests
            .iter()
            .map(|r| r.evidence_blob_hash.as_deref())
            .collect();
        assert_eq!(hashes.len(), 2);
        assert!(hashes.contains(&Some("abc")) && hashes.contains(&Some("def")));
    }

    #[test]
    fn filter_issues_keeps_only_ticked_severities_and_states_matching_the_search() {
        let issues = vec![
            issue("f-1", "IDOR on invoices", "high", "confirmed"),
            issue("f-2", "Missing headers", "info", "pending"),
            issue("f-3", "Reflected XSS", "weird-level", "fixed"),
        ];
        let all = [true; 5];
        let lanes = [true; 3];
        let ids = |rows: Vec<&IssueRow>| -> Vec<String> {
            rows.iter().map(|r| r.finding.id.clone()).collect()
        };
        assert_eq!(ids(filter_issues(&issues, &all, &all, &lanes, "")).len(), 3);
        // Off-scale severities count as info.
        let no_info = [true, true, true, true, false];
        assert_eq!(
            ids(filter_issues(&issues, &no_info, &all, &lanes, "")),
            ["f-1"]
        );
        let only_fixed = [false, false, false, true, false];
        assert_eq!(
            ids(filter_issues(&issues, &all, &only_fixed, &lanes, "")),
            ["f-3"]
        );
        assert_eq!(
            ids(filter_issues(&issues, &all, &all, &lanes, "invoice")),
            ["f-1"]
        );
        assert_eq!(
            ids(filter_issues(&issues, &all, &all, &lanes, "127.0.0.1")).len(),
            3
        );
        assert!(filter_issues(&issues, &all, &all, &lanes, "zz-none").is_empty());
    }

    fn rendered(format: ExportFormat, content: &str) -> Result<RedactedExport, String> {
        Ok(RedactedExport {
            format,
            content: content.to_string(),
            secrets_redacted: 0,
            findings_count: 0,
        })
    }

    #[test]
    fn a_superseded_render_of_the_same_format_is_not_shown() {
        let mut s = State::default();
        let first = s.begin_export(ExportFormat::Html, 0);
        s.begin_export(ExportFormat::Markdown, 0);
        s.begin_export(ExportFormat::Html, 0);
        s.finish_export(first, rendered(ExportFormat::Html, "old"))
            .unwrap();
        assert!(s.export_busy, "the third render is still running");
        assert!(s.current_export().is_none());
    }

    #[test]
    fn changing_format_leaves_nothing_to_save_until_its_render_lands() {
        let mut s = State::default();
        let html = s.begin_export(ExportFormat::Html, 0);
        s.finish_export(html, rendered(ExportFormat::Html, "<h1>"))
            .unwrap();
        let md = s.begin_export(ExportFormat::Markdown, 0);
        assert!(s.current_export().is_none(), "pending Markdown render");
        assert!(s.finish_export(md, Err("boom".into())).is_err());
        assert!(s.current_export().is_none(), "failed Markdown render");
        assert!(s.export_filename.ends_with(".md"));
    }

    #[test]
    fn findings_enrichment_joins_triage_evidence_retests_and_location() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let tid = store
            .record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 1000,
                method: "GET".into(),
                host: "127.0.0.1:3000".into(),
                path: "/api/invoices/102".into(),
                status_code: 200,
                ..TrafficRecord::default()
            })
            .unwrap();

        let finding = FindingRecord {
            id: "F-IDOR-1".into(),
            title: "IDOR on /api/invoices/{id}".into(),
            severity: "high".into(),
            vuln_class: "CWE-639".into(),
            status: "verified".into(),
            asset_id: Some("origin:127.0.0.1:3000".into()),
            traffic_id: Some(tid),
            summary: "Cross-tenant invoice read.".into(),
            poc_script: Some("curl -s http://127.0.0.1:3000/api/invoices/102".into()),
            created_at_ms: 1001,
        };
        store.upsert_finding(&finding).unwrap();
        store
            .upsert_finding_triage(&FindingTriageRecord {
                finding_id: "F-IDOR-1".into(),
                fingerprint: "fp-custom-123".into(),
                poe_level: "L3".into(),
                triage_status: "confirmed".into(),
                verification_note: "Replayed with UserA token".into(),
                updated_at_ms: 1002,
            })
            .unwrap();
        store
            .bind_finding_evidence(&FindingEvidenceRecord {
                id: 0,
                finding_id: "F-IDOR-1".into(),
                traffic_id: tid,
                poe_level: "L3".into(),
                note: "Invoice response".into(),
                created_at_ms: 1003,
            })
            .unwrap();
        store
            .record_finding_retest(
                "F-IDOR-1",
                1004,
                "reproduced",
                Some(200),
                "Still 200 OK",
                None,
            )
            .unwrap();

        let rows = load_issue_rows(&store).unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.triage_state, "confirmed");
        assert_eq!(row.poe_level, "L3");
        assert_eq!(row.fingerprint, "fp-custom-123");
        assert_eq!(row.location_label(), "127.0.0.1:3000/api/invoices/102");
        assert_eq!(row.evidence.len(), 1);
        assert_eq!(row.retests.len(), 1);
        assert!(row.cvss_score > 0.0);
        assert_eq!(
            extract_request_from_poc(row.finding.poc_script.as_deref().unwrap()),
            Some((
                "GET".to_string(),
                "http://127.0.0.1:3000/api/invoices/102".to_string()
            ))
        );
    }

    #[test]
    fn issues_list_most_severe_first() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        for (id, sev, at) in [
            ("F-low", "low", 1),
            ("F-odd", "Unknown", 2),
            ("F-crit", "CRITICAL", 3),
            ("F-med", "medium", 4),
            ("F-high", "high", 5),
        ] {
            store
                .upsert_finding(&FindingRecord {
                    id: id.into(),
                    title: id.into(),
                    severity: sev.into(),
                    vuln_class: "CWE-1".into(),
                    status: "candidate".into(),
                    asset_id: None,
                    traffic_id: None,
                    summary: String::new(),
                    poc_script: None,
                    created_at_ms: at,
                })
                .unwrap();
        }
        let ids: Vec<String> = load_issue_rows(&store)
            .unwrap()
            .into_iter()
            .map(|r| r.finding.id)
            .collect();
        assert_eq!(ids, ["F-crit", "F-high", "F-med", "F-low", "F-odd"]);
    }

    #[test]
    fn redacted_export_scrubs_secrets_across_all_formats() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let leaked_token = format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV");
        store
            .upsert_finding(&FindingRecord {
                id: "F-SEC-1".into(),
                title: "Exposed GitHub Token".into(),
                severity: "critical".into(),
                vuln_class: "CWE-798".into(),
                status: "verified".into(),
                asset_id: Some("origin:api.example.test".into()),
                traffic_id: None,
                summary: format!("Response body leaked token {leaked_token} in JSON."),
                poc_script: Some(format!(
                    "curl -H 'Authorization: Bearer {leaked_token}' https://api.example.test/me"
                )),
                created_at_ms: 2000,
            })
            .unwrap();

        for fmt in ExportFormat::ALL {
            let scope = ["api.example.test".to_string()];
            let exported = render_redacted_export(&store, "demo-ws", &scope, fmt).unwrap();
            assert_eq!(exported.findings_count, 1);
            assert!(
                !exported.content.contains(&leaked_token),
                "format {:?} failed to redact secret",
                fmt
            );
            assert!(
                exported.secrets_redacted > 0,
                "format {:?} should report redacted secret count > 0",
                fmt
            );
        }

        let pdf = render_redacted_export(&store, "demo-ws", &[], ExportFormat::Pdf).unwrap();
        assert!(
            pdf.content.starts_with("%PDF-1.4") && pdf.content.contains("Exposed GitHub Token")
        );
        // The redacted PDF passes the save gate; the same layout with the secret is refused.
        let pdf_path = Path::new("/tmp/ws/reports/r.pdf");
        assert!(host::report_content_to_write(pdf_path, &pdf.content).is_ok());
        let leaked_pdf = pdf
            .content
            .replacen("Exposed GitHub Token", &leaked_token, 1);
        assert!(host::report_content_to_write(pdf_path, &leaked_pdf).is_err());
        let attestation =
            render_redacted_export(&store, "demo-ws", &[], ExportFormat::Attestation).unwrap();
        assert!(attestation.content.contains("Exposed GitHub Token"));

        // Report path traversal guard
        let ws = Path::new("/tmp/ws");
        assert!(validated_report_path(ws, "penta-report.html").is_ok());
        assert!(validated_report_path(ws, "penta-report.sarif").is_ok());
        assert!(validated_report_path(ws, "penta-report.pdf").is_ok());
        assert!(validated_report_path(ws, "../escape.html").is_err());
        assert!(validated_report_path(ws, "bad.exe").is_err());
    }

    #[test]
    fn a_clean_pdf_report_is_saved_unchanged_by_the_secret_gate() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        for i in 0..8 {
            store
                .upsert_finding(&FindingRecord {
                    id: format!("F-{i}"),
                    title: format!("IDOR on invoice {i}"),
                    severity: ["critical", "high", "medium", "low"][i % 4].into(),
                    vuln_class: "sql_injection_error".into(),
                    status: "candidate".into(),
                    asset_id: Some("origin:shop.example.test".into()),
                    traffic_id: Some(i as i64 + 1),
                    summary: "GET https://shop.example.test/api/invoices/102?id=7 returned \
                              another tenant's invoice (HTTP 200)."
                        .into(),
                    poc_script: Some(
                        "curl -i -H 'Accept: application/json' \
                         https://shop.example.test/api/invoices/102"
                            .into(),
                    ),
                    created_at_ms: 1_700_000_000_000 + i as i64,
                })
                .unwrap();
            store
                .record_finding_retest(
                    &format!("F-{i}"),
                    1_700_000_100_000,
                    "reproduced",
                    Some(200),
                    "still 200",
                    Some(&format!("{i:x}").repeat(64)[..64]),
                )
                .unwrap();
        }
        let pdf = render_redacted_export(&store, "shop", &[], ExportFormat::Pdf).unwrap();
        assert_eq!(pdf.secrets_redacted, 0);
        let saved = host::report_content_to_write(Path::new("/tmp/ws/reports/r.pdf"), &pdf.content)
            .expect("a clean PDF is not refused");
        assert_eq!(saved, pdf.content);
    }

    #[test]
    fn passive_alert_promotion_creates_finding_evidence_and_deduplicates() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let tid = store
            .record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 3000,
                method: "GET".into(),
                host: "app.example.test".into(),
                path: "/users/101".into(),
                status_code: 200,
                ..TrafficRecord::default()
            })
            .unwrap();

        store
            .record_passive_alert(&PassiveAlertRecord {
                id: 0,
                traffic_id: Some(tid),
                rule_id: "missing-csp".into(),
                severity: "medium".into(),
                title: "Missing Content-Security-Policy Header".into(),
                host: "app.example.test".into(),
                path: "/users/101".into(),
                evidence: "Response lacked Content-Security-Policy header".into(),
                promoted_finding_id: None,
                created_at_ms: 3001,
            })
            .unwrap();
        let alert_id = store.list_passive_alerts(10).unwrap()[0].id;

        let (finding, created) = promote_passive_alert_in_store(&store, alert_id).unwrap();
        assert!(created);
        assert_eq!(finding.vuln_class, "missing-csp");
        assert_eq!(store.list_findings().unwrap().len(), 1);
        assert_eq!(
            store
                .list_finding_evidence(Some(&finding.id))
                .unwrap()
                .len(),
            1
        );
        let alerts = store.list_passive_alerts(10).unwrap();
        assert_eq!(
            alerts[0].promoted_finding_id.as_deref(),
            Some(finding.id.as_str())
        );

        // A second passive alert on a sibling numeric ID path (/users/202) produces a distinct
        // alert row but collapses to the exact same normalized finding fingerprint (/users/{id}).
        let tid2 = store
            .record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 3001,
                method: "GET".into(),
                host: "app.example.test".into(),
                path: "/users/202".into(),
                status_code: 200,
                ..TrafficRecord::default()
            })
            .unwrap();
        store
            .record_passive_alert(&PassiveAlertRecord {
                id: 0,
                traffic_id: Some(tid2),
                rule_id: "missing-csp".into(),
                severity: "medium".into(),
                title: "Missing Content-Security-Policy Header".into(),
                host: "app.example.test".into(),
                path: "/users/202".into(),
                evidence: "Duplicate alert on sibling user ID".into(),
                promoted_finding_id: None,
                created_at_ms: 3002,
            })
            .unwrap();
        let dup_alert_id = store
            .list_passive_alerts(10)
            .unwrap()
            .into_iter()
            .find(|a| a.id != alert_id)
            .unwrap()
            .id;
        let (reused, created_second) =
            promote_passive_alert_in_store(&store, dup_alert_id).unwrap();
        assert!(!created_second);
        assert_eq!(reused.id, finding.id);
        assert_eq!(store.list_findings().unwrap().len(), 1);
    }

    #[test]
    fn coverage_entry_validation_enforces_canonical_outcomes() {
        let ok = validate_coverage_entry(
            "cov-1".into(),
            "/api/orders".into(),
            "IDOR".into(),
            "no_issue_found",
            String::new(),
            "Verified 403".into(),
        );
        assert!(ok.is_ok());

        let bad_outcome = validate_coverage_entry(
            "cov-2".into(),
            "/api/orders".into(),
            "IDOR".into(),
            "made_up_outcome",
            String::new(),
            String::new(),
        );
        assert!(bad_outcome.is_err());

        let empty_surface = validate_coverage_entry(
            "cov-3".into(),
            "   ".into(),
            "IDOR".into(),
            "ruled_out",
            String::new(),
            String::new(),
        );
        assert!(empty_surface.is_err());
    }
}
