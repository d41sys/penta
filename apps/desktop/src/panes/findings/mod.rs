//! Findings pane: verified & candidate issues with PoE evidence, triage, lanes (candidate,
//! exploited, not exploitable), one-click HTTP retest with its verdict history, remediation SLA
//! due dates and MTTR, the exploitation queue, live Passive Security Scanner alerts with
//! promotion, the Coverage ledger, and secret-redacted multi-format report export (`HTML`,
//! `PDF`, `Markdown`, `JSON`, `CSV`, `SARIF`, attestation).
//!
//! Issues and the exploitation queue are a rail of findings (grouped by severity or state)
//! beside the chosen one's detail, which reads top to bottom over its actions; Passive alerts a
//! table beside the alert over its exchange; Coverage a form over the ledger; Export the
//! redacted preview.
//!
//! Other panes open findings through [`record_issue`], [`show_finding`] and
//! [`show_passive_alert`].

mod coverage;
mod detail;
mod edit;
mod evidence;
mod export;
mod host;
mod issues;
#[cfg(test)]
mod live;
mod model;
mod passive;
mod queue;
mod rail;
mod screenshots;
mod sla;
#[cfg(test)]
mod tests;
mod verdict;
pub mod words;

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Instant;

use domain::{
    CoverageEntryRecord, EventKind, FindingLane, FindingRetestRecord, MachineEffect,
    PassiveAlertRecord, RetestVerdict, SlaPolicy, TrafficRecord, WorkspaceEvent,
};
use policy::stop::Reach;
use weft::kit::{ContextMenuModel, Tone};
use weft::{Act, Builtin, Cx, El, Strings, col};

use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::panes::editor;
use crate::panes::history::HistoryDetail;
use crate::panes::message::Message;
use crate::panes::refresh::{Due, Refresh};
use crate::shell::job_ended::{End, Ended, Job};
use edit::Draft;
use issues::{DEFAULT_COLS, NCOLS};
use ui::{self, Size};

pub(crate) use model::{
    DAY_MS, IssueRow, Mttr, WeekCount, load_issue_rows, mttr_by_severity, weekly_trend,
};
use model::{ExportFormat, FindingsTab, RedactedExport};
pub(crate) use sla::mttr_days;
use ui::listing::{self as table, Cache};

/// The rows a table lists: places in the pane's issues.
type Listing = table::Listing<usize>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenMenu {
    EditSeverity,
    EditStatus,
    EditPoe,
    BindPoe,
    EvidencePick,
    QueueLane,
    QueueClass,
    CovOutcome,
    ExportFormat,
    /// The detail's Mark menu.
    Mark,
}

/// The toolbar panel that is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Panel {
    Filter,
    Columns,
    Sla,
    /// The dialog that binds an exchange to the chosen finding as evidence.
    Bind,
    /// The dialog that asks whether a saved report is replaced.
    Overwrite,
    /// The dialog that asks whether a screenshot is removed.
    RemoveScreenshot,
}

/// What another pane asked to be shown, kept until the findings have loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reveal {
    Finding(String),
    PassiveAlert(i64),
}

/// The states the queue's filter offers: every lane, or one.
const QUEUE_LANES: [Option<FindingLane>; 4] = [
    None,
    Some(FindingLane::Candidate),
    Some(FindingLane::Exploited),
    Some(FindingLane::Refuted),
];

pub struct State {
    tab: FindingsTab,
    open_menu: Option<OpenMenu>,
    panel: Option<Panel>,
    /// The findings as read; whatever changes them goes through [`State::issues_changed`].
    issues: Vec<Rc<IssueRow>>,
    /// Moves with every change of `issues`: what is built from them keys on it.
    issues_rev: u64,
    /// Where each finding stands in `issues`, by id.
    issue_at: HashMap<String, usize>,
    /// How many of `issues` the queue lists, whatever its filters.
    queue_total: usize,
    /// The rows each table lists, held until what they are made from changes.
    issue_list: Cache<usize>,
    queue_list: Cache<usize>,
    /// The same rows under their headings, as the rail shows them.
    issue_rail: Cache<rail::Item>,
    queue_rail: Cache<rail::Item>,
    group_by: rail::GroupBy,
    passive_alerts: Vec<PassiveAlertRecord>,
    coverage: Vec<CoverageEntryRecord>,
    /// The recorded exchanges the issues point at, by id.
    exchanges: HashMap<i64, TrafficRecord>,
    severities: [bool; 5],
    states: [bool; 5],
    lanes: [bool; 3],
    /// Whether the list shows findings a newer result disagrees on, and the others.
    new_results: [bool; 2],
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
    /// The queue's chosen item: kept apart from the issue list's choice.
    queue_selected: Option<String>,
    /// Which of [`QUEUE_LANES`] the queue shows.
    queue_lane: usize,
    /// Which class the queue shows: 0 every class, else `model::class_slot + 1`.
    queue_class: usize,
    selected_alert: Option<i64>,
    /// Which of a finding's exchanges its evidence shows, in the order of
    /// `evidence::exchanges_of`, and the finding that choice was made for (the choice of
    /// another finding is not this one's).
    evidence_pick: usize,
    evidence_of: Option<String>,
    /// The exchange the evidence pair shows (read with its views laid out), the one asked for
    /// and why a read failed; `exchange_rev` moves with every exchange shown.
    exchange: Option<HistoryDetail>,
    exchange_want: Option<i64>,
    exchange_error: Option<(i64, String)>,
    exchange_rev: u64,
    pair: editor::pair::State,
    request_menu: ContextMenuModel,
    response_menu: ContextMenuModel,
    checked: HashSet<String>,
    /// The form open in the detail, when one is.
    draft: Option<Draft>,
    /// The number the last form opened got (`Draft::serial`).
    draft_seq: u64,
    save_busy: bool,
    // Evidence binding draft
    bind_traffic_id: String,
    bind_poe_level: String,
    bind_note: String,
    pub(crate) retest_busy: bool,
    /// An answer to a newer result is on its way to the store.
    answer_busy: bool,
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
    /// The screenshot editor of the chosen finding.
    shots: screenshots::State,
    /// Each tab's list beside its detail; Passive alerts' detail also over its evidence.
    issues_split: ui::SplitState,
    queue_split: ui::SplitState,
    passive_split: ui::SplitState,
    passive_detail_split: ui::SplitState,
    export_filename: String,
    /// The report name a save found already saved, while the dialog asks about replacing it.
    overwrite: Option<String>,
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
            issues_rev: 0,
            issue_at: HashMap::new(),
            queue_total: 0,
            issue_list: Cache::default(),
            queue_list: Cache::default(),
            issue_rail: Cache::default(),
            queue_rail: Cache::default(),
            group_by: rail::GroupBy::default(),
            passive_alerts: Vec::new(),
            coverage: Vec::new(),
            exchanges: HashMap::new(),
            severities: [true; 5],
            states: [true; 5],
            lanes: [true; 3],
            new_results: [true; 2],
            columns: DEFAULT_COLS,
            sla: SlaPolicy::default(),
            sla_fields: Default::default(),
            reveal: None,
            issues_search: String::new(),
            passive_search: String::new(),
            selected_id: None,
            queue_selected: None,
            queue_lane: 0,
            queue_class: 0,
            selected_alert: None,
            evidence_pick: 0,
            evidence_of: None,
            exchange: None,
            exchange_want: None,
            exchange_error: None,
            exchange_rev: 0,
            pair: editor::pair::State::default(),
            request_menu: ContextMenuModel::new(),
            response_menu: ContextMenuModel::new(),
            checked: HashSet::new(),
            draft: None,
            draft_seq: 0,
            save_busy: false,
            bind_traffic_id: "1".to_string(),
            bind_poe_level: "L1".to_string(),
            bind_note: String::new(),
            retest_busy: false,
            answer_busy: false,
            issue_menu: ContextMenuModel::new(),
            issue_menu_row: None,
            message_menu: ContextMenuModel::new(),
            menu_message: None,
            cov_surface: String::new(),
            cov_risk: String::new(),
            cov_outcome: "no_issue_found".to_string(),
            cov_reason: String::new(),
            export_format: ExportFormat::Html,
            export_preview: None,
            shots: screenshots::State::default(),
            issues_split: ui::SplitState::default(),
            queue_split: ui::SplitState::default(),
            passive_split: ui::SplitState::default(),
            passive_detail_split: ui::SplitState::default(),
            export_filename: ExportFormat::Html.default_filename(now_ms()),
            overwrite: None,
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
        self.issue_at.get(id).map(|&at| &*self.issues[at])
    }

    /// Takes `issues` as the findings: what is built from them is made again.
    fn set_issues(&mut self, issues: Vec<IssueRow>) {
        self.issues = issues.into_iter().map(Rc::new).collect();
        self.issues_changed();
    }

    /// The findings changed (their rows, their order, their lanes).
    fn issues_changed(&mut self) {
        self.issues_rev = self.issues_rev.wrapping_add(1);
        self.issue_at = self
            .issues
            .iter()
            .enumerate()
            .map(|(at, i)| (i.finding.id.clone(), at))
            .collect();
        self.queue_total = self.issues.iter().filter(|i| model::in_queue(i)).count();
    }

    /// Opens `draft` as the form in the detail, with a number of its own.
    fn open_draft(&mut self, mut draft: Draft) {
        self.draft_seq += 1;
        draft.serial = self.draft_seq;
        self.draft = Some(draft);
    }

    /// The rows the Issues table lists under its filter and search.
    fn issue_listing(&self) -> Rc<ui::Held<Listing>> {
        let stamp = table::stamp((
            self.issues_rev,
            self.severities,
            self.states,
            self.lanes,
            self.new_results,
            &self.issues_search,
        ));
        self.issue_list.get(stamp, || {
            let mut places = model::filter_issues(
                &self.issues,
                &self.severities,
                &self.states,
                &self.lanes,
                &self.issues_search,
            );
            places
                .retain(|&at| self.new_results[usize::from(self.issues[at].new_result.is_none())]);
            Listing::new(places, |&at| self.issues[at].finding.id.clone())
        })
    }

    /// The rows the queue lists under its state and class filters, most severe first.
    fn queue_listing(&self) -> Rc<ui::Held<Listing>> {
        let stamp = table::stamp((self.issues_rev, self.queue_lane, self.queue_class));
        self.queue_list.get(stamp, || {
            Listing::new(
                model::queue_rows(
                    &self.issues,
                    QUEUE_LANES[self.queue_lane],
                    self.queue_class.checked_sub(1),
                ),
                |&at| self.issues[at].finding.id.clone(),
            )
        })
    }

    /// The Issues rail: [`State::issue_listing`] under its headings.
    fn issue_rail(&self) -> Rc<ui::Held<rail::Listing>> {
        let stamp = table::stamp((
            self.issues_rev,
            self.severities,
            self.states,
            self.lanes,
            self.new_results,
            &self.issues_search,
            self.group_by,
        ));
        self.issue_rail.get(stamp, || {
            rail::grouped(&self.issue_listing().rows, &self.issues, self.group_by)
        })
    }

    /// The queue's rail: [`State::queue_listing`] under its headings.
    fn queue_rail(&self) -> Rc<ui::Held<rail::Listing>> {
        let stamp = table::stamp((
            self.issues_rev,
            self.queue_lane,
            self.queue_class,
            self.group_by,
        ));
        self.queue_rail.get(stamp, || {
            rail::grouped(&self.queue_listing().rows, &self.issues, self.group_by)
        })
    }

    /// The queue's chosen item: the one picked while it is listed, else the first the rail
    /// shows.
    fn queue_chosen(&self) -> Option<&IssueRow> {
        let rows = self.queue_listing();
        let picked = self
            .queue_selected
            .as_deref()
            .and_then(|id| self.issue_at.get(id))
            .copied()
            .filter(|at| rows.lists(at));
        let at = picked.or_else(|| rail::first(&self.queue_rail()))?;
        Some(&*self.issues[at])
    }

    /// The finding whose evidence the tab on screen shows.
    fn chosen_finding_id(&self) -> Option<&str> {
        match self.tab {
            FindingsTab::Issues => self.selected_id.as_deref(),
            FindingsTab::Queue => self.queue_chosen().map(|i| i.finding.id.as_str()),
            _ => None,
        }
    }

    fn selected_alert_record(&self) -> Option<&PassiveAlertRecord> {
        let id = self.selected_alert?;
        let needle = model::alert_needle(&self.passive_search);
        self.passive_alerts
            .iter()
            .find(|a| a.id == id)
            .filter(|a| model::alert_matches(a, &needle))
    }

    /// The exchange the evidence of the tab on screen is about.
    fn wanted_exchange(&self) -> Option<i64> {
        match self.tab {
            FindingsTab::Issues => self
                .selected_issue()
                .and_then(|i| evidence::exchange_at(i, self.evidence_pick)),
            FindingsTab::Queue => self
                .queue_chosen()
                .and_then(|i| evidence::exchange_at(i, self.evidence_pick)),
            FindingsTab::PassiveAlerts => self.selected_alert_record().and_then(|a| a.traffic_id),
            FindingsTab::Coverage | FindingsTab::Export => None,
        }
    }

    /// How many filter groups hide something.
    fn active_filters(&self) -> usize {
        usize::from(self.severities.contains(&false))
            + usize::from(self.states.contains(&false))
            + usize::from(self.lanes.contains(&false))
            + usize::from(self.new_results.contains(&false))
    }

    fn next_id(&mut self, prefix: &str) -> String {
        self.next_seq = self.next_seq.saturating_add(1);
        format!("{prefix}-{}-{}", now_ms(), self.next_seq)
    }
}

// ---- Lifecycle & live events -------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.findings.loaded && !app.findings.loading {
        editor::pair::load_wrap(app, |s| &mut s.findings.pair);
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
        Due::Later(wait) => app.later(wait, |app, _| read_again(app)),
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

pub use screenshots::{flush_pending, on_file_choice};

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
                f.set_issues(snap.issues);
                f.passive_alerts = snap.passive_alerts;
                f.coverage = snap.coverage;
                f.exchanges = snap.exchanges;
                f.sla = snap.sla;
                f.checked.retain(|id| f.issue_at.contains_key(id));
                let keep_sel = f
                    .selected_id
                    .as_deref()
                    .is_some_and(|id| f.issue_at.contains_key(id));
                if f.queue_selected
                    .as_deref()
                    .is_some_and(|id| !f.issue_at.contains_key(id))
                {
                    f.queue_selected = None;
                }
                let mut closed = None;
                if !keep_sel {
                    f.selected_id = f.issues.first().map(|i| i.finding.id.clone());
                    f.open_menu = None;
                    // A form for the finding that is gone has nothing to save to.
                    if f.draft.as_ref().is_some_and(|d| d.id.is_some()) {
                        closed = f.draft.take().and_then(|d| d.id);
                    }
                }
                if f.selected_alert
                    .is_some_and(|id| !f.passive_alerts.iter().any(|a| a.id == id))
                {
                    f.selected_alert = None;
                }
                if let Some(id) = closed {
                    app.toast(
                        Tone::Warning,
                        app.format("findings.toast.form_closed", &[("id", &id)]),
                    );
                }
            }
            Err(e) => {
                app.findings.load_error = Some(e);
                app.read_failed();
            }
        }
        if app.findings.load_error.is_none()
            && let Some(reveal) = app.findings.reveal.take()
        {
            apply_reveal(app, reveal);
        }
        sync_exchange(app);
        if app.findings.pending_reload {
            app.findings.pending_reload = false;
            on_lag(app);
        }
    });
}

/// Reads the exchange the evidence on screen is about, unless it is the one held (or one a
/// read is already on its way with). A failed read is tried again at the next call.
fn sync_exchange(app: &mut App) {
    // The choice among a finding's exchanges is that finding's: another finding shows its first.
    let owner = app.findings.chosen_finding_id().map(str::to_string);
    if app.findings.evidence_of != owner {
        app.findings.evidence_pick = 0;
        app.findings.evidence_of = owner;
    }
    let want = app.findings.wanted_exchange();
    let f = &mut app.findings;
    if f.exchange_want == want && f.exchange_error.is_none() {
        return;
    }
    f.exchange_want = want;
    f.exchange_error = None;
    let Some(id) = want else {
        f.exchange = None;
        return;
    };
    if f.exchange
        .as_ref()
        .is_some_and(|d| d.detail.record.id == id)
    {
        return;
    }
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(host.history_detail(id), move |app, _, result| {
        let f = &mut app.findings;
        if f.exchange_want != Some(id) {
            return;
        }
        match result {
            Ok(d) => {
                f.exchange = Some(d);
                f.exchange_rev = f.exchange_rev.wrapping_add(1);
            }
            Err(e) => {
                f.exchange = None;
                f.exchange_error = Some((id, e));
            }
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

/// The description in the form that is open.
#[cfg(test)]
pub fn drafted(app: &App) -> Option<&str> {
    app.findings
        .draft
        .as_ref()
        .map(|draft| draft.summary.as_str())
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
        sync_exchange(app);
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
            if f.issue_at.contains_key(&id) {
                // Shown even when the filter or the search would hide it.
                show_issue(app, id);
            } else {
                app.toast(
                    Tone::Warning,
                    app.format("findings.toast.not_here", &[("id", &id)]),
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
                    app.format("findings.toast.alert_not_listed", &[("id", &aid)]),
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
    sync_exchange(app);
}

fn select_queue_item(app: &mut App, id: String) {
    if app.findings.queue_chosen().map(|r| r.finding.id.as_str()) != Some(id.as_str()) {
        app.findings.open_menu = None;
    }
    app.findings.queue_selected = Some(id);
    sync_exchange(app);
}

fn select_alert(app: &mut App, id: i64) {
    app.findings.selected_alert = Some(id);
    sync_exchange(app);
}

/// Another of the queue's states is shown.
fn set_queue_lane(app: &mut App, lane: usize) {
    app.findings.queue_lane = lane.min(QUEUE_LANES.len() - 1);
    sync_exchange(app);
}

/// Another of the queue's classes is shown (0 every class, else a class slot + 1).
fn set_queue_class(app: &mut App, class: usize) {
    app.findings.queue_class = class.min(model::OTHER_CLASS + 1);
    sync_exchange(app);
}

/// The Issues table on the finding `id`, whatever the filters and the search hide of it: they
/// are cleared so its row shows.
fn show_issue(app: &mut App, id: String) {
    let f = &mut app.findings;
    f.tab = FindingsTab::Issues;
    f.severities = [true; 5];
    f.states = [true; 5];
    f.lanes = [true; 3];
    f.new_results = [true; 2];
    f.issues_search.clear();
    select_issue(app, id);
}

/// Shows the `pick`th exchange of the chosen finding as its evidence.
fn pick_evidence(app: &mut App, pick: usize) {
    sync_exchange(app);
    app.findings.evidence_pick = pick;
    sync_exchange(app);
}

fn set_panel(app: &mut App, panel: Panel, open: bool) {
    app.findings.panel = open.then_some(panel);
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
                let state = app.text(words::triage_key(state));
                app.toast(
                    Tone::Success,
                    app.plural(
                        "findings.toast.marked",
                        changed as f64,
                        &[("count", &changed), ("state", &state)],
                    ),
                );
                reload(app);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("findings.toast.triage_failed", &[("error", &e)]),
            ),
        },
    );
}

fn bulk_triage(app: &mut App, state: &'static str) {
    let ids: Vec<String> = app.findings.checked.iter().cloned().collect();
    set_triage(app, ids, state);
}

/// Puts `ids` in `lane`: the rows change at once and the store follows; a store that fails puts
/// each row back where it was.
fn set_lane(app: &mut App, ids: Vec<String>, lane: FindingLane) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let before: Vec<(String, FindingLane)> = app
        .findings
        .issues
        .iter_mut()
        .filter(|i| ids.contains(&i.finding.id))
        .map(|i| {
            let i = Rc::make_mut(i);
            (i.finding.id.clone(), std::mem::replace(&mut i.lane, lane))
        })
        .collect();
    if before.is_empty() {
        return;
    }
    app.findings.issues_changed();
    let ids: Vec<String> = before.iter().map(|(id, _)| id.clone()).collect();
    sync_exchange(app);
    app.spawn(
        host.findings_set_lane(ids, lane),
        move |app, _, result| match result {
            Ok(changed) => {
                let key = match lane {
                    FindingLane::Candidate => "findings.toast.moved_candidate",
                    FindingLane::Exploited => "findings.toast.moved_exploited",
                    FindingLane::Refuted => "findings.toast.moved_refuted",
                };
                app.toast(
                    Tone::Success,
                    app.plural(key, changed as f64, &[("count", &changed)]),
                );
                reload(app);
            }
            Err(e) => {
                for (id, was) in before {
                    if let Some(row) = app
                        .findings
                        .issues
                        .iter_mut()
                        .find(|i| i.finding.id == id && i.lane == lane)
                    {
                        Rc::make_mut(row).lane = was;
                    }
                }
                app.findings.issues_changed();
                sync_exchange(app);
                app.toast(
                    Tone::Danger,
                    app.format("findings.toast.state_failed", &[("error", &e)]),
                );
            }
        },
    );
}

/// The queue's item `id` goes where `mv` says. A move its lane does not offer is not made.
fn move_queue_item(app: &mut App, id: &str, mv: model::QueueMove) {
    let offered = app
        .findings
        .issues
        .iter()
        .find(|i| i.finding.id == id)
        .is_some_and(|i| model::queue_moves(i.lane).contains(&mv));
    if offered {
        set_lane(app, vec![id.to_string()], mv.lane());
    }
}

fn bulk_lane(app: &mut App, lane: FindingLane) {
    let ids: Vec<String> = app.findings.checked.iter().cloned().collect();
    set_lane(app, ids, lane);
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
            app.toast(
                Tone::Success,
                app.plural(
                    "findings.toast.deleted",
                    deleted as f64,
                    &[("count", &deleted)],
                ),
            );
            reload(app);
        }
        Err(e) => app.toast(
            Tone::Danger,
            app.format("findings.toast.delete_failed", &[("error", &e)]),
        ),
    });
}

fn bulk_delete(app: &mut App) {
    let ids: Vec<String> = app.findings.checked.iter().cloned().collect();
    delete_issues(app, ids);
}

fn retest_selected(app: &mut App) {
    if let Some(id) = app.findings.selected_id.clone() {
        retest(app, id);
    }
}

/// Replay the finding `finding_id`; the store records the verdict, a `fixed` verdict closing
/// the finding and a `still_vulnerable` one moving it to the exploited lane.
fn retest(app: &mut App, finding_id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.findings.retest_busy {
        return;
    }
    app.findings.retest_busy = true;
    app.may_notify();
    let began = Instant::now();
    let ticket = policy::stop::Ticket::now();
    app.spawn(host.findings_retest(finding_id), move |app, _, result| {
        app.findings.retest_busy = false;
        let verdict = result.as_ref().ok().map(|(rt, _)| rt.verdict.as_str());
        if let Some(end) = retest_end(ticket.stopped_by(), verdict) {
            let ended = Ended {
                job: Job::Retest,
                end,
                count: None,
            };
            app.job_ended(ended, began.elapsed());
        }
        match result {
            Ok((rt, effect)) => {
                let (tone, words) = retest_toast(app, &rt, effect);
                app.toast(tone, words);
                reload(app);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("findings.toast.retest_failed", &[("error", &e)]),
            ),
        }
    });
}

/// How a retest with this verdict, `None` for none, ended when `stop` was made since it began;
/// `None` when the person stopped it.
fn retest_end(stop: Option<Reach>, verdict: Option<&str>) -> Option<End> {
    let end = match (stop, verdict) {
        (Some(Reach::Everything), _) => return None,
        (Some(Reach::Sending), None) => End::Stopped,
        (None, None) => End::Failed,
        (_, Some(verdict)) => match RetestVerdict::parse(verdict) {
            Ok(RetestVerdict::StillVulnerable | RetestVerdict::Fixed) => End::Finished,
            Ok(RetestVerdict::AuthFailed | RetestVerdict::ExecutionFailed) => End::Failed,
            Ok(RetestVerdict::Inconclusive) | Err(_) => End::Incomplete,
        },
    };
    Some(end)
}

/// What a retest is told as: its verdict and what it saw, and, when a person's verdict stayed,
/// that the finding was not changed.
fn retest_toast(app: &App, rt: &FindingRetestRecord, effect: MachineEffect) -> (Tone, String) {
    // A run that could not tell has no result a person's verdict could have held off.
    let told = matches!(rt.verdict.as_str(), "fixed" | "still_vulnerable");
    let (key, tone) = match effect {
        MachineEffect::Disagrees => ("findings.toast.retest_disagrees", Tone::Warning),
        MachineEffect::Silent if told => ("findings.toast.retest_stays", Tone::Warning),
        MachineEffect::Unjudged | MachineEffect::Silent | MachineEffect::Agrees => {
            ("findings.toast.retest", verdict_tone(&rt.verdict))
        }
    };
    let verdict = verdict_key(&rt.verdict).map_or_else(|| rt.verdict.clone(), |key| app.text(key));
    let words = app.format(key, &[("verdict", &verdict), ("summary", &rt.summary)]);
    (tone, words)
}

// ---- Helpers -----------------------------------------------------------------------------

fn lane_tone(lane: FindingLane) -> Tone {
    match lane {
        FindingLane::Exploited => Tone::Danger,
        FindingLane::Candidate => Tone::Neutral,
        FindingLane::Refuted => Tone::Success,
    }
}

/// "Overdue by 3 days" or "Due in 12 days".
fn due_words(words: &Strings, issue: &IssueRow, sla: &SlaPolicy, now: i64) -> Option<String> {
    let due = issue.due_ms(sla)?;
    let days = (due - now).abs() / DAY_MS;
    let key = if now > due {
        "findings.due.overdue"
    } else {
        "findings.due.in"
    };
    Some(words.plural(key, days as f64, &[("count", &days)]))
}

/// The word for a stored retest verdict, as `RetestVerdict::words` says it in English; `None`
/// for a value it does not know.
fn verdict_key(verdict: &str) -> Option<&'static str> {
    RetestVerdict::parse(verdict)
        .ok()
        .map(|verdict| match verdict {
            RetestVerdict::StillVulnerable => "findings.verdict.still_vulnerable",
            RetestVerdict::Fixed => "findings.verdict.fixed",
            RetestVerdict::Inconclusive => "findings.verdict.inconclusive",
            RetestVerdict::AuthFailed => "findings.verdict.auth_failed",
            RetestVerdict::ExecutionFailed => "findings.verdict.execution_failed",
        })
}

/// [`verdict_key`] in words, or the stored value.
fn verdict_label<'a>(words: &'a Strings, verdict: &'a str) -> &'a str {
    verdict_key(verdict).map_or(verdict, |key| words.get(key))
}

fn verdict_tone(verdict: &str) -> Tone {
    match verdict {
        "fixed" => Tone::Success,
        "still_vulnerable" => Tone::Danger,
        _ => Tone::Warning,
    }
}

/// A coverage outcome in words: `no_issue_found` reads "No issue found". One the ledger does not
/// define (an imported row) is shown as stored.
fn outcome_label(cx: &Cx, outcome: &str) -> String {
    let key = match outcome {
        "reported" => "findings.outcome.reported",
        "no_issue_found" => "findings.outcome.no_issue_found",
        "ruled_out" => "findings.outcome.ruled_out",
        "not_applicable" => "findings.outcome.not_applicable",
        "needs_followup" => "findings.outcome.needs_followup",
        _ => return ui::text::capitalize(&outcome.replace('_', " ")),
    };
    cx.text(key).to_string()
}

/// Loading, error or empty: what stands in a region's place, `None` when it has rows.
fn issues_placeholder(app: &App, cx: &Cx) -> Option<El<App>> {
    let f = &app.findings;
    if let Some(err) = &f.load_error {
        return Some(ui::error_state(cx, "findings-load-error", err, |app, _| {
            reload(app);
        }));
    }
    if !f.loaded {
        return Some(ui::loading_state(
            cx,
            "findings-loading",
            cx.text("findings.loading"),
        ));
    }
    None
}

// ---- View --------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections(
        "findings-tabs",
        FindingsTab::ALL
            .map(|tab| app.text(tab.key()))
            .iter()
            .map(String::as_str),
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
            export::open(app);
        }
        sync_exchange(app);
    }
}

/// The island header's tools (`panes::header_actions`), for the tab on screen.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    match app.findings.tab {
        FindingsTab::Issues => issues::header_tools(app, cx),
        FindingsTab::Queue => queue::header_tools(app, cx),
        FindingsTab::PassiveAlerts => passive::header_tools(app, cx),
        FindingsTab::Coverage => ui::header_tools("findings-cov-bar").tool(
            "findings-refresh",
            cx.text("ui.refresh"),
            Builtin::Refresh,
            app.findings.loading,
            |app: &mut App, _| app.refreshing(reload),
        ),
        FindingsTab::Export => export::header_tools(app, cx),
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Findings);
    let size = Size::of(width);
    let body = match app.findings.tab {
        FindingsTab::Issues => issues::view(app, cx),
        FindingsTab::Queue => queue::view(app, cx),
        FindingsTab::PassiveAlerts => passive::view(app, cx, size, width),
        FindingsTab::Coverage => coverage::view(app, cx, width),
        FindingsTab::Export => export::view(app, cx, width),
    };
    col()
        .key("findings-pane")
        .w_full()
        .h_full()
        .child(body)
        .children((app.findings.panel == Some(Panel::Sla)).then(|| sla::panel(app, cx)))
        .children(
            (app.findings.panel == Some(Panel::Bind))
                .then(|| evidence::bind_dialog(app, cx))
                .into_iter()
                .flatten(),
        )
        .children(
            (app.findings.panel == Some(Panel::RemoveScreenshot))
                .then(|| screenshots::remove_dialog(app, cx))
                .into_iter()
                .flatten(),
        )
        .children(
            (app.findings.panel == Some(Panel::Overwrite))
                .then(|| export::overwrite_dialog(app, cx))
                .into_iter()
                .flatten(),
        )
}

/// Under this width the list goes over the detail: beside it the evidence's request and
/// response strips do not fit the column.
const STACK_BELOW_W: f32 = 720.0;

/// The least width the detail keeps beside a list opened wider than the standard one.
const MIN_DETAIL_W: f32 = 440.0;

/// Where the splits of a tab keep their share: a list beside its detail, and the detail over its
/// evidence.
struct Master<'a> {
    key: &'a str,
    size: Size,
    width: f32,
    list: (&'a ui::SplitState, fn(&mut App) -> &mut ui::SplitState),
    detail: (&'a ui::SplitState, fn(&mut App) -> &mut ui::SplitState),
    /// The detail's share of its column before the evidence takes the rest.
    share: f32,
    /// The list's width before the divider is moved, when the standard one is too narrow for
    /// its columns; the compact pane stacks and keeps its share.
    list_px: Option<f32>,
}

impl Master<'_> {
    /// The list part beside (compact: over) one part that holds the detail part over the
    /// evidence part. Each is built for its own width: the list for its side, the other two for
    /// the column's.
    fn build(
        self,
        app: &App,
        cx: &Cx,
        list: impl FnOnce(f32) -> El<App>,
        detail: impl FnOnce(f32) -> El<App>,
        evidence: impl FnOnce(f32) -> Option<El<App>>,
    ) -> El<App> {
        let size = if self.width < STACK_BELOW_W {
            Size::Compact
        } else {
            self.size
        };
        let outer = ui::split(
            format!("{}-split", self.key),
            cx.text("findings.split.list_detail"),
            self.list.0,
            (self.width, app.below_toolbar(cx, Pane::Findings)),
        )
        .master(size);
        let outer = match self.list_px {
            Some(px) if size != Size::Compact => {
                outer.initial_px(px.min(self.width - MIN_DETAIL_W))
            }
            _ => outer,
        }
        .bounds(0.2, 0.8);
        let layout = outer.layout();
        let side = layout.second;
        let detail = detail(side.0);
        let column = match evidence(side.0) {
            Some(evidence) => ui::part(format!("{}-column", self.key))
                .body([ui::split(
                    format!("{}-detail-split", self.key),
                    cx.text("findings.split.detail_evidence"),
                    self.detail.0,
                    side,
                )
                .axis(ui::Axis::Vertical)
                .initial(self.share)
                .bounds(0.2, 0.8)
                .build(cx, detail, evidence, self.detail.1)])
                .build(cx.theme()),
            None => detail,
        };
        outer.build(cx, list(layout.first.0), column, self.list.1)
    }
}
