//! Dashboard pane: the workspace overview (a stat row, findings by severity, the remediation
//! trend with MTTR and overdue findings, LLM usage by model),
//! one log table merging LLM turn telemetry, risk-scored command audits and the live event
//! stream (with the chosen line's detail), and task goals, the staged lesson promotion gate and
//! RSI engagement lessons.

mod charts;
mod goals;
mod host;
mod logs;
mod model;
mod overview;

use agent::lesson_gate::StagedLesson;
use domain::{
    CommandAuditRecord, EventKind, LlmTurnRecord, RsiLessonRecord, TaskGoalRecord, WorkspaceEvent,
};
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El, col};

use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::panes::history::{self, Log};
use crate::panes::refresh::{Due, Refresh};
use ui::{self, Size};

use model::{
    DashboardTab, LessonMode, RemediationMetrics, WorkspaceAnalytics, event_kind_label,
    promote_lesson_with_operator_signoff, reject_lesson_with_reason, stage_lesson_candidate,
};
#[cfg(test)]
use model::{compute_workspace_analytics, load_staged_lessons_kv, save_staged_lessons_kv};

const MAX_LIVE_EVENTS: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenMenu {
    LessonMode,
}

/// The toolbar panel that is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Panel {
    LogFilter,
}

pub struct State {
    tab: DashboardTab,
    open_menu: Option<OpenMenu>,
    panel: Option<Panel>,
    /// Which of the log streams the log table shows.
    log_streams: [bool; 3],
    /// Which of the log levels the log table shows.
    log_levels: [bool; 3],
    /// The log line whose detail shows.
    selected_log: Option<String>,
    /// The log table's share of the height over the chosen entry.
    log_split: ui::SplitState,
    analytics: WorkspaceAnalytics,
    telemetry: Vec<LlmTurnRecord>,
    audits: Vec<CommandAuditRecord>,
    events: Vec<WorkspaceEvent>,
    goals: Vec<TaskGoalRecord>,
    lessons: Vec<RsiLessonRecord>,
    staged_lessons: Vec<StagedLesson>,
    remediation: RemediationMetrics,
    logs_search: String,
    goal_title: String,
    goal_constraint: String,
    goal_proof_note: String,
    editing_goal_id: Option<String>,
    lesson_title: String,
    lesson_body: String,
    lesson_category: String,
    lesson_mode: LessonMode,
    editing_lesson_id: Option<String>,
    staged_title: String,
    staged_body: String,
    staged_tags: String,
    staged_evidence: String,
    staged_reviewer: String,
    staged_reject_reason: String,
    /// What is wrong with the candidate being staged, under its fields.
    staged_gate_error: Option<String>,
    /// What is wrong with a promotion or a rejection, under those fields.
    review_error: Option<String>,
    /// The sample under the pointer in each of the Overview's charts.
    hover_weeks: Option<usize>,
    next_seq: u64,
    loaded: bool,
    loading: bool,
    load_error: Option<String>,
    pending_reload: bool,
    pub(crate) refresh: Refresh,
}

impl Default for State {
    fn default() -> Self {
        Self {
            tab: DashboardTab::default(),
            open_menu: None,
            panel: None,
            log_streams: [true; 3],
            log_levels: [true; 3],
            selected_log: None,
            log_split: ui::SplitState::new(0.6),
            analytics: WorkspaceAnalytics::default(),
            telemetry: Vec::new(),
            audits: Vec::new(),
            events: Vec::new(),
            goals: Vec::new(),
            lessons: Vec::new(),
            staged_lessons: Vec::new(),
            remediation: RemediationMetrics::default(),
            logs_search: String::new(),
            goal_title: String::new(),
            goal_constraint: String::new(),
            goal_proof_note: String::new(),
            editing_goal_id: None,
            lesson_title: String::new(),
            lesson_body: String::new(),
            lesson_category: String::new(),
            lesson_mode: LessonMode::default(),
            editing_lesson_id: None,
            staged_title: String::new(),
            staged_body: String::new(),
            staged_tags: String::new(),
            staged_evidence: String::new(),
            staged_reviewer: String::new(),
            staged_reject_reason: String::new(),
            staged_gate_error: None,
            review_error: None,
            hover_weeks: None,
            next_seq: 0,
            loaded: false,
            loading: false,
            load_error: None,
            pending_reload: false,
            refresh: Refresh::default(),
        }
    }
}

impl State {
    fn next_id(&mut self, prefix: &str) -> String {
        self.next_seq = self.next_seq.saturating_add(1);
        format!("{prefix}-{}-{}", now_ms(), self.next_seq)
    }
}

// ---- Lifecycle & live events -------------------------------------------------------------

pub fn opened(app: &mut App, act: &mut Act) {
    if app.dashboard.tab == DashboardTab::Logger {
        history::opened(app, act, Log::Logger);
    }
    if !app.dashboard.loaded && !app.dashboard.loading {
        refresh(app);
    } else if app.dashboard.refresh.opened() {
        read_again(app);
    }
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    // Always keep the live EventBus ring buffer fresh once loaded (or even before opening).
    let d = &mut app.dashboard;
    if !d.events.iter().any(|existing| existing.id == ev.id) {
        d.events.insert(0, ev.clone());
        if d.events.len() > MAX_LIVE_EVENTS {
            d.events.truncate(MAX_LIVE_EVENTS);
        }
    }
    let affects_metrics = matches!(
        ev.kind,
        EventKind::TrafficExchangeCaptured
            | EventKind::FindingCandidate
            | EventKind::FindingVerified
            | EventKind::AgentTurnCompleted
            | EventKind::TerminalCommandFinished
            | EventKind::AssetUpdated
    );
    if affects_metrics {
        on_lag(app);
    }
}

/// Read the numbers again once the dashboard has been opened, after the load in flight if there
/// is one.
/// What an event that outdates the numbers does: read it again at once, a little later, or when
/// it is next on screen (`panes::refresh`).
pub fn on_lag(app: &mut App) {
    if !app.dashboard.loaded {
        return;
    }
    match app
        .dashboard
        .refresh
        .outdated(app.pane_visible(Pane::Dashboard))
    {
        Due::Now => read_again(app),
        Due::Later(wait) => app.later(wait, |app, _| read_again(app)),
        Due::Never => {}
    }
}

fn read_again(app: &mut App) {
    if app.dashboard.loading {
        app.dashboard.pending_reload = true;
    } else {
        refresh(app);
    }
}

pub fn refresh(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.dashboard.loading = true;
    app.dashboard.pending_reload = false;
    app.dashboard.refresh.started();
    app.spawn(host.dashboard_load(), |app, _, result| {
        app.dashboard.loading = false;
        app.dashboard.loaded = true;
        match result {
            Ok(snap) => {
                let d = &mut app.dashboard;
                d.load_error = None;
                d.analytics = snap.analytics;
                d.telemetry = snap.telemetry;
                d.audits = snap.audits;
                d.events = snap.events;
                if d.events.len() > MAX_LIVE_EVENTS {
                    d.events.truncate(MAX_LIVE_EVENTS);
                }
                d.goals = snap.goals;
                d.lessons = snap.lessons;
                d.staged_lessons = snap.staged_lessons;
                d.remediation = snap.remediation;
            }
            Err(e) => {
                app.dashboard.load_error = Some(e);
                app.read_failed();
            }
        }
        if app.dashboard.pending_reload {
            app.dashboard.pending_reload = false;
            on_lag(app);
        }
    });
}

// ---- Mutations ---------------------------------------------------------------------------

fn save_goal(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let title = app.dashboard.goal_title.trim().to_string();
    if title.is_empty() {
        app.toast(Tone::Warning, app.text("dashboard.goal.need_title"));
        return;
    }
    let constraint = {
        let raw = app.dashboard.goal_constraint.trim();
        if raw.is_empty() {
            "Stay within allowlisted scope".to_string()
        } else {
            raw.to_string()
        }
    };
    let proof_note = app.dashboard.goal_proof_note.trim().to_string();
    let existing = app
        .dashboard
        .editing_goal_id
        .as_deref()
        .and_then(|id| app.dashboard.goals.iter().find(|g| g.id == id))
        .cloned();
    let id = existing
        .as_ref()
        .map(|g| g.id.clone())
        .unwrap_or_else(|| app.dashboard.next_id("goal"));
    let status = existing
        .as_ref()
        .map(|g| g.status.clone())
        .unwrap_or_else(|| "open".to_string());
    let proof_traffic_id = existing.and_then(|g| g.proof_traffic_id);

    let rec = TaskGoalRecord {
        id,
        title,
        constraint_rule: constraint,
        status,
        proof_traffic_id,
        proof_note,
        updated_at_ms: now_ms(),
    };
    let was_editing = app.dashboard.editing_goal_id.is_some();
    app.spawn(
        host.dashboard_upsert_goal(rec),
        move |app, _, result| match result {
            Ok(saved) => {
                let d = &mut app.dashboard;
                if let Some(slot) = d.goals.iter_mut().find(|g| g.id == saved.id) {
                    *slot = saved;
                } else {
                    d.goals.insert(0, saved);
                }
                d.goal_title.clear();
                d.goal_constraint.clear();
                d.goal_proof_note.clear();
                d.editing_goal_id = None;
                app.toast(
                    Tone::Success,
                    app.text(if was_editing {
                        "dashboard.goal.updated"
                    } else {
                        "dashboard.goal.saved"
                    }),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("dashboard.goal.save_failed", &[("error", &e)]),
            ),
        },
    );
}

fn toggle_goal_proven(app: &mut App, goal_id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(existing) = app
        .dashboard
        .goals
        .iter()
        .find(|g| g.id == goal_id)
        .cloned()
    else {
        return;
    };
    let proven = existing.status.eq_ignore_ascii_case("proven");
    let next = TaskGoalRecord {
        status: if proven {
            "open".to_string()
        } else {
            "proven".to_string()
        },
        proof_note: if proven {
            String::new()
        } else if existing.proof_note.trim().is_empty() {
            "Verified against captured workspace traffic".to_string()
        } else {
            existing.proof_note
        },
        updated_at_ms: now_ms(),
        ..existing
    };
    app.spawn(
        host.dashboard_upsert_goal(next),
        |app, _, result| match result {
            Ok(saved) => {
                if let Some(slot) = app.dashboard.goals.iter_mut().find(|g| g.id == saved.id) {
                    *slot = saved;
                }
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("dashboard.goal.update_failed", &[("error", &e)]),
            ),
        },
    );
}

fn save_lesson(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let title = app.dashboard.lesson_title.trim().to_string();
    let lesson = app.dashboard.lesson_body.trim().to_string();
    if title.is_empty() || lesson.is_empty() {
        app.toast(Tone::Warning, app.text("dashboard.lesson.need_fields"));
        return;
    }
    let category = {
        let c = app.dashboard.lesson_category.trim();
        if c.is_empty() {
            "engagement".to_string()
        } else {
            c.to_string()
        }
    };
    let existing = app
        .dashboard
        .editing_lesson_id
        .as_deref()
        .and_then(|id| app.dashboard.lessons.iter().find(|l| l.id == id))
        .cloned();
    let id = existing
        .as_ref()
        .map(|l| l.id.clone())
        .unwrap_or_else(|| app.dashboard.next_id("rsi"));
    let evidence_count = existing.as_ref().map_or(1, |l| l.evidence_count.max(1));
    let withdrawn = existing.as_ref().is_some_and(|l| l.withdrawn);
    let rec = RsiLessonRecord {
        id,
        title,
        lesson,
        category,
        mode: app.dashboard.lesson_mode.as_str().to_string(),
        evidence_count,
        withdrawn,
        updated_at_ms: now_ms(),
    };
    let was_editing = app.dashboard.editing_lesson_id.is_some();
    app.spawn(
        host.dashboard_upsert_lesson(rec),
        move |app, _, result| match result {
            Ok(saved) => {
                let d = &mut app.dashboard;
                if let Some(slot) = d.lessons.iter_mut().find(|l| l.id == saved.id) {
                    *slot = saved;
                } else {
                    d.lessons.insert(0, saved);
                }
                d.lesson_title.clear();
                d.lesson_body.clear();
                d.lesson_category.clear();
                d.editing_lesson_id = None;
                app.toast(
                    Tone::Success,
                    app.text(if was_editing {
                        "dashboard.lesson.updated"
                    } else {
                        "dashboard.lesson.saved"
                    }),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("dashboard.lesson.save_failed", &[("error", &e)]),
            ),
        },
    );
}

fn cycle_lesson_mode(app: &mut App, lesson_id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(existing) = app
        .dashboard
        .lessons
        .iter()
        .find(|l| l.id == lesson_id)
        .cloned()
    else {
        return;
    };
    let next_mode = LessonMode::from_str_lossy(&existing.mode).next();
    let next = RsiLessonRecord {
        mode: next_mode.as_str().to_string(),
        updated_at_ms: now_ms(),
        ..existing
    };
    app.spawn(
        host.dashboard_upsert_lesson(next),
        |app, _, result| match result {
            Ok(saved) => {
                if let Some(slot) = app.dashboard.lessons.iter_mut().find(|l| l.id == saved.id) {
                    *slot = saved;
                }
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("dashboard.lesson.mode_failed", &[("error", &e)]),
            ),
        },
    );
}

fn toggle_lesson_withdrawn(app: &mut App, lesson_id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(existing) = app
        .dashboard
        .lessons
        .iter()
        .find(|l| l.id == lesson_id)
        .cloned()
    else {
        return;
    };
    let next = RsiLessonRecord {
        withdrawn: !existing.withdrawn,
        updated_at_ms: now_ms(),
        ..existing
    };
    app.spawn(
        host.dashboard_upsert_lesson(next),
        |app, _, result| match result {
            Ok(saved) => {
                if let Some(slot) = app.dashboard.lessons.iter_mut().find(|l| l.id == saved.id) {
                    *slot = saved;
                }
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("dashboard.lesson.update_failed", &[("error", &e)]),
            ),
        },
    );
}

fn persist_staged_lessons(app: &mut App, next: Vec<StagedLesson>, success_key: &'static str) {
    app.dashboard.staged_lessons = next.clone();
    app.dashboard.staged_gate_error = None;
    app.dashboard.review_error = None;
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Success, app.text(success_key));
        return;
    };
    app.spawn(
        host.dashboard_save_staged_lessons(next),
        move |app, _, result| match result {
            Ok(saved) => {
                app.dashboard.staged_lessons = saved;
                app.toast(Tone::Success, app.text(success_key));
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("dashboard.staged.persist_failed", &[("error", &e)]),
            ),
        },
    );
}

fn stage_candidate_action(app: &mut App) {
    let id = app.dashboard.next_id("staged-lesson");
    let title = app.dashboard.staged_title.clone();
    let body = app.dashboard.staged_body.clone();
    let tags = app.dashboard.staged_tags.clone();

    match stage_lesson_candidate(app, &id, &title, &body, &tags) {
        Ok(staged) => {
            app.dashboard.staged_title.clear();
            app.dashboard.staged_body.clear();
            app.dashboard.staged_tags.clear();
            let mut next = app.dashboard.staged_lessons.clone();
            next.insert(0, staged);
            persist_staged_lessons(app, next, "dashboard.staged.staged");
        }
        Err(err) => app.dashboard.staged_gate_error = Some(err),
    }
}

fn promote_staged_action(app: &mut App, lesson_id: String) {
    let Some(existing) = app
        .dashboard
        .staged_lessons
        .iter()
        .find(|l| l.id == lesson_id)
        .cloned()
    else {
        return;
    };
    let evidence = app.dashboard.staged_evidence.clone();
    let reviewer = {
        let raw = app.dashboard.staged_reviewer.trim();
        if raw.is_empty() {
            "operator".to_string()
        } else {
            raw.to_string()
        }
    };
    match promote_lesson_with_operator_signoff(app, &existing, &evidence, &reviewer) {
        Ok(promoted) => {
            let mut next = app.dashboard.staged_lessons.clone();
            if let Some(slot) = next.iter_mut().find(|l| l.id == promoted.id) {
                *slot = promoted;
            }
            persist_staged_lessons(app, next, "dashboard.staged.promoted");
        }
        Err(err) => app.dashboard.review_error = Some(err),
    }
}

fn reject_staged_action(app: &mut App, lesson_id: String) {
    let Some(existing) = app
        .dashboard
        .staged_lessons
        .iter()
        .find(|l| l.id == lesson_id)
        .cloned()
    else {
        return;
    };
    let reason = app.dashboard.staged_reject_reason.clone();
    match reject_lesson_with_reason(app, &existing, &reason) {
        Ok(rejected) => {
            app.dashboard.staged_reject_reason.clear();
            let mut next = app.dashboard.staged_lessons.clone();
            if let Some(slot) = next.iter_mut().find(|l| l.id == rejected.id) {
                *slot = rejected;
            }
            persist_staged_lessons(app, next, "dashboard.staged.rejected");
        }
        Err(err) => app.dashboard.review_error = Some(err),
    }
}

// ---- View --------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = DashboardTab::ALL.map(|tab| app.text(tab.key()));
    super::sections(
        "dashboard-tabs",
        labels.iter().map(String::as_str),
        DashboardTab::ALL
            .iter()
            .position(|&x| x == app.dashboard.tab)
            .unwrap_or(0),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.dashboard.open_menu = None;
    app.dashboard.panel = None;
    if let Some(&tab) = DashboardTab::ALL.get(index) {
        app.dashboard.tab = tab;
        if tab == DashboardTab::Logger {
            history::show(app, Log::Logger);
        }
    }
}

/// Whether the Logger sub-tab is the chosen one.
pub fn logger_chosen(app: &App) -> bool {
    app.dashboard.tab == DashboardTab::Logger
}

/// Choose the Logger sub-tab (a saved layout that held the Logger tool comes back to it).
pub fn show_logger(app: &mut App) {
    select_section(
        app,
        DashboardTab::ALL
            .iter()
            .position(|&t| t == DashboardTab::Logger)
            .unwrap_or(0),
    );
}

/// The Logger's chosen request or response as find reads it; `None` unless its sub-tab is
/// chosen and an exchange is shown.
pub(crate) fn find_text(app: &App, request: bool) -> Option<impl Fn() -> String + '_> {
    logger_chosen(app)
        .then(|| history::detail::find_text(app, Log::Logger, request))
        .flatten()
}

/// The island header's tools (`panes::header_actions`): Refresh, and on Logs its search, count
/// and filter; the Logger's are History's.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    if logger_chosen(app) {
        return history::header_actions(app, cx, Log::Logger);
    }
    let mut tools = ui::header_tools("dashboard-toolbar").tool(
        "dashboard-refresh",
        cx.text("ui.refresh"),
        Builtin::Refresh,
        app.dashboard.loading,
        |app: &mut App, _| app.refreshing(refresh),
    );
    if app.dashboard.tab == DashboardTab::Logs {
        tools = logs::header_tools(app, cx, tools);
    }
    tools
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Dashboard);
    let size = Size::of(width);
    let body = match app.dashboard.tab {
        DashboardTab::Overview => overview::view(app, cx, size, width),
        DashboardTab::Logger => history::view(app, cx, Log::Logger),
        DashboardTab::Logs => logs::view(app, cx, size, width),
        DashboardTab::Goals => goals::view(app, cx, size, width),
    };
    col().key("dashboard-pane").w_full().h_full().child(body)
}

/// Loading or error: what stands in a tab's place until the numbers are read.
fn placeholder(app: &App, cx: &Cx, what: &str) -> Option<El<App>> {
    let d = &app.dashboard;
    if let Some(err) = &d.load_error {
        return Some(ui::error_state(
            cx,
            "dashboard-load-error",
            &cx.format("dashboard.load_failed", &[("error", err)]),
            |app: &mut App, _| refresh(app),
        ));
    }
    if !d.loaded {
        return Some(ui::loading_state(
            cx,
            &format!("dashboard-{what}-loading"),
            cx.text("dashboard.loading"),
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use domain::{
        Actor, CommandAuditRecord, CoverageEntryRecord, EventBus, EventKind, FindingRecord,
        HypothesisRecord, LlmTurnRecord, PassiveAlertRecord, RsiLessonRecord, TaskGoalRecord,
        TrafficRecord, WorkspaceStore,
    };

    use agent::lesson_gate::LessonStage;

    use super::model::{
        LogLevel, LogStream, filter_audits, filter_events, filter_telemetry,
        is_lesson_receipt_verified, log_entries,
    };
    use super::*;

    #[test]
    fn compute_analytics_aggregates_all_workspace_tables() {
        let store = WorkspaceStore::open_in_memory().unwrap();

        // Traffic
        store
            .record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 1000,
                method: "GET".into(),
                host: "127.0.0.1:3000".into(),
                path: "/api/orders".into(),
                status_code: 200,
                ..TrafficRecord::default()
            })
            .unwrap();
        store
            .record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 1001,
                method: "POST".into(),
                host: "127.0.0.1:3000".into(),
                path: "/api/orders".into(),
                status_code: 201,
                ..TrafficRecord::default()
            })
            .unwrap();

        // Findings across severities and statuses
        for (id, sev, status) in [
            ("F-1", "critical", "verified"),
            ("F-2", "high", "verified"),
            ("F-3", "medium", "candidate"),
            ("F-4", "low", "candidate"),
            ("F-5", "info", "candidate"),
        ] {
            store
                .upsert_finding(
                    &FindingRecord {
                        id: id.into(),
                        title: format!("Finding {id}"),
                        severity: sev.into(),
                        vuln_class: "CWE-639".into(),
                        status: status.into(),
                        asset_id: None,
                        traffic_id: None,
                        summary: "Summary".into(),
                        poc_script: None,
                        created_at_ms: 1000,
                    },
                    domain::VerdictSource::Scan,
                )
                .unwrap();
        }

        // Passive alert
        store
            .record_passive_alert(&PassiveAlertRecord {
                id: 0,
                traffic_id: None,
                rule_id: "missing-csp".into(),
                severity: "medium".into(),
                title: "Missing CSP".into(),
                host: "127.0.0.1:3000".into(),
                path: "/".into(),
                evidence: "No CSP header".into(),
                promoted_finding_id: None,
                created_at_ms: 1002,
            })
            .unwrap();

        // Coverage ledger
        store
            .upsert_coverage_entry(&CoverageEntryRecord {
                id: "cov-1".into(),
                surface: "/api/orders".into(),
                risk_area: "IDOR".into(),
                outcome: "no_issue_found".into(),
                evidence: String::new(),
                reason: "Checked".into(),
                updated_at_ms: 1003,
            })
            .unwrap();

        // Hypotheses (1 open, 1 closed)
        store
            .upsert_hypothesis(&HypothesisRecord {
                id: "hyp-1".into(),
                hypothesis: "Missing tenant check".into(),
                direction: "AuthZ".into(),
                status: "open".into(),
                close_reason: String::new(),
                new_evidence: String::new(),
                reopen_reason: String::new(),
                updated_at_ms: 1004,
            })
            .unwrap();
        store
            .upsert_hypothesis(&HypothesisRecord {
                id: "hyp-2".into(),
                hypothesis: "SQLi on search".into(),
                direction: "Injection".into(),
                status: "closed".into(),
                close_reason: "Parameterized".into(),
                new_evidence: String::new(),
                reopen_reason: String::new(),
                updated_at_ms: 1005,
            })
            .unwrap();

        // LLM turns (cloud + local Ollama)
        store
            .record_llm_turn(&LlmTurnRecord {
                id: 0,
                session_id: "sess-a".into(),
                turn_index: 0,
                timestamp_ms: 1006,
                provider: "anthropic".into(),
                model: "claude-sonnet-4".into(),
                request_json: "{}".into(),
                response_json: "{}".into(),
                prompt_tokens: 100_000,
                completion_tokens: 20_000,
            })
            .unwrap();
        store
            .record_llm_turn(&LlmTurnRecord {
                id: 0,
                session_id: "sess-b".into(),
                turn_index: 0,
                timestamp_ms: 1007,
                provider: "ollama".into(),
                model: "qwen2.5-coder".into(),
                request_json: "{}".into(),
                response_json: "{}".into(),
                prompt_tokens: 5_000,
                completion_tokens: 1_000,
            })
            .unwrap();

        // Command audit
        store
            .record_command_audit(&CommandAuditRecord {
                id: 0,
                timestamp_ms: 1008,
                command: "curl -s http://127.0.0.1:3000/api/orders".into(),
                risk_score: 12,
                risk_reasons: vec!["Read-only HTTP probe".into()],
                decision: "allow".into(),
                actor: "operator".into(),
            })
            .unwrap();

        let analytics = compute_workspace_analytics(&store).unwrap();
        assert_eq!(analytics.traffic_count, 2);
        assert_eq!(analytics.findings_total, 5);
        assert_eq!(analytics.findings_verified, 2);
        assert_eq!(analytics.findings_by_severity.critical, 1);
        assert_eq!(analytics.findings_by_severity.high, 1);
        assert_eq!(analytics.findings_by_severity.medium, 1);
        assert_eq!(analytics.findings_by_severity.low, 1);
        assert_eq!(analytics.findings_by_severity.info, 1);
        assert_eq!(analytics.passive_alerts_count, 1);
        assert_eq!(analytics.coverage_count, 1);
        assert_eq!(analytics.hypotheses_open, 1);
        assert_eq!(analytics.hypotheses_total, 2);
        assert_eq!(analytics.llm_turns_total, 2);
        assert_eq!(analytics.llm_prompt_tokens, 105_000);
        assert_eq!(analytics.llm_completion_tokens, 21_000);
        assert_eq!(analytics.llm_total_tokens(), 126_000);
        assert!(analytics.llm_estimated_cost_usd > 0.5);
        assert_eq!(analytics.command_audits_count, 1);
        assert_eq!(analytics.provider_usage.len(), 2);
        assert_eq!(analytics.provider_usage[0].provider, "anthropic");
        assert_eq!(analytics.provider_usage[1].estimated_cost_usd, 0.0);
    }

    #[test]
    fn traffic_count_is_the_whole_history_not_the_first_thousand() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        for i in 0..1001 {
            store
                .record_traffic(&TrafficRecord {
                    id: 0,
                    timestamp_ms: i,
                    method: "GET".into(),
                    host: "127.0.0.1:3000".into(),
                    path: format!("/item/{i}"),
                    status_code: 200,
                    ..TrafficRecord::default()
                })
                .unwrap();
        }
        assert_eq!(
            compute_workspace_analytics(&store).unwrap().traffic_count,
            1001
        );
    }

    #[test]
    fn goal_and_rsi_lesson_persistence_roundtrips_and_updates() {
        let store = WorkspaceStore::open_in_memory().unwrap();

        let mut goal = TaskGoalRecord {
            id: "goal-1".into(),
            title: "Verify multi-tenant invoice isolation".into(),
            constraint_rule: "Read-only probes on /api/invoices".into(),
            status: "open".into(),
            proof_traffic_id: None,
            proof_note: String::new(),
            updated_at_ms: 1000,
        };
        store.upsert_task_goal(&goal).unwrap();
        assert_eq!(store.list_task_goals().unwrap().len(), 1);

        goal.status = "proven".into();
        goal.proof_note = "Confirmed 403 for cross-tenant token".into();
        goal.updated_at_ms = 2000;
        store.upsert_task_goal(&goal).unwrap();
        let goals = store.list_task_goals().unwrap();
        assert_eq!(goals.len(), 1);
        assert_eq!(goals[0].status, "proven");
        assert_eq!(goals[0].proof_note, "Confirmed 403 for cross-tenant token");

        let mut lesson = RsiLessonRecord {
            id: "rsi-1".into(),
            title: "Always test numeric IDs sequentially".into(),
            lesson: "Probe adjacent integer IDs across UserA and UserB sessions.".into(),
            category: "engagement".into(),
            mode: LessonMode::Inject.as_str().into(),
            evidence_count: 1,
            withdrawn: false,
            updated_at_ms: 1000,
        };
        store.upsert_rsi_lesson(&lesson).unwrap();
        lesson.mode = LessonMode::Shadow.as_str().into();
        lesson.withdrawn = true;
        lesson.updated_at_ms = 2000;
        store.upsert_rsi_lesson(&lesson).unwrap();

        let lessons = store.list_rsi_lessons().unwrap();
        assert_eq!(lessons.len(), 1);
        assert_eq!(lessons[0].mode, "shadow");
        assert!(lessons[0].withdrawn);
        assert_eq!(
            LessonMode::from_str_lossy(&lessons[0].mode).next(),
            LessonMode::Off
        );
    }

    #[test]
    fn log_filters_match_across_telemetry_audits_and_events() {
        let turns = vec![
            LlmTurnRecord {
                id: 1,
                session_id: "sess-alpha".into(),
                turn_index: 0,
                timestamp_ms: 10,
                provider: "anthropic".into(),
                model: "claude-sonnet".into(),
                request_json: "{}".into(),
                response_json: "{}".into(),
                prompt_tokens: 100,
                completion_tokens: 50,
            },
            LlmTurnRecord {
                id: 2,
                session_id: "sess-beta".into(),
                turn_index: 1,
                timestamp_ms: 20,
                provider: "ollama".into(),
                model: "llama3".into(),
                request_json: "{}".into(),
                response_json: "{}".into(),
                prompt_tokens: 80,
                completion_tokens: 20,
            },
        ];
        assert_eq!(filter_telemetry(&turns, "sonnet").len(), 1);
        assert_eq!(filter_telemetry(&turns, "sess-beta").len(), 1);

        let audits = vec![CommandAuditRecord {
            id: 1,
            timestamp_ms: 10,
            command: "sqlmap -u http://127.0.0.1:3000".into(),
            risk_score: 85,
            risk_reasons: vec!["Active exploitation tool".into()],
            decision: "require_approval".into(),
            actor: "agent".into(),
        }];
        assert_eq!(filter_audits(&audits, "exploitation").len(), 1);
        assert_eq!(filter_audits(&audits, "nmap").len(), 0);

        let bus = EventBus::new();
        bus.publish(
            Actor::Agent,
            EventKind::FindingVerified,
            "Verified IDOR on /api/invoices/102",
        );
        let events = bus.snapshot();
        assert_eq!(filter_events(&events, "idor").len(), 1);
        assert_eq!(filter_events(&events, "finding_verified").len(), 1);
    }

    fn app() -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(dir.path(), true);
        (dir, app)
    }

    #[test]
    fn staged_lesson_stage_to_promote_produces_verified_blake3_receipt() {
        let evidence_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let (_dir, app) = app();
        let staged = stage_lesson_candidate(
            &app,
            "lesson-authz-01",
            "Re-verify object ownership on invoice endpoints",
            "Always replay /api/invoices/{id} with a secondary low-privilege session before closing IDOR checks.",
            "idor, authz",
        )
        .unwrap();

        assert_eq!(staged.stage, LessonStage::Pending);
        assert_eq!(staged.tags, vec!["idor", "authz"]);
        assert!(staged.receipt.is_none());
        assert!(!is_lesson_receipt_verified(&staged));

        // Malformed digest must fail closed.
        let bad_digest =
            promote_lesson_with_operator_signoff(&app, &staged, "not-a-digest", "lead-ops");
        assert!(bad_digest.is_err());
        assert!(bad_digest.unwrap_err().contains("64 lowercase hex"));

        // Valid 64-char hex BLAKE3 digest + OperatorSignOff produces a verified receipt.
        let promoted =
            promote_lesson_with_operator_signoff(&app, &staged, evidence_hex, "lead-ops").unwrap();
        assert_eq!(promoted.stage, LessonStage::Verified);
        assert!(is_lesson_receipt_verified(&promoted));

        let receipt = promoted.receipt.as_ref().unwrap();
        assert_eq!(receipt.lesson_id, "lesson-authz-01");
        assert_eq!(receipt.evidence_blake3, evidence_hex);
        assert_eq!(receipt.receipt_blake3.len(), 64);
        assert_eq!(
            receipt.verifier,
            agent::lesson_gate::PromotionVerifier::OperatorSignOff {
                reviewer: "lead-ops".to_string(),
            }
        );

        // Post-promotion tampering fails BLAKE3 verification.
        let mut tampered = promoted.clone();
        tampered.body.push_str(" (modified)");
        assert!(!is_lesson_receipt_verified(&tampered));

        // KV persistence roundtrip keeps verified receipt intact.
        let store = WorkspaceStore::open_in_memory().unwrap();
        save_staged_lessons_kv(&store, &[promoted], 1000).unwrap();
        let reloaded = load_staged_lessons_kv(&store).unwrap();
        assert_eq!(reloaded.len(), 1);
        assert!(is_lesson_receipt_verified(&reloaded[0]));
    }

    #[test]
    fn staged_lesson_stage_to_reject_records_reason_and_blocks_promotion() {
        let (_dir, app) = app();
        let staged = stage_lesson_candidate(
            &app,
            "lesson-flaky-02",
            "Heuristic timeout retry",
            "Observed transient 502 without deterministic reproduction across replay attempts.",
            "triage",
        )
        .unwrap();

        // Empty rejection reason fails closed.
        assert!(reject_lesson_with_reason(&app, &staged, "   ").is_err());

        let rejected =
            reject_lesson_with_reason(&app, &staged, "Not reproducible across clean replay runs")
                .unwrap();
        assert_eq!(rejected.stage, LessonStage::Rejected);
        assert_eq!(
            rejected.rejection_reason.as_deref(),
            Some("Not reproducible across clean replay runs")
        );
        assert!(rejected.receipt.is_none());
        assert!(!is_lesson_receipt_verified(&rejected));

        // Rejected -> Verified must fail closed.
        let evidence_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(
            promote_lesson_with_operator_signoff(&app, &rejected, evidence_hex, "lead-ops")
                .is_err()
        );
    }

    #[test]
    fn staged_lesson_fail_closed_rejects_synthetic_secrets_and_pii() {
        let synthetic_pat = format!("{}{}{}", "ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let (_dir, app) = app();
        let secret_err = stage_lesson_candidate(
            &app,
            "lesson-secret-03",
            "Check debug headers",
            &format!("Captured token {synthetic_pat} in trace output"),
            "secrets",
        );
        assert!(secret_err.is_err());
        let msg = secret_err.unwrap_err();
        assert!(msg.contains("sensitive data"));

        let synthetic_email = format!("{}@{}.{}", "analyst", "corp-internal", "example");
        let pii_err = stage_lesson_candidate(
            &app,
            "lesson-pii-04",
            "Check account recovery",
            &format!("Reset flow exposed {synthetic_email} in response body"),
            "privacy",
        );
        assert!(pii_err.is_err());
        assert!(pii_err.unwrap_err().contains("sensitive data"));

        // Rejection reason containing a synthetic secret must also fail closed.
        let clean = stage_lesson_candidate(
            &app,
            "lesson-clean-05",
            "Verify cache headers",
            "Ensure private user responses send Cache-Control: no-store.",
            "headers",
        )
        .unwrap();
        let synthetic_api_key = format!("{}{}{}", "sk", "-", "projA1b2C3d4E5f6G7h8I9j0K1l2M3n4");
        let reject_err = reject_lesson_with_reason(
            &app,
            &clean,
            &format!("Duplicate of key {synthetic_api_key} finding"),
        );
        assert!(reject_err.is_err());
        assert!(reject_err.unwrap_err().contains("sensitive data"));
    }

    #[test]
    fn log_entries_merge_streams_newest_first_and_filter_by_stream_level_and_text() {
        let turn = LlmTurnRecord {
            id: 1,
            session_id: "s1".into(),
            turn_index: 0,
            timestamp_ms: 1_000,
            provider: "openai".into(),
            model: "gpt".into(),
            request_json: "{}".into(),
            response_json: "{}".into(),
            prompt_tokens: 10,
            completion_tokens: 5,
        };
        let audit = |id: i64, at: i64, risk: u8, command: &str| CommandAuditRecord {
            id,
            timestamp_ms: at,
            command: command.into(),
            risk_score: risk,
            risk_reasons: Vec::new(),
            decision: "allow".into(),
            actor: "agent".into(),
        };
        let audits = [
            audit(7, 3_000, 90, "rm -rf /tmp/x"),
            audit(8, 2_000, 10, "ls"),
        ];
        let all = [true; 3];

        let (_dir, app) = app();
        let lines = log_entries(
            &app,
            std::slice::from_ref(&turn),
            &audits,
            &[],
            "",
            &all,
            &all,
        );
        let ids: Vec<&str> = lines.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["audit-7", "audit-8", "turn-1"]);
        assert_eq!(lines[0].level, LogLevel::Error);
        assert_eq!(lines[1].level, LogLevel::Info);

        // Errors only.
        let errors = log_entries(
            &app,
            std::slice::from_ref(&turn),
            &audits,
            &[],
            "",
            &all,
            &[false, false, true],
        );
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].id, "audit-7");

        // LLM turns only, then a search that only the turn's model holds.
        let turns_only = log_entries(
            &app,
            std::slice::from_ref(&turn),
            &audits,
            &[],
            "",
            &[true, false, false],
            &all,
        );
        assert_eq!(turns_only.len(), 1);
        assert_eq!(turns_only[0].stream, LogStream::Telemetry);
        let found = log_entries(&app, &[turn], &audits, &[], "gpt", &all, &all);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "turn-1");
    }

    #[test]
    fn remediation_trend_is_empty_without_findings_and_built_from_stored_records() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let day = crate::panes::findings::DAY_MS;
        let now = 100 * day;
        let empty = super::model::remediation_metrics(&store, now).unwrap();
        assert_eq!(empty.findings, 0);
        assert!(empty.weeks.iter().all(|w| w.opened == 0 && w.closed == 0));

        let finding = |id: &str, severity: &str, created: i64| FindingRecord {
            id: id.into(),
            title: id.into(),
            severity: severity.into(),
            vuln_class: "CWE-79".into(),
            status: "candidate".into(),
            asset_id: None,
            traffic_id: None,
            summary: String::new(),
            poc_script: None,
            created_at_ms: created,
        };
        // A critical raised 10 days ago is past its 7-day SLA; the high one is fixed by retest.
        store
            .upsert_finding(
                &finding("F-crit", "critical", now - 10 * day),
                domain::VerdictSource::Scan,
            )
            .unwrap();
        store
            .upsert_finding(
                &finding("F-high", "high", now - 6 * day),
                domain::VerdictSource::Scan,
            )
            .unwrap();
        store
            .record_finding_retest("F-high", now - 2 * day, "fixed", Some(403), "denied", None)
            .unwrap();
        let m = super::model::remediation_metrics(&store, now).unwrap();
        assert_eq!((m.findings, m.open, m.overdue), (2, 1, 1));
        assert_eq!(m.weeks.len(), super::model::TREND_WEEKS);
        assert_eq!(m.weeks.iter().map(|w| w.opened).sum::<usize>(), 2);
        assert_eq!(m.weeks.iter().map(|w| w.closed).sum::<usize>(), 1);
        assert_eq!(m.mttr[1].map(|x| x.mean_ms), Some(4 * day));
        assert_eq!(m.mttr[0], None);
    }
}
