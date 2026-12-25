//! Dashboard pane: the workspace overview (a stat row, findings by severity, the remediation
//! trend with MTTR and overdue findings, LLM usage by model),
//! one log table merging LLM turn telemetry, risk-scored command audits and the live event
//! stream (with the chosen line's detail), and task goals, the staged lesson promotion gate and
//! RSI engagement lessons.

mod charts;
mod host;
mod model;

use agent::lesson_gate::{LessonStage, StagedLesson};
use domain::{
    CommandAuditRecord, EventKind, LlmTurnRecord, RsiLessonRecord, TaskGoalRecord, WorkspaceEvent,
};
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Color, Cursor, Cx, El, Family, Role, TextAlign, col, el, row};

use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::panes::history::{self, Log};
use crate::panes::refresh::{Due, Refresh};
use ui::{
    self, FadeScroll, Item, Kind, Size, Tokens, color, form, grid, space, text as role, text_w,
};

use crate::panes::findings::{DAY_MS, mttr_days};
use model::{
    DashboardTab, LessonMode, LogEntry, LogLevel, LogStream, RemediationMetrics,
    WorkspaceAnalytics, estimate_turn_cost_usd, format_tokens, format_usd,
    is_lesson_receipt_verified, log_entries, promote_lesson_with_operator_signoff,
    reject_lesson_with_reason, short_blake3, stage_lesson_candidate, staged_lesson_counts,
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
    /// Which of [`LogStream::ALL`] the log table shows.
    log_streams: [bool; 3],
    /// Which of [`LogLevel::ALL`] the log table shows.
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
    staged_gate_error: Option<String>,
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
                app.refresh_ended(Pane::Dashboard, true);
            }
            Err(e) => {
                app.dashboard.load_error = Some(e);
                app.refresh_ended(Pane::Dashboard, false);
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
        app.toast(Tone::Warning, "Enter a goal title first.");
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
                    if was_editing {
                        "Updated task goal."
                    } else {
                        "Saved task goal."
                    },
                );
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to save task goal: {e}")),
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
            Err(e) => app.toast(Tone::Danger, format!("Failed to update goal: {e}")),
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
        app.toast(Tone::Warning, "Enter both a lesson title and guidance.");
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
                    if was_editing {
                        "Updated RSI lesson."
                    } else {
                        "Saved RSI lesson."
                    },
                );
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to save RSI lesson: {e}")),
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
            Err(e) => app.toast(Tone::Danger, format!("Failed to change lesson mode: {e}")),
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
            Err(e) => app.toast(Tone::Danger, format!("Failed to update lesson: {e}")),
        },
    );
}

fn persist_staged_lessons(app: &mut App, next: Vec<StagedLesson>, success_msg: &'static str) {
    app.dashboard.staged_lessons = next.clone();
    app.dashboard.staged_gate_error = None;
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Success, success_msg);
        return;
    };
    app.spawn(
        host.dashboard_save_staged_lessons(next),
        move |app, _, result| match result {
            Ok(saved) => {
                app.dashboard.staged_lessons = saved;
                app.toast(Tone::Success, success_msg);
            }
            Err(e) => {
                app.dashboard.staged_gate_error =
                    Some(format!("Failed to persist staged lessons: {e}"));
                app.toast(
                    Tone::Danger,
                    format!("Failed to persist staged lessons: {e}"),
                );
            }
        },
    );
}

fn stage_candidate_action(app: &mut App) {
    let id = app.dashboard.next_id("staged-lesson");
    let title = app.dashboard.staged_title.clone();
    let body = app.dashboard.staged_body.clone();
    let tags = app.dashboard.staged_tags.clone();

    match stage_lesson_candidate(&id, &title, &body, &tags) {
        Ok(staged) => {
            app.dashboard.staged_title.clear();
            app.dashboard.staged_body.clear();
            app.dashboard.staged_tags.clear();
            let mut next = app.dashboard.staged_lessons.clone();
            next.insert(0, staged);
            persist_staged_lessons(app, next, "Staged candidate lesson (Pending).");
        }
        Err(err) => {
            app.dashboard.staged_gate_error = Some(err.clone());
            app.toast(Tone::Danger, err);
        }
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
    match promote_lesson_with_operator_signoff(&existing, &evidence, &reviewer) {
        Ok(promoted) => {
            let mut next = app.dashboard.staged_lessons.clone();
            if let Some(slot) = next.iter_mut().find(|l| l.id == promoted.id) {
                *slot = promoted;
            }
            persist_staged_lessons(
                app,
                next,
                "Promoted staged lesson with verified BLAKE3 receipt.",
            );
        }
        Err(err) => {
            app.dashboard.staged_gate_error = Some(err.clone());
            app.toast(Tone::Danger, err);
        }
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
    match reject_lesson_with_reason(&existing, &reason) {
        Ok(rejected) => {
            app.dashboard.staged_reject_reason.clear();
            let mut next = app.dashboard.staged_lessons.clone();
            if let Some(slot) = next.iter_mut().find(|l| l.id == rejected.id) {
                *slot = rejected;
            }
            persist_staged_lessons(app, next, "Rejected staged lesson.");
        }
        Err(err) => {
            app.dashboard.staged_gate_error = Some(err.clone());
            app.toast(Tone::Danger, err);
        }
    }
}

// ---- View --------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections(
        "dashboard-tabs",
        DashboardTab::ALL.map(DashboardTab::label),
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

/// The island header's actions (`panes::header_actions`): Refresh.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    if logger_chosen(app) {
        return history::header_actions(app, cx, Log::Logger);
    }
    vec![
        ui::chrome_button("dashboard-refresh", "Refresh", Builtin::Refresh)
            .disabled(app.dashboard.loading)
            .on_press(|app: &mut App, _| {
                app.ask_refresh(Pane::Dashboard);
                refresh(app);
            })
            .build(cx)
            .tooltip("Refresh"),
    ]
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Dashboard);
    let size = Size::of(width);
    let body = match app.dashboard.tab {
        DashboardTab::Overview => overview_view(app, cx, size, width),
        DashboardTab::Logger => history::view(app, cx, Log::Logger),
        DashboardTab::Logs => logs_view(app, cx, size, width),
        DashboardTab::Goals => goals_view(app, cx, size),
    };
    col().key("dashboard-pane").w_full().h_full().child(body)
}

/// Loading or error: what stands in a tab's place until the numbers are read.
fn placeholder(app: &App, cx: &Cx, what: &str) -> Option<El<App>> {
    let d = &app.dashboard;
    if let Some(err) = &d.load_error {
        return Some(ui::empty_state(
            cx,
            "dashboard-load-error",
            "The dashboard did not load",
            Some(err.as_str()),
            Some(
                ui::button(cx, "dashboard-retry", "Try again", Kind::Quiet)
                    .icon(Builtin::Refresh)
                    .on_press(|app: &mut App, _| refresh(app))
                    .build(cx),
            ),
        ));
    }
    if !d.loaded {
        return Some(ui::empty_state(
            cx,
            &format!("dashboard-{what}-loading"),
            "Loading…",
            None,
            None,
        ));
    }
    None
}

/// A titled region on the inset: the title, a count or note after it, then the body.
fn region(
    cx: &Cx,
    key: &str,
    title: &str,
    note: Option<String>,
    body: impl IntoIterator<Item = El<App>>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(key)
        .w_full()
        .child(
            row()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(space::SM)
                .align(Align::Center)
                .child(role::body_strong(t, title).role(Role::Heading))
                .children(note.map(|n| role::label(t, n).tabular_nums())),
        )
        .children(body)
}

/// One stat of the row: its label (12) over its figure (17, mono).
fn stat(cx: &Cx, key: &str, label: &str, value: String, ink: Option<Color>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut figure = role::heading(t, value.clone())
        .family(Family::Mono)
        .tabular_nums()
        .max_lines(1)
        .tooltip(value)
        .min_w(0.0);
    if let Some(c) = ink {
        figure = figure.color(c);
    }
    col()
        .key(key)
        .w(0.0)
        .min_w(0.0)
        .grow(1.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::XS)
        .child(role::label(t, label).tooltip(label).min_w(0.0))
        .child(figure)
}

/// A grid head: `(label, width, numeric)`.
fn grid_head<'a>(
    t: &weft::Theme,
    cells: impl IntoIterator<Item = (&'a str, f32, bool)>,
) -> El<App> {
    let ink = grid::Ink::of(t);
    let cells: Vec<_> = cells
        .into_iter()
        .enumerate()
        .map(|(d, (label, w, numeric))| grid::header_cell(&ink, d, w, label, numeric))
        .collect();
    grid::head_row(&ink, 0.0, cells)
}

fn severity_bar(t: &weft::Theme, share: f32, ink: Color) -> El<App> {
    let mut track = row()
        .w_full()
        .h(space::SM)
        .radius(space::XS)
        .fill(color::hairline(t))
        .clip();
    if share > 0.0 {
        track = track.child(el().w(0.0).grow(share).h_full().radius(space::XS).fill(ink));
    }
    if share < 1.0 {
        track = track.child(el().w(0.0).grow(1.0 - share).h_full());
    }
    track
}

fn overview_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    if let Some(stand_in) = placeholder(app, cx, "overview") {
        return stand_in;
    }
    let t = cx.theme();
    let d = &app.dashboard;
    let a = &d.analytics;
    let sev = a.findings_by_severity;
    let proven = d
        .goals
        .iter()
        .filter(|g| g.status.eq_ignore_ascii_case("proven"))
        .count();

    let stats = [
        stat(
            cx,
            "dashboard-kpi-traffic",
            "Exchanges",
            a.traffic_count.to_string(),
            None,
        ),
        stat(
            cx,
            "dashboard-kpi-findings",
            "Findings",
            a.findings_total.to_string(),
            (sev.critical > 0).then_some(t.colors.danger),
        ),
        stat(
            cx,
            "dashboard-kpi-verified",
            "Verified",
            a.findings_verified.to_string(),
            None,
        ),
        stat(
            cx,
            "dashboard-kpi-passive",
            "Passive alerts",
            a.passive_alerts_count.to_string(),
            None,
        ),
        stat(
            cx,
            "dashboard-kpi-coverage",
            "Coverage",
            a.coverage_count.to_string(),
            None,
        ),
        stat(
            cx,
            "dashboard-kpi-hypotheses",
            "Open hypotheses",
            format!("{}/{}", a.hypotheses_open, a.hypotheses_total),
            None,
        ),
        stat(
            cx,
            "dashboard-kpi-llm",
            "LLM cost",
            format_usd(a.llm_estimated_cost_usd),
            None,
        ),
        stat(
            cx,
            "dashboard-kpi-goals",
            "Goals proven",
            format!("{proven}/{}", d.goals.len()),
            None,
        ),
    ];
    let per_row = if size == Size::Compact { 4 } else { 8 };
    let mut stat_rows = col().key("dashboard-kpi-row").w_full();
    let mut stats = stats.into_iter().peekable();
    while stats.peek().is_some() {
        let mut line = row().w_full();
        for _ in 0..per_row {
            line = line.child(stats.next().unwrap_or_else(|| el().w(0.0).grow(1.0)));
        }
        stat_rows = stat_rows.child(line);
    }

    // Findings by severity: a count, a share and a bar per level.
    let ink = grid::Ink::of(t);
    let (lvl_w, count_w, share_w) = (120.0, 88.0, 88.0);
    let bar_w = (width - lvl_w - count_w - share_w).max(120.0);
    let total = sev.total();
    let levels = [
        ("Critical", sev.critical, t.colors.danger),
        ("High", sev.high, t.colors.warning),
        ("Medium", sev.medium, t.colors.accent),
        ("Low", sev.low, t.colors.success),
        ("Info", sev.info, t.colors.text_muted),
    ];
    let mut sev_rows = vec![grid_head(
        t,
        [
            ("Severity", lvl_w, false),
            ("Count", count_w, true),
            ("Share", share_w, true),
            ("", bar_w, false),
        ],
    )];
    for (label, count, bar) in levels {
        let share = if total > 0 {
            count as f32 / total as f32
        } else {
            0.0
        };
        let cells = [
            role::label(t, label).color(t.colors.text_body),
            grid::data(&ink, count.to_string(), ink.body).text_align(TextAlign::End),
            grid::data(&ink, format!("{:.0}%", share * 100.0), ink.muted)
                .text_align(TextAlign::End),
            severity_bar(t, share, bar),
        ];
        let widths = [lvl_w, count_w, share_w, bar_w];
        sev_rows.push(
            grid::row_of(
                &ink,
                false,
                None,
                0.0,
                cells
                    .into_iter()
                    .zip(widths)
                    .enumerate()
                    .map(|(d, (inner, w))| grid::cell(&ink, d, w, Some(inner))),
            )
            .key(format!("dashboard-sev-{}", label.to_ascii_lowercase())),
        );
    }
    let severity = region(
        cx,
        "dashboard-severity-block",
        "Findings by severity",
        Some(ui::count_label(total, "finding", "findings")),
        sev_rows,
    );
    let remediation = remediation_region(cx, &d.remediation, width);

    // LLM usage by model.
    let num_w = 104.0;
    let model_w = (width - 4.0 * num_w).max(200.0);
    let mut llm_rows = Vec::new();
    if a.provider_usage.is_empty() {
        llm_rows.push(
            row().w_full().pad_xy(Tokens::of(t).inset, 0.0).child(role::body(
                t,
                "No LLM turns yet. An agent assessment records its provider, model, tokens and cost here.",
            ).color(t.colors.text_muted)),
        );
    } else {
        llm_rows.push(grid_head(
            t,
            [
                ("Model", model_w, false),
                ("Turns", num_w, true),
                ("Input tokens", num_w, true),
                ("Output tokens", num_w, true),
                ("Cost", num_w, true),
            ],
        ));
        for (idx, u) in a.provider_usage.iter().enumerate() {
            let name = format!("{}/{}", u.provider, u.model);
            let cells = [
                grid::data(&ink, name.clone(), ink.body).tooltip(name),
                grid::data(&ink, u.turns.to_string(), ink.body).text_align(TextAlign::End),
                grid::data(&ink, format_tokens(u.prompt_tokens), ink.body)
                    .text_align(TextAlign::End),
                grid::data(&ink, format_tokens(u.completion_tokens), ink.body)
                    .text_align(TextAlign::End),
                grid::data(&ink, format_usd(u.estimated_cost_usd), ink.body)
                    .text_align(TextAlign::End),
            ];
            let widths = [model_w, num_w, num_w, num_w, num_w];
            llm_rows.push(
                grid::row_of(
                    &ink,
                    false,
                    None,
                    0.0,
                    cells
                        .into_iter()
                        .zip(widths)
                        .enumerate()
                        .map(|(d, (inner, w))| grid::cell(&ink, d, w, Some(inner))),
                )
                .key(format!("dashboard-provider-{idx}")),
            );
        }
    }
    let llm = region(
        cx,
        "dashboard-llm-block",
        "LLM usage by model",
        Some(format!(
            "{} tokens over {}",
            format_tokens(a.llm_total_tokens()),
            ui::count_label(a.llm_turns_total, "turn", "turns")
        )),
        llm_rows,
    );

    let audits = region(
        cx,
        "dashboard-audit-block",
        "Command audits",
        Some(ui::count_label(a.command_audits_count, "audit", "audits")),
        [row()
            .w_full()
            .pad_xy(Tokens::of(t).inset, 0.0)
            .child(
                role::body(
                    t,
                    "Every shell command an agent runs is parsed and risk-scored first. The Logs tab lists them.",
                )
                .color(t.colors.text_muted),
            ),
         el().w_full().h(Tokens::of(t).block)],
    );

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "dashboard-overview-scroll", ui::Surface::Island)
        .gap(space::LG)
        .child(stat_rows)
        .child(charts::view(cx, size, width, &a.traffic))
        .child(severity)
        .child(remediation)
        .child(llm)
        .child(audits)
}

/// Opened vs closed findings per week, MTTR per severity against its SLA, and the open
/// findings past due; an empty state until a finding is recorded.
fn remediation_region(cx: &Cx, m: &RemediationMetrics, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    if m.findings == 0 {
        return region(
            cx,
            "dashboard-remediation-block",
            "Remediation",
            None,
            [
                row()
                    .key("dashboard-remediation-empty")
                    .w_full()
                    .pad_xy(tk.inset, 0.0)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        role::body(
                            t,
                            "No findings yet. Findings opened and closed per week, time to remediate and overdue findings show here once findings are recorded.",
                        )
                        .color(t.colors.text_muted)
                        .min_w(0.0)
                        .grow(1.0),
                    )
                    .child(
                        ui::button(cx, "dashboard-remediation-open", "Open Findings", Kind::Quiet)
                            .on_press(|app: &mut App, act| app.open_pane(act, Pane::Findings))
                            .build(cx),
                    ),
                el().w_full().h(tk.block),
            ],
        );
    }
    let closed: usize = m.weeks.iter().map(|w| w.closed).sum();
    let opened: usize = m.weeks.iter().map(|w| w.opened).sum();
    let stats = row()
        .key("dashboard-remediation-stats")
        .w_full()
        .child(stat(
            cx,
            "dashboard-remediation-open-count",
            "Open",
            m.open.to_string(),
            None,
        ))
        .child(stat(
            cx,
            "dashboard-remediation-overdue",
            "Overdue",
            m.overdue.to_string(),
            (m.overdue > 0).then_some(t.colors.danger),
        ))
        .child(stat(
            cx,
            "dashboard-remediation-opened",
            &format!("Opened in {} weeks", m.weeks.len()),
            opened.to_string(),
            None,
        ))
        .child(stat(
            cx,
            "dashboard-remediation-closed",
            &format!("Closed in {} weeks", m.weeks.len()),
            closed.to_string(),
            None,
        ));

    // Opened and closed per week, each bar a share of the busiest week.
    let (week_w, num_w) = (120.0, 88.0);
    let bar_w = (width - week_w - 2.0 * num_w).max(120.0);
    let peak = m
        .weeks
        .iter()
        .map(|w| w.opened.max(w.closed))
        .max()
        .unwrap_or(0)
        .max(1);
    let share = |n: usize| n as f32 / peak as f32;
    let mut week_rows = vec![grid_head(
        t,
        [
            ("Week of", week_w, false),
            ("Opened", num_w, true),
            ("Closed", num_w, true),
            ("", bar_w, false),
        ],
    )];
    for w in &m.weeks {
        let day: String = ui::utc_stamp(w.start_ms).chars().take(10).collect();
        let bars = col()
            .w_full()
            .gap(space::XS)
            .child(severity_bar(t, share(w.opened), t.colors.warning))
            .child(severity_bar(t, share(w.closed), t.colors.success));
        let cells = [
            grid::data(&ink, day.clone(), ink.body),
            grid::data(&ink, w.opened.to_string(), ink.body).text_align(TextAlign::End),
            grid::data(&ink, w.closed.to_string(), ink.body).text_align(TextAlign::End),
            bars,
        ];
        week_rows.push(
            grid::row_of(
                &ink,
                false,
                None,
                0.0,
                cells
                    .into_iter()
                    .zip([week_w, num_w, num_w, bar_w])
                    .enumerate()
                    .map(|(d, (inner, w))| grid::cell(&ink, d, w, Some(inner))),
            )
            .key(format!("dashboard-week-{day}"))
            .tooltip(format!(
                "Week of {day}: {} opened, {} closed",
                w.opened, w.closed
            )),
        );
    }

    // MTTR per severity beside its SLA.
    let (sev_w, sla_w, mttr_w) = (120.0, 104.0, 120.0);
    let fixed_w = (width - sev_w - sla_w - mttr_w).max(104.0);
    let mut mttr_rows = vec![grid_head(
        t,
        [
            ("Severity", sev_w, false),
            ("SLA", sla_w, true),
            ("MTTR", mttr_w, true),
            ("Fixed with a close time", fixed_w, true),
        ],
    )];
    let slas = [
        m.sla.critical_days,
        m.sla.high_days,
        m.sla.medium_days,
        m.sla.low_days,
        m.sla.info_days,
    ];
    for (i, label) in ["Critical", "High", "Medium", "Low", "Info"]
        .iter()
        .enumerate()
    {
        let (mttr, fixed, late) = match m.mttr[i] {
            Some(x) => (
                mttr_days(x),
                x.fixed.to_string(),
                x.mean_ms > i64::from(slas[i]) * DAY_MS,
            ),
            None => ("None fixed".to_string(), "0".to_string(), false),
        };
        let cells = [
            role::label(t, *label).color(t.colors.text_body),
            grid::data(&ink, format!("{} days", slas[i]), ink.muted).text_align(TextAlign::End),
            grid::data(&ink, mttr, if late { t.colors.danger } else { ink.body })
                .text_align(TextAlign::End),
            grid::data(&ink, fixed, ink.body).text_align(TextAlign::End),
        ];
        mttr_rows.push(
            grid::row_of(
                &ink,
                false,
                None,
                0.0,
                cells
                    .into_iter()
                    .zip([sev_w, sla_w, mttr_w, fixed_w])
                    .enumerate()
                    .map(|(d, (inner, w))| grid::cell(&ink, d, w, Some(inner))),
            )
            .key(format!("dashboard-mttr-{}", label.to_ascii_lowercase())),
        );
    }

    region(
        cx,
        "dashboard-remediation-block",
        "Remediation",
        Some(format!("Last {} weeks", m.weeks.len())),
        std::iter::once(stats)
            .chain(week_rows)
            .chain(std::iter::once(el().w_full().h(tk.block)))
            .chain(mttr_rows),
    )
}

fn level_tone(level: LogLevel) -> Tone {
    match level {
        LogLevel::Info => Tone::Neutral,
        LogLevel::Warning => Tone::Warning,
        LogLevel::Error => Tone::Danger,
    }
}

fn log_filter_panel(app: &App, cx: &Cx) -> El<App> {
    let d = &app.dashboard;
    let mut streams = ui::option_list("dashboard-logs-filter-stream", "Stream");
    let counts = [d.telemetry.len(), d.audits.len(), d.events.len()];
    for (i, s) in LogStream::ALL.iter().enumerate() {
        streams = streams.option(
            format!("dashboard-logs-filter-stream-{i}"),
            s.label(),
            ui::count_label(counts[i], "line", "lines"),
            d.log_streams[i],
        );
    }
    let streams = streams
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(slot) = app.dashboard.log_streams.get_mut(i) {
                *slot = on;
            }
        })
        .on_all(|app: &mut App, _, on| app.dashboard.log_streams = [on; 3])
        .build(cx);
    let mut levels = ui::option_list("dashboard-logs-filter-level", "Level");
    for (i, l) in LogLevel::ALL.iter().enumerate() {
        levels = levels.option(
            format!("dashboard-logs-filter-level-{i}"),
            l.label(),
            "",
            d.log_levels[i],
        );
    }
    let levels = levels
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(slot) = app.dashboard.log_levels.get_mut(i) {
                *slot = on;
            }
        })
        .on_all(|app: &mut App, _, on| app.dashboard.log_levels = [on; 3])
        .build(cx);
    let active = d.log_streams.contains(&false) || d.log_levels.contains(&false);
    ui::popover_panel(
        "dashboard-logs-filter-panel",
        "dashboard-logs-filter",
        "Filter",
    )
    .child(streams)
    .child(levels)
    .on_reset(active, |app: &mut App, _| {
        app.dashboard.log_streams = [true; 3];
        app.dashboard.log_levels = [true; 3];
    })
    .on_close(|app: &mut App, _| app.dashboard.panel = None)
    .build(cx)
}

const LOG_TIME_W: f32 = 144.0;
const LOG_LEVEL_W: f32 = 96.0;
const LOG_STREAM_W: f32 = 136.0;
const LOG_SOURCE_W: f32 = 184.0;

fn logs_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.dashboard;
    let entries = log_entries(
        &d.telemetry,
        &d.audits,
        &d.events,
        &d.logs_search,
        &d.log_streams,
        &d.log_levels,
    );

    let search_w = (width * 0.36).clamp(200.0, 360.0);
    let search = ui::field(
        cx,
        "dashboard-logs-search",
        "Search logs",
        d.logs_search.clone(),
    )
    .placeholder(if size == Size::Wide {
        "Search model, command, actor, summary…"
    } else {
        "Search logs"
    })
    .on_change(|app: &mut App, _, v| app.dashboard.logs_search = v)
    .build(cx)
    .w(search_w);
    let total = d.telemetry.len() + d.audits.len() + d.events.len();
    let counts = if entries.len() == total {
        ui::count_label(total, "line", "lines")
    } else {
        format!("{} of {total}", entries.len())
    };
    let count_w = text_w(tk.text.label.size, &counts) + space::XS;
    let active =
        usize::from(d.log_streams.contains(&false)) + usize::from(d.log_levels.contains(&false));
    let panel = (d.panel == Some(Panel::LogFilter)).then(|| log_filter_panel(app, cx));
    let toolbar = ui::toolbar("dashboard-logs-toolbar", width)
        .start(Item::new(search, search_w))
        .end(Item::new(
            role::label(t, counts)
                .key("dashboard-logs-count")
                .tabular_nums(),
            count_w,
        ))
        .filter(
            cx,
            "dashboard-logs-filter",
            active,
            |app: &mut App, on| app.dashboard.panel = on.then_some(Panel::LogFilter),
            panel,
        )
        .build(app, cx);

    let content = if let Some(stand_in) = placeholder(app, cx, "logs") {
        stand_in
    } else if total == 0 {
        ui::empty_state(
            cx,
            "dashboard-logs-empty",
            "Nothing logged yet",
            Some(
                "LLM turns, risk-scored shell commands and workspace events from the proxy, scanner, terminal and agents show here.",
            ),
            None,
        )
    } else if entries.is_empty() {
        ui::empty_state(
            cx,
            "dashboard-logs-filtered",
            "No lines match",
            Some("Clear the search or turn streams and levels back on in Filter."),
            None,
        )
    } else {
        let ink = grid::Ink::of(t);
        let show_source = size != Size::Compact;
        let summary_w = (width
            - LOG_TIME_W
            - LOG_LEVEL_W
            - LOG_STREAM_W
            - if show_source { LOG_SOURCE_W } else { 0.0 })
        .max(200.0);
        let mut heads = vec![
            ("Time", LOG_TIME_W, false),
            ("Level", LOG_LEVEL_W, false),
            ("Stream", LOG_STREAM_W, false),
        ];
        if show_source {
            heads.push(("Source", LOG_SOURCE_W, false));
        }
        heads.push(("Summary", summary_w, false));
        let head = grid_head(t, heads.clone());
        let mut rows = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
            cx,
            "dashboard-logs-list",
            ui::Surface::Island,
        );
        for e in entries.iter().take(500) {
            let mut cells = vec![
                grid::data(&ink, ui::utc_stamp(e.at_ms), ink.muted),
                ui::tag(cx, e.level.label(), level_tone(e.level)),
                role::label(t, e.stream.label()).color(t.colors.text_body),
            ];
            if show_source {
                cells.push(grid::data(&ink, e.source.clone(), ink.body).tooltip(e.source.clone()));
            }
            cells.push(
                role::label(t, e.summary.clone())
                    .color(t.colors.text_body)
                    .tooltip(e.summary.clone())
                    .w(0.0)
                    .grow(1.0),
            );
            let id = e.id.clone();
            let chosen = d.selected_log.as_deref() == Some(e.id.as_str());
            rows = rows.child(
                grid::row_of(
                    &ink,
                    chosen,
                    None,
                    0.0,
                    cells
                        .into_iter()
                        .zip(&heads)
                        .enumerate()
                        .map(|(i, (inner, (_, w, _)))| grid::cell(&ink, i, *w, Some(inner))),
                )
                .key(format!("dashboard-{}", e.id))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| app.dashboard.selected_log = Some(id.clone())),
            );
        }
        let table = col()
            .key("dashboard-logs-table")
            .role(Role::Grid)
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(head)
            .child(rows);
        match d
            .selected_log
            .as_deref()
            .and_then(|id| entries.iter().find(|e| e.id == id))
        {
            Some(entry) => col().w_full().grow(1.0).h(0.0).child(
                ui::split(
                    "dashboard-logs-split",
                    "Resize the log table and the entry",
                    &d.log_split,
                    (width, app.below_toolbar(cx, Pane::Dashboard)),
                )
                .axis(ui::Axis::Vertical)
                .bounds(0.2, 0.85)
                .build(cx, table, log_detail(app, cx, entry), |s| {
                    &mut s.dashboard.log_split
                }),
            ),
            None => table,
        }
    };

    col()
        .key("dashboard-logs-pane")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(toolbar)
        .child(content)
}

/// The chosen log line in full: its facts, then what the record holds.
fn log_detail(app: &App, cx: &Cx, entry: &LogEntry) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.dashboard;
    let mut facts = vec![
        ui::form::fact(t, "Time", ui::utc_stamp(entry.at_ms)),
        ui::form::fact(t, "Stream", entry.stream.label().to_string()),
        ui::form::fact(t, "Level", entry.level.label().to_string()),
        ui::form::fact(t, "Source", entry.source.clone()),
    ];
    let mut body: Option<String> = None;
    let raw_id = entry.id.split_once('-').map_or("", |(_, id)| id);
    match entry.stream {
        LogStream::Telemetry => {
            if let Some(turn) = d.telemetry.iter().find(|x| x.id.to_string() == raw_id) {
                facts.push(ui::form::fact(t, "Session", turn.session_id.clone()));
                facts.push(ui::form::fact(
                    t,
                    "Tokens",
                    format!("{} in, {} out", turn.prompt_tokens, turn.completion_tokens),
                ));
                facts.push(ui::form::fact(
                    t,
                    "Cost",
                    format_usd(estimate_turn_cost_usd(turn)),
                ));
                body = Some(format!(
                    "Request\n{}\n\nResponse\n{}",
                    turn.request_json, turn.response_json
                ));
            }
        }
        LogStream::Audits => {
            if let Some(a) = d.audits.iter().find(|x| x.id.to_string() == raw_id) {
                facts.push(ui::form::fact(t, "Risk", format!("{}/100", a.risk_score)));
                facts.push(ui::form::fact(t, "Decision", a.decision.clone()));
                let mut text = a.command.clone();
                if !a.risk_reasons.is_empty() {
                    text.push_str("\n\n");
                    text.push_str(&a.risk_reasons.join("\n"));
                }
                body = Some(text);
            }
        }
        LogStream::Events => {
            if let Some(ev) = d.events.iter().find(|x| x.id.to_string() == raw_id) {
                facts.push(ui::form::fact(
                    t,
                    "Kind",
                    model::event_kind_label(ev.kind).to_string(),
                ));
                body = serde_json::to_string_pretty(&ev.payload).ok();
            }
        }
    }
    let mut out = col()
        .key("dashboard-log-detail")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "dashboard-log-detail-scroll", ui::Surface::Island)
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(space::SM)
                .child(
                    role::title(t, entry.summary.clone())
                        .role(Role::Heading)
                        .tooltip(entry.summary.clone())
                        .min_w(0.0),
                )
                .children(facts),
        );
    if let Some(text) = body {
        out = out.child(
            col().w_full().pad_xy(tk.inset, tk.block).child(
                ui::code_view("dashboard-log-body", text.clone(), ui::text_version(&text))
                    .max_height(320.0)
                    .build(cx),
            ),
        );
    }
    out
}

/// An item row of a Goals section: a status tag, its words, then its actions.
fn item_row(key: String, lead: Vec<El<App>>, words: El<App>, actions: Vec<El<App>>) -> El<App> {
    row()
        .key(key)
        .w_full()
        .pad_xy(0.0, space::MD)
        .gap(space::SM)
        .align(Align::Center)
        .children(lead)
        .child(words.min_w(0.0).grow(1.0))
        .children(actions)
}

/// Words of an item row: its name, then lines of detail.
fn item_words(t: &weft::Theme, title: &str, lines: Vec<String>) -> El<App> {
    let mut c = col().gap(space::XXS).child(
        role::body_strong(t, title)
            .tooltip(title.to_string())
            .min_w(0.0),
    );
    for l in lines.into_iter().filter(|l| !l.trim().is_empty()) {
        c = c.child(role::label(t, l.clone()).tooltip(l).min_w(0.0));
    }
    c
}

/// A form's line of fields: side by side when there is room, else one under the other.
fn field_line(size: Size, fields: Vec<(El<App>, f32)>) -> El<App> {
    if size == Size::Compact {
        let mut c = col().w_full().gap(space::MD);
        for (f, _) in fields {
            c = c.child(f.w_full());
        }
        c
    } else {
        let mut r = row().w_full().gap(space::LG).align(Align::End);
        for (f, grow) in fields {
            r = r.child(el().w(0.0).grow(grow).child(f.w_full()));
        }
        r
    }
}

fn goals_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    if let Some(stand_in) = placeholder(app, cx, "goals") {
        return stand_in;
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.dashboard;
    let labelled = |key: &str, label: &str, control: El<App>| {
        form::field(cx, &format!("{key}-field"), label, control).w_full()
    };

    // ---- Task goals ----------------------------------------------------------------------
    let goal_editor = col()
        .key("dashboard-goal-editor")
        .w_full()
        .pad_xy(0.0, tk.block)
        .gap(space::MD)
        .child(field_line(
            size,
            vec![
                (
                    labelled(
                        "dashboard-goal-title",
                        "Goal",
                        ui::field(cx, "dashboard-goal-title", "Goal", d.goal_title.clone())
                            .placeholder("Verify multi-tenant invoice isolation")
                            .on_change(|app: &mut App, _, v| app.dashboard.goal_title = v)
                            .build(cx)
                            .w_full(),
                    ),
                    1.0,
                ),
                (
                    labelled(
                        "dashboard-goal-constraint",
                        "Constraint",
                        ui::field(
                            cx,
                            "dashboard-goal-constraint",
                            "Constraint",
                            d.goal_constraint.clone(),
                        )
                        .placeholder("Read-only probes on billing endpoints")
                        .on_change(|app: &mut App, _, v| app.dashboard.goal_constraint = v)
                        .build(cx)
                        .w_full(),
                    ),
                    1.0,
                ),
            ],
        ))
        .child(
            row().w_full().gap(space::SM).align(Align::End).child(
                labelled(
                    "dashboard-goal-proof",
                    "Proof note",
                    ui::field(
                        cx,
                        "dashboard-goal-proof",
                        "Proof note",
                        d.goal_proof_note.clone(),
                    )
                    .placeholder("Optional: what proves it")
                    .on_change(|app: &mut App, _, v| app.dashboard.goal_proof_note = v)
                    .build(cx)
                    .w_full(),
                )
                .w(0.0)
                .grow(1.0),
            ),
        )
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(el().grow(1.0))
                .child({
                    let mut actions = ui::button_row("dashboard-goal-actions");
                    if d.editing_goal_id.is_some() {
                        actions =
                            actions.button("dashboard-goal-cancel", "Cancel", Kind::Ghost, |b| {
                                b.on_press(|app: &mut App, _| {
                                    app.dashboard.editing_goal_id = None;
                                    app.dashboard.goal_title.clear();
                                    app.dashboard.goal_constraint.clear();
                                    app.dashboard.goal_proof_note.clear();
                                })
                            });
                    }
                    actions
                        .button(
                            "dashboard-goal-save",
                            if d.editing_goal_id.is_some() {
                                "Update goal"
                            } else {
                                "Add goal"
                            },
                            Kind::Primary,
                            |b| b.on_press(|app: &mut App, _| save_goal(app)),
                        )
                        .build(cx)
                }),
        );
    let mut goal_rows = vec![goal_editor];
    if d.goals.is_empty() {
        goal_rows.push(
            row().w_full().pad_xy(0.0, tk.block).child(
                role::body(t, "No goals yet. Each goal is proven or open; the agent works inside its constraint.")
                    .color(t.colors.text_muted),
            ),
        );
    }
    for g in &d.goals {
        let proven = g.status.eq_ignore_ascii_case("proven");
        let (gid, g_edit) = (g.id.clone(), g.clone());
        goal_rows.push(item_row(
            format!("dashboard-goal-row-{}", g.id),
            vec![ui::tag(
                cx,
                if proven { "Proven" } else { "Open" },
                if proven { Tone::Success } else { Tone::Accent },
            )],
            item_words(
                t,
                &g.title,
                vec![
                    g.constraint_rule.clone(),
                    if g.proof_note.trim().is_empty() {
                        String::new()
                    } else {
                        format!("Proof: {}", g.proof_note)
                    },
                ],
            ),
            vec![
                ui::button(
                    cx,
                    &format!("dashboard-goal-edit-{}", g.id),
                    "Edit",
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, _| {
                    app.dashboard.editing_goal_id = Some(g_edit.id.clone());
                    app.dashboard.goal_title = g_edit.title.clone();
                    app.dashboard.goal_constraint = g_edit.constraint_rule.clone();
                    app.dashboard.goal_proof_note = g_edit.proof_note.clone();
                })
                .build(cx),
                ui::button(
                    cx,
                    &format!("dashboard-goal-toggle-{}", g.id),
                    if proven { "Reopen" } else { "Mark proven" },
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| toggle_goal_proven(app, gid.clone()))
                .build(cx),
            ],
        ));
    }
    let goals = form::section(
        cx,
        "dashboard-goals-section",
        "Task goals",
        Some("What the assessment must prove, and the rule it works within."),
        goal_rows,
    );

    // ---- Staged lesson promotion gate ----------------------------------------------------
    let (pending, verified, rejected) = staged_lesson_counts(&d.staged_lessons);
    let staged_editor = col()
        .key("dashboard-staged-editor")
        .w_full()
        .pad_xy(0.0, tk.block)
        .gap(space::MD)
        .child(field_line(
            size,
            vec![
                (
                    labelled(
                        "dashboard-staged-title",
                        "Candidate title",
                        ui::field(
                            cx,
                            "dashboard-staged-title",
                            "Candidate title",
                            d.staged_title.clone(),
                        )
                        .placeholder("Check tenant IDs on every object route")
                        .on_change(|app: &mut App, _, v| app.dashboard.staged_title = v)
                        .build(cx)
                        .w_full(),
                    ),
                    1.0,
                ),
                (
                    labelled(
                        "dashboard-staged-tags",
                        "Tags",
                        ui::field(cx, "dashboard-staged-tags", "Tags", d.staged_tags.clone())
                            .placeholder("idor, authz")
                            .on_change(|app: &mut App, _, v| app.dashboard.staged_tags = v)
                            .build(cx)
                            .w_full(),
                    ),
                    0.5,
                ),
            ],
        ))
        .child(
            row().w_full().gap(space::SM).align(Align::End).child(
                labelled(
                    "dashboard-staged-body",
                    "Guidance",
                    ui::field(
                        cx,
                        "dashboard-staged-body",
                        "Guidance",
                        d.staged_body.clone(),
                    )
                    .placeholder("The reusable lesson; secrets and personal data are refused")
                    .on_change(|app: &mut App, _, v| app.dashboard.staged_body = v)
                    .build(cx)
                    .w_full(),
                )
                .w(0.0)
                .grow(1.0),
            ),
        )
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(el().grow(1.0))
                .child(
                    ui::button(cx, "dashboard-staged-submit", "Stage", Kind::Quiet)
                        .on_press(|app: &mut App, _| stage_candidate_action(app))
                        .build(cx),
                ),
        )
        .child(field_line(
            size,
            vec![
                (
                    labelled(
                        "dashboard-staged-evidence",
                        "Evidence digest (BLAKE3)",
                        ui::field(
                            cx,
                            "dashboard-staged-evidence",
                            "Evidence digest (BLAKE3)",
                            d.staged_evidence.clone(),
                        )
                        .placeholder("64 hex characters")
                        .on_change(|app: &mut App, _, v| app.dashboard.staged_evidence = v)
                        .build(cx)
                        .w_full(),
                    ),
                    1.0,
                ),
                (
                    labelled(
                        "dashboard-staged-reviewer",
                        "Reviewer",
                        ui::field(
                            cx,
                            "dashboard-staged-reviewer",
                            "Reviewer",
                            d.staged_reviewer.clone(),
                        )
                        .placeholder("operator")
                        .on_change(|app: &mut App, _, v| app.dashboard.staged_reviewer = v)
                        .build(cx)
                        .w_full(),
                    ),
                    0.5,
                ),
                (
                    labelled(
                        "dashboard-staged-reject-reason",
                        "Rejection reason",
                        ui::field(
                            cx,
                            "dashboard-staged-reject-reason",
                            "Rejection reason",
                            d.staged_reject_reason.clone(),
                        )
                        .placeholder("Only when rejecting")
                        .on_change(|app: &mut App, _, v| app.dashboard.staged_reject_reason = v)
                        .build(cx)
                        .w_full(),
                    ),
                    1.0,
                ),
            ],
        ));
    let mut staged_rows = vec![staged_editor];
    if let Some(err) = &d.staged_gate_error {
        staged_rows.push(
            row()
                .key("dashboard-staged-error")
                .w_full()
                .pad_xy(0.0, space::MD)
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    role::label(t, format!("Refused: {err}"))
                        .color(t.colors.danger)
                        .tooltip(err.clone())
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(
                    ui::button(cx, "dashboard-staged-error-dismiss", "Dismiss", Kind::Ghost)
                        .on_press(|app: &mut App, _| app.dashboard.staged_gate_error = None)
                        .build(cx),
                ),
        );
    }
    if d.staged_lessons.is_empty() {
        staged_rows.push(
            row().w_full().pad_xy(0.0, tk.block).child(
                role::body(
                    t,
                    "No candidates yet. Stage one, then promote it with an evidence digest or reject it with a reason.",
                )
                .color(t.colors.text_muted),
            ),
        );
    }
    for lesson in &d.staged_lessons {
        let verified_ok = is_lesson_receipt_verified(lesson);
        let (stage_label, stage_tone) = match lesson.stage {
            LessonStage::Pending => ("Pending", Tone::Warning),
            LessonStage::Verified if verified_ok => ("Verified", Tone::Success),
            LessonStage::Verified => ("Receipt invalid", Tone::Danger),
            LessonStage::Rejected => ("Rejected", Tone::Danger),
        };
        let mut lines = vec![lesson.body.clone()];
        if !lesson.tags.is_empty() {
            lines.push(format!("Tags: {}", lesson.tags.join(", ")));
        }
        if let Some(receipt) = &lesson.receipt {
            lines.push(format!(
                "Receipt {}, evidence {}, verified by {}",
                short_blake3(&receipt.receipt_blake3),
                short_blake3(&receipt.evidence_blake3),
                receipt.verifier.canonical_label()
            ));
        }
        if let Some(reason) = &lesson.rejection_reason {
            lines.push(format!("Rejected: {reason}"));
        }
        let mut actions = Vec::new();
        if lesson.stage == LessonStage::Pending {
            let (promote, reject) = (lesson.id.clone(), lesson.id.clone());
            actions.push(
                ui::button(
                    cx,
                    &format!("dashboard-staged-promote-{}", lesson.id),
                    "Promote",
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| promote_staged_action(app, promote.clone()))
                .build(cx),
            );
            actions.push(
                ui::button(
                    cx,
                    &format!("dashboard-staged-reject-{}", lesson.id),
                    "Reject",
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, _| reject_staged_action(app, reject.clone()))
                .build(cx),
            );
        }
        staged_rows.push(item_row(
            format!("dashboard-staged-row-{}", lesson.id),
            vec![ui::tag(cx, stage_label, stage_tone)],
            item_words(t, &lesson.title, lines),
            actions,
        ));
    }
    let staged_note = format!("{pending} pending, {verified} verified, {rejected} rejected.");
    let staged = form::section(
        cx,
        "dashboard-staged-section",
        "Lesson promotion gate",
        Some(staged_note.as_str()),
        staged_rows,
    );

    // ---- RSI lessons ---------------------------------------------------------------------
    let mode_idx = LessonMode::ALL
        .iter()
        .position(|&m| m == d.lesson_mode)
        .unwrap_or(0);
    let mode_select = ui::select("dashboard-lesson-mode", "Mode")
        .options(LessonMode::ALL.map(LessonMode::label))
        .selected(Some(mode_idx))
        .open(d.open_menu == Some(OpenMenu::LessonMode))
        .on_open(|app: &mut App, open| {
            app.dashboard.open_menu = open.then_some(OpenMenu::LessonMode);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&m) = LessonMode::ALL.get(i) {
                app.dashboard.lesson_mode = m;
            }
        })
        .build(cx);
    let lesson_editor = col()
        .key("dashboard-lesson-editor")
        .w_full()
        .pad_xy(0.0, tk.block)
        .gap(space::MD)
        .child(field_line(
            size,
            vec![
                (
                    labelled(
                        "dashboard-lesson-title",
                        "Lesson",
                        ui::field(
                            cx,
                            "dashboard-lesson-title",
                            "Lesson",
                            d.lesson_title.clone(),
                        )
                        .placeholder("Lesson title")
                        .on_change(|app: &mut App, _, v| app.dashboard.lesson_title = v)
                        .build(cx)
                        .w_full(),
                    ),
                    1.0,
                ),
                (
                    labelled(
                        "dashboard-lesson-body",
                        "Guidance",
                        ui::field(
                            cx,
                            "dashboard-lesson-body",
                            "Guidance",
                            d.lesson_body.clone(),
                        )
                        .placeholder("Injected into autonomous prompts")
                        .on_change(|app: &mut App, _, v| app.dashboard.lesson_body = v)
                        .build(cx)
                        .w_full(),
                    ),
                    2.0,
                ),
            ],
        ))
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::End)
                .child(labelled("dashboard-lesson-mode", "Mode", mode_select)),
        )
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(el().grow(1.0))
                .child({
                    let mut actions = ui::button_row("dashboard-lesson-actions");
                    if d.editing_lesson_id.is_some() {
                        actions =
                            actions.button("dashboard-lesson-cancel", "Cancel", Kind::Ghost, |b| {
                                b.on_press(|app: &mut App, _| {
                                    app.dashboard.editing_lesson_id = None;
                                    app.dashboard.lesson_title.clear();
                                    app.dashboard.lesson_body.clear();
                                    app.dashboard.lesson_category.clear();
                                })
                            });
                    }
                    actions
                        .button(
                            "dashboard-lesson-save",
                            if d.editing_lesson_id.is_some() {
                                "Update lesson"
                            } else {
                                "Save lesson"
                            },
                            Kind::Primary,
                            |b| b.on_press(|app: &mut App, _| save_lesson(app)),
                        )
                        .build(cx)
                }),
        );
    let mut lesson_rows = vec![lesson_editor];
    if d.lessons.is_empty() {
        lesson_rows.push(
            row().w_full().pad_xy(0.0, tk.block).child(
                role::body(
                    t,
                    "No lessons yet. A lesson is off, shadowed (logged only) or injected into prompts.",
                )
                .color(t.colors.text_muted),
            ),
        );
    }
    for l in &d.lessons {
        let mode = LessonMode::from_str_lossy(&l.mode);
        let mode_tone = match mode {
            LessonMode::Inject => Tone::Accent,
            LessonMode::Shadow => Tone::Warning,
            LessonMode::Off => Tone::Neutral,
        };
        let (lid_mode, lid_withdraw, l_edit) = (l.id.clone(), l.id.clone(), l.clone());
        let mut lead = vec![ui::tag(cx, mode.label(), mode_tone)];
        if l.withdrawn {
            lead.push(ui::tag(cx, "Withdrawn", Tone::Danger));
        }
        lesson_rows.push(item_row(
            format!("dashboard-lesson-row-{}", l.id),
            lead,
            item_words(t, &l.title, vec![l.lesson.clone()]),
            vec![
                ui::button(
                    cx,
                    &format!("dashboard-lesson-edit-{}", l.id),
                    "Edit",
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, _| {
                    app.dashboard.editing_lesson_id = Some(l_edit.id.clone());
                    app.dashboard.lesson_title = l_edit.title.clone();
                    app.dashboard.lesson_body = l_edit.lesson.clone();
                    app.dashboard.lesson_category = l_edit.category.clone();
                    app.dashboard.lesson_mode = LessonMode::from_str_lossy(&l_edit.mode);
                })
                .build(cx),
                ui::button(
                    cx,
                    &format!("dashboard-lesson-mode-{}", l.id),
                    &format!("Set {}", mode.next().label().to_ascii_lowercase()),
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| cycle_lesson_mode(app, lid_mode.clone()))
                .build(cx)
                .tooltip(format!("Switch to {}", mode.next().label())),
                ui::button(
                    cx,
                    &format!("dashboard-lesson-withdraw-{}", l.id),
                    if l.withdrawn { "Restore" } else { "Withdraw" },
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, _| {
                    toggle_lesson_withdrawn(app, lid_withdraw.clone())
                })
                .build(cx),
            ],
        ));
    }
    let lessons = form::section(
        cx,
        "dashboard-lessons-section",
        "Engagement lessons",
        Some("Reusable lessons the agents learn from past engagements."),
        lesson_rows,
    );

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "dashboard-goals-scroll", ui::Surface::Island)
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, space::XL)
                .child(form::sections(
                    "dashboard-goals-form",
                    [goals, staged, lessons],
                )),
        )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use domain::{
        Actor, CommandAuditRecord, CoverageEntryRecord, EventBus, EventKind, FindingRecord,
        HypothesisRecord, LlmTurnRecord, PassiveAlertRecord, RsiLessonRecord, TaskGoalRecord,
        TrafficRecord, WorkspaceStore,
    };

    use super::model::{filter_audits, filter_events, filter_telemetry};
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
                .upsert_finding(&FindingRecord {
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
                })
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

    #[test]
    fn staged_lesson_stage_to_promote_produces_verified_blake3_receipt() {
        let evidence_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let staged = stage_lesson_candidate(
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
        let bad_digest = promote_lesson_with_operator_signoff(&staged, "not-a-digest", "lead-ops");
        assert!(bad_digest.is_err());
        assert!(bad_digest.unwrap_err().contains("64-character"));

        // Valid 64-char hex BLAKE3 digest + OperatorSignOff produces a verified receipt.
        let promoted =
            promote_lesson_with_operator_signoff(&staged, evidence_hex, "lead-ops").unwrap();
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
        let staged = stage_lesson_candidate(
            "lesson-flaky-02",
            "Heuristic timeout retry",
            "Observed transient 502 without deterministic reproduction across replay attempts.",
            "triage",
        )
        .unwrap();

        // Empty rejection reason fails closed.
        assert!(reject_lesson_with_reason(&staged, "   ").is_err());

        let rejected =
            reject_lesson_with_reason(&staged, "Not reproducible across clean replay runs")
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
        assert!(promote_lesson_with_operator_signoff(&rejected, evidence_hex, "lead-ops").is_err());
    }

    #[test]
    fn staged_lesson_fail_closed_rejects_synthetic_secrets_and_pii() {
        let synthetic_pat = format!("{}{}{}", "ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let secret_err = stage_lesson_candidate(
            "lesson-secret-03",
            "Check debug headers",
            &format!("Captured token {synthetic_pat} in trace output"),
            "secrets",
        );
        assert!(secret_err.is_err());
        let msg = secret_err.unwrap_err();
        assert!(msg.contains("Blocked (fail-closed)"));
        assert!(msg.contains("sensitive data"));

        let synthetic_email = format!("{}@{}.{}", "analyst", "corp-internal", "example");
        let pii_err = stage_lesson_candidate(
            "lesson-pii-04",
            "Check account recovery",
            &format!("Reset flow exposed {synthetic_email} in response body"),
            "privacy",
        );
        assert!(pii_err.is_err());
        assert!(pii_err.unwrap_err().contains("sensitive data"));

        // Rejection reason containing a synthetic secret must also fail closed.
        let clean = stage_lesson_candidate(
            "lesson-clean-05",
            "Verify cache headers",
            "Ensure private user responses send Cache-Control: no-store.",
            "headers",
        )
        .unwrap();
        let synthetic_api_key = format!("{}{}{}", "sk", "-", "projA1b2C3d4E5f6G7h8I9j0K1l2M3n4");
        let reject_err = reject_lesson_with_reason(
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

        let lines = log_entries(std::slice::from_ref(&turn), &audits, &[], "", &all, &all);
        let ids: Vec<&str> = lines.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["audit-7", "audit-8", "turn-1"]);
        assert_eq!(lines[0].level, LogLevel::Error);
        assert_eq!(lines[1].level, LogLevel::Info);

        // Errors only.
        let errors = log_entries(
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
            std::slice::from_ref(&turn),
            &audits,
            &[],
            "",
            &[true, false, false],
            &all,
        );
        assert_eq!(turns_only.len(), 1);
        assert_eq!(turns_only[0].stream, LogStream::Telemetry);
        let found = log_entries(&[turn], &audits, &[], "gpt", &all, &all);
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
            .upsert_finding(&finding("F-crit", "critical", now - 10 * day))
            .unwrap();
        store
            .upsert_finding(&finding("F-high", "high", now - 6 * day))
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
