//! Dashboard (Analytics & Logs) pane: workspace analytics, severity breakdown, LLM token/cost
//! telemetry, risk-scored command audits, live EventBus stream, task goals, and RSI engagement
//! lessons.
//!
//! Workspace overview, telemetry/audit events, goals, and staged RSI lesson promotion gate.

mod host;
mod model;

use penta_agent::lesson_gate::{LessonStage, StagedLesson};
use penta_core::{
    CommandAuditRecord, EventKind, LlmTurnRecord, RsiLessonRecord, TaskGoalRecord, WorkspaceEvent,
};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Align, Builtin, Color, Cx, El, col, el, row, wrap_row};

use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, color, space, text as role, text_w};

use model::{
    DashboardTab, LessonMode, LogsSubView, WorkspaceAnalytics, estimate_turn_cost_usd,
    filter_audits, filter_events, filter_telemetry, format_tokens, format_usd,
    is_lesson_receipt_verified, promote_lesson_with_operator_signoff, reject_lesson_with_reason,
    short_blake3, stage_lesson_candidate, staged_lesson_counts,
};
#[cfg(test)]
use model::{compute_workspace_analytics, load_staged_lessons_kv, save_staged_lessons_kv};

const MAX_LIVE_EVENTS: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenMenu {
    Tab,
    LogsSub,
    LessonMode,
}

#[derive(Default)]
pub struct State {
    tab: DashboardTab,
    logs_sub: LogsSubView,
    open_menu: Option<OpenMenu>,
    analytics: WorkspaceAnalytics,
    telemetry: Vec<LlmTurnRecord>,
    audits: Vec<CommandAuditRecord>,
    events: Vec<WorkspaceEvent>,
    goals: Vec<TaskGoalRecord>,
    lessons: Vec<RsiLessonRecord>,
    staged_lessons: Vec<StagedLesson>,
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
    pending_reload: bool,
}

impl State {
    fn next_id(&mut self, prefix: &str) -> String {
        self.next_seq = self.next_seq.saturating_add(1);
        format!("{prefix}-{}-{}", now_ms(), self.next_seq)
    }
}

// ---- Lifecycle & live events -------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.dashboard.loaded && !app.dashboard.loading {
        refresh(app);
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
pub fn on_lag(app: &mut App) {
    let d = &mut app.dashboard;
    if !d.loaded {
        return;
    }
    if d.loading {
        d.pending_reload = true;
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
    app.spawn(host.dashboard_load(), |app, _, result| {
        app.dashboard.loading = false;
        app.dashboard.loaded = true;
        match result {
            Ok(snap) => {
                let d = &mut app.dashboard;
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
            }
            Err(e) => app.toast(Tone::Danger, format!("Dashboard refresh failed: {e}")),
        }
        if app.dashboard.pending_reload {
            refresh(app);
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

fn button_w(t: &weft::Theme, label: &str) -> f32 {
    let tk = Tokens::of(t);
    text_w(tk.text.label.size, label) + 2.0 * space::MD + space::XS
}

fn segmented_w(t: &weft::Theme, labels: &[&str], size: Size) -> f32 {
    if size == Size::Compact {
        return 148.0;
    }
    let tk = Tokens::of(t);
    labels
        .iter()
        .map(|l| text_w(tk.text.label.size, l) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + space::SM
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Dashboard);
    let size = Size::of(width);
    let d = &app.dashboard;

    let tab_labels = DashboardTab::ALL.map(DashboardTab::label);
    let tab_idx = DashboardTab::ALL
        .iter()
        .position(|&x| x == d.tab)
        .unwrap_or(0);
    let tab_seg = ui::segmented("dashboard-tabs", "Dashboard section", tab_labels)
        .selected(Some(tab_idx))
        .on_select(|app: &mut App, _, i| {
            app.dashboard.open_menu = None;
            if let Some(&tab) = DashboardTab::ALL.get(i) {
                app.dashboard.tab = tab;
            }
        })
        .fold(
            size,
            d.open_menu == Some(OpenMenu::Tab),
            |app: &mut App, open| {
                app.dashboard.open_menu = open.then_some(OpenMenu::Tab);
            },
        )
        .build(cx);

    let refresh_btn = ui::button(cx, "dashboard-refresh", "Refresh", Kind::Quiet)
        .icon(Builtin::Refresh)
        .disabled(d.loading)
        .on_press(|app: &mut App, _| refresh(app))
        .build(cx);

    let toolbar = ui::toolbar("dashboard-toolbar", width)
        .start(Item::new(tab_seg, segmented_w(t, &tab_labels, size)))
        .end(
            Item::new(refresh_btn, button_w(t, "Refresh") + tk.icon + space::XS).fold(
                1,
                MenuOption::new("Refresh").on_press(|app: &mut App, _| refresh(app)),
            ),
        )
        .build(app, cx);

    let body = match d.tab {
        DashboardTab::Overview => overview_view(app, cx, size),
        DashboardTab::Logs => logs_view(app, cx, size, width),
        DashboardTab::Goals => goals_view(app, cx, size),
    };

    col()
        .key("dashboard-pane")
        .w_full()
        .h_full()
        .child(toolbar)
        .child(ui::divider(t))
        .child(body)
}

/// One stat of the Overview: its label, its figure in tabular numerals and a hint, on the
/// island's surface (no box: hairlines part the stats).
fn metric_tile(
    cx: &Cx,
    key: &str,
    label: &str,
    value: String,
    hint: String,
    accent: Option<Color>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut val_el = role::heading(t, value.clone())
        .tabular_nums()
        .max_lines(1)
        .tooltip(value)
        .min_w(0.0);
    if let Some(c) = accent {
        val_el = val_el.color(c);
    }
    col()
        .key(key)
        .w(0.0)
        .min_w(0.0)
        .grow(1.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::XS)
        .child(role::label(t, label).tooltip(label).min_w(0.0))
        .child(val_el)
        .child(role::caption(t, hint.clone()).tooltip(hint).min_w(0.0))
}

/// The stats in rows of `per_row`, a hairline between neighbours and between rows.
fn metric_grid(t: &weft::Theme, per_row: usize, tiles: Vec<El<App>>) -> El<App> {
    let mut grid = col().key("dashboard-kpi-grid").w_full();
    let mut tiles = tiles.into_iter().peekable();
    let mut first_row = true;
    while tiles.peek().is_some() {
        if !first_row {
            grid = grid.child(ui::divider(t));
        }
        first_row = false;
        let mut line = row().w_full().align(Align::Stretch);
        for i in 0..per_row {
            if i > 0 {
                line = line.child(ui::vdivider(t));
            }
            line = line.child(match tiles.next() {
                Some(tile) => tile,
                None => el().w(0.0).grow(1.0),
            });
        }
        grid = grid.child(line);
    }
    grid
}

fn severity_bar_row(cx: &Cx, label: &str, count: usize, total: usize, bar_color: Color) -> El<App> {
    let t = cx.theme();
    let pct = if total > 0 {
        (count as f32 / total as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let pct_label = format!("{count} ({:.0}%)", pct * 100.0);
    let mut track = row()
        .grow(1.0)
        .h(space::SM)
        .radius(space::XS)
        .fill(color::hairline(t))
        .clip();
    if pct > 0.0 {
        track = track.child(
            el().w(0.0)
                .grow(pct)
                .h_full()
                .radius(space::XS)
                .fill(bar_color),
        );
    }
    let rem = (1.0 - pct).max(0.0);
    if rem > 0.0 {
        track = track.child(el().w(0.0).grow(rem).h_full());
    }
    row()
        .w_full()
        .gap(space::MD)
        .align(Align::Center)
        .child(role::label(t, label).w(72.0).shrink(0.0))
        .child(track)
        .child(
            role::figure(t, pct_label.clone())
                .tooltip(pct_label)
                .w(88.0)
                .shrink(0.0),
        )
}

fn overview_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let a = &app.dashboard.analytics;
    let sev = a.findings_by_severity;
    let total_tokens = a.llm_total_tokens();

    let proven_goals = app
        .dashboard
        .goals
        .iter()
        .filter(|g| g.status.eq_ignore_ascii_case("proven"))
        .count();
    let total_goals = app.dashboard.goals.len();

    let tiles = vec![
        metric_tile(
            cx,
            "dashboard-kpi-traffic",
            "HTTP Exchanges",
            a.traffic_count.to_string(),
            "Captured in workspace".to_string(),
            None,
        ),
        metric_tile(
            cx,
            "dashboard-kpi-findings",
            "Verified / Findings",
            format!("{} / {}", a.findings_verified, a.findings_total),
            format!("{} critical · {} high", sev.critical, sev.high),
            (sev.critical > 0).then_some(t.colors.danger),
        ),
        metric_tile(
            cx,
            "dashboard-kpi-passive",
            "Passive Alerts",
            a.passive_alerts_count.to_string(),
            "Live response checks".to_string(),
            (a.passive_alerts_count > 0).then_some(t.colors.warning),
        ),
        metric_tile(
            cx,
            "dashboard-kpi-coverage",
            "Coverage Surfaces",
            a.coverage_count.to_string(),
            "Ledger entries recorded".to_string(),
            None,
        ),
        metric_tile(
            cx,
            "dashboard-kpi-hypotheses",
            "Open Hypotheses",
            format!("{} / {}", a.hypotheses_open, a.hypotheses_total),
            "Active investigation paths".to_string(),
            None,
        ),
        metric_tile(
            cx,
            "dashboard-kpi-llm",
            "LLM Tokens & Cost",
            format!(
                "{} ({})",
                format_tokens(total_tokens),
                format_usd(a.llm_estimated_cost_usd)
            ),
            format!(
                "{} turns · {} in / {} out",
                a.llm_turns_total,
                format_tokens(a.llm_prompt_tokens),
                format_tokens(a.llm_completion_tokens)
            ),
            None,
        ),
        metric_tile(
            cx,
            "dashboard-kpi-audits",
            "Command Audits",
            a.command_audits_count.to_string(),
            "Shell AST risk checks".to_string(),
            None,
        ),
        metric_tile(
            cx,
            "dashboard-kpi-goals",
            "Task Goals",
            format!("{proven_goals} / {total_goals}"),
            "Proven engagement objectives".to_string(),
            (proven_goals > 0 && proven_goals == total_goals).then_some(t.colors.success),
        ),
    ];
    let per_row = if size == Size::Compact { 2 } else { 4 };
    let metrics = metric_grid(t, per_row, tiles);

    let severity_block = col()
        .key("dashboard-severity-block")
        .w_full()
        .grow(1.0)
        .child(ui::section_header(
            cx,
            "dashboard-severity-head",
            "Findings by Severity",
            [role::caption(t, format!("{} total", sev.total()))],
        ))
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, space::MD)
                .gap(space::SM)
                .child(severity_bar_row(
                    cx,
                    "Critical",
                    sev.critical,
                    sev.total(),
                    t.colors.danger,
                ))
                .child(severity_bar_row(
                    cx,
                    "High",
                    sev.high,
                    sev.total(),
                    t.colors.warning,
                ))
                .child(severity_bar_row(
                    cx,
                    "Medium",
                    sev.medium,
                    sev.total(),
                    t.colors.accent,
                ))
                .child(severity_bar_row(
                    cx,
                    "Low",
                    sev.low,
                    sev.total(),
                    t.colors.success,
                ))
                .child(severity_bar_row(
                    cx,
                    "Info",
                    sev.info,
                    sev.total(),
                    t.colors.text_muted,
                )),
        );

    let llm_block = {
        let mut content = col().w_full().pad_xy(tk.inset, space::MD).gap(space::SM);
        if a.provider_usage.is_empty() {
            content = content.child(role::body(
                t,
                "No LLM turns recorded yet. Run an autonomous assessment to track provider, model, token counts, and estimated cost here.",
            ).color(t.colors.text_muted));
        } else {
            for (idx, row_data) in a.provider_usage.iter().enumerate() {
                let model_label = format!("{} / {}", row_data.provider, row_data.model);
                let token_str = format!(
                    "{} turns · {} in / {} out · {}",
                    row_data.turns,
                    format_tokens(row_data.prompt_tokens),
                    format_tokens(row_data.completion_tokens),
                    format_usd(row_data.estimated_cost_usd),
                );
                content = content.child(
                    row()
                        .key(format!("dashboard-provider-{idx}"))
                        .w_full()
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(
                            role::data(t, model_label.clone())
                                .tooltip(model_label)
                                .min_w(0.0)
                                .grow(1.0),
                        )
                        .child(
                            role::figure(t, token_str.clone())
                                .tooltip(token_str)
                                .shrink(0.0),
                        ),
                );
                if idx + 1 < a.provider_usage.len() {
                    content = content.child(ui::divider(t));
                }
            }
        }
        col()
            .key("dashboard-llm-block")
            .w_full()
            .grow(1.0)
            .child(ui::section_header(
                cx,
                "dashboard-llm-head",
                "LLM Usage & Estimated Cost",
                [role::caption(
                    t,
                    format!(
                        "{} · {}",
                        format_tokens(total_tokens),
                        format_usd(a.llm_estimated_cost_usd)
                    ),
                )],
            ))
            .child(content)
    };

    let breakdown_row = if size == Size::Compact {
        col()
            .w_full()
            .child(severity_block)
            .child(ui::divider(t))
            .child(llm_block)
    } else {
        row()
            .w_full()
            .align(Align::Start)
            .child(severity_block)
            .child(ui::vdivider(t))
            .child(llm_block)
    };

    col()
        .key("dashboard-overview-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .child(metrics)
        .child(ui::divider(t))
        .child(breakdown_row)
}

fn logs_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.dashboard;

    let sub_labels = LogsSubView::ALL.map(LogsSubView::label);
    let sub_idx = LogsSubView::ALL
        .iter()
        .position(|&s| s == d.logs_sub)
        .unwrap_or(0);
    let sub_seg = ui::segmented("dashboard-logs-sub", "Log stream", sub_labels)
        .selected(Some(sub_idx))
        .on_select(|app: &mut App, _, i| {
            app.dashboard.open_menu = None;
            if let Some(&sub) = LogsSubView::ALL.get(i) {
                app.dashboard.logs_sub = sub;
            }
        })
        .fold(
            size,
            d.open_menu == Some(OpenMenu::LogsSub),
            |app: &mut App, open| {
                app.dashboard.open_menu = open.then_some(OpenMenu::LogsSub);
            },
        )
        .build(cx);

    let search_w = match size {
        Size::Compact => 160.0,
        Size::Regular => 220.0,
        Size::Wide => 280.0,
    };
    let search_input = ui::field(
        cx,
        "dashboard-logs-search",
        "Filter logs",
        d.logs_search.clone(),
    )
    .placeholder("Filter logs…")
    .on_change(|app: &mut App, _, v| app.dashboard.logs_search = v)
    .build(cx)
    .w(search_w);

    let sub_bar = ui::toolbar("dashboard-logs-toolbar", width)
        .start(Item::new(sub_seg, segmented_w(t, &sub_labels, size)))
        .end(Item::new(search_input, search_w))
        .build(app, cx);

    let content = match d.logs_sub {
        LogsSubView::Telemetry => {
            let rows = filter_telemetry(&d.telemetry, &d.logs_search);
            if rows.is_empty() {
                ui::empty_state(
                    cx,
                    "dashboard-telemetry-empty",
                    "No LLM turns recorded",
                    Some(if d.telemetry.is_empty() {
                        "Run an autonomous assessment or agent turn to record provider, model, and token counts."
                    } else {
                        "No LLM turns match the current search filter."
                    }),
                    None,
                )
            } else {
                let mut list_col = col()
                    .key("dashboard-telemetry-list")
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .scroll_y();
                for turn in rows {
                    let cost = estimate_turn_cost_usd(turn);
                    let meta = format!(
                        "{} · #{} · {} / {}",
                        turn.session_id,
                        turn.turn_index + 1,
                        turn.provider,
                        turn.model
                    );
                    let tokens = format!(
                        "{} in / {} out ({})",
                        turn.prompt_tokens,
                        turn.completion_tokens,
                        format_usd(cost)
                    );
                    list_col = list_col
                        .child(
                            row()
                                .key(format!("dashboard-turn-{}", turn.id))
                                .w_full()
                                .shrink(0.0)
                                .pad_xy(tk.inset, space::SM)
                                .gap(space::MD)
                                .align(Align::Center)
                                .child(ui::tag(
                                    cx,
                                    format!("#{}", turn.turn_index + 1),
                                    Tone::Neutral,
                                ))
                                .child(
                                    role::data(t, meta.clone())
                                        .tooltip(meta)
                                        .min_w(0.0)
                                        .grow(1.0),
                                )
                                .child(role::figure(t, tokens.clone()).tooltip(tokens).shrink(0.0)),
                        )
                        .child(ui::divider(t));
                }
                list_col
            }
        }
        LogsSubView::Audits => {
            let rows = filter_audits(&d.audits, &d.logs_search);
            if rows.is_empty() {
                ui::empty_state(
                    cx,
                    "dashboard-audits-empty",
                    "No command audits recorded",
                    Some(if d.audits.is_empty() {
                        "Commands evaluated by the Shell AST policy and 0–100 risk scorer appear here."
                    } else {
                        "No command audits match the current search filter."
                    }),
                    None,
                )
            } else {
                let mut list_col = col()
                    .key("dashboard-audits-list")
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .scroll_y();
                for audit in rows {
                    let tone = if audit.risk_score >= 75 {
                        Tone::Danger
                    } else if audit.risk_score >= 40 {
                        Tone::Warning
                    } else {
                        Tone::Success
                    };
                    let reasons = audit.risk_reasons.join("; ");
                    list_col = list_col
                        .child(
                            col()
                                .key(format!("dashboard-audit-{}", audit.id))
                                .w_full()
                                .shrink(0.0)
                                .pad_xy(tk.inset, space::SM)
                                .gap(space::XS)
                                .child(
                                    row()
                                        .w_full()
                                        .gap(space::SM)
                                        .align(Align::Center)
                                        .child(ui::tag(
                                            cx,
                                            format!("{}/100", audit.risk_score),
                                            tone,
                                        ))
                                        .child(ui::tag(cx, audit.decision.clone(), Tone::Neutral))
                                        .child(
                                            role::data(t, audit.command.clone())
                                                .tooltip(audit.command.clone())
                                                .min_w(0.0)
                                                .grow(1.0),
                                        ),
                                )
                                .children((!reasons.is_empty()).then(|| {
                                    role::caption(t, reasons.clone())
                                        .tooltip(reasons)
                                        .min_w(0.0)
                                })),
                        )
                        .child(ui::divider(t));
                }
                list_col
            }
        }
        LogsSubView::Events => {
            let rows = filter_events(&d.events, &d.logs_search);
            if rows.is_empty() {
                ui::empty_state(
                    cx,
                    "dashboard-events-empty",
                    "No workspace events yet",
                    Some(if d.events.is_empty() {
                        "Live workspace events from proxy, scanner, terminal, and agent stream here."
                    } else {
                        "No events match the current search filter."
                    }),
                    None,
                )
            } else {
                let mut list_col = col()
                    .key("dashboard-events-list")
                    .w_full()
                    .grow(1.0)
                    .h(0.0)
                    .scroll_y();
                for ev in rows.into_iter().take(200) {
                    let kind_str = model::event_kind_label(ev.kind);
                    let actor_str = model::actor_label(ev.actor);
                    list_col = list_col
                        .child(
                            row()
                                .key(format!("dashboard-event-{}", ev.id))
                                .w_full()
                                .shrink(0.0)
                                .pad_xy(tk.inset, space::SM)
                                .gap(space::SM)
                                .align(Align::Center)
                                .child({
                                    let id = format!("#{}", ev.id);
                                    role::data_muted(t, id.clone())
                                        .tooltip(id)
                                        .w(48.0)
                                        .shrink(0.0)
                                })
                                .child(ui::tag(cx, actor_str, Tone::Neutral))
                                .child(ui::tag(cx, kind_str, Tone::Accent))
                                .child(
                                    role::body(t, ev.summary.clone())
                                        .max_lines(1)
                                        .tooltip(ev.summary.clone())
                                        .min_w(0.0)
                                        .grow(1.0),
                                ),
                        )
                        .child(ui::divider(t));
                }
                list_col
            }
        }
    };

    col()
        .key("dashboard-logs-pane")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(sub_bar)
        .child(ui::divider(t))
        .child(content)
}

fn goals_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.dashboard;

    // ---- Task Goals section --------------------------------------------------------------
    let goal_title_field = ui::field(
        cx,
        "dashboard-goal-title",
        "Goal title",
        d.goal_title.clone(),
    )
    .placeholder("Goal (e.g., Verify multi-tenant invoice isolation)")
    .on_change(|app: &mut App, _, v| app.dashboard.goal_title = v)
    .build(cx);
    let goal_constraint_field = ui::field(
        cx,
        "dashboard-goal-constraint",
        "Operational constraint",
        d.goal_constraint.clone(),
    )
    .placeholder("Constraint (e.g., Read-only probes on billing endpoints)")
    .on_change(|app: &mut App, _, v| app.dashboard.goal_constraint = v)
    .build(cx);
    let goal_proof_field = ui::field(
        cx,
        "dashboard-goal-proof",
        "Proof note",
        d.goal_proof_note.clone(),
    )
    .placeholder("Optional proof note…")
    .on_change(|app: &mut App, _, v| app.dashboard.goal_proof_note = v)
    .build(cx);

    let save_goal_label = if d.editing_goal_id.is_some() {
        "Update Goal"
    } else {
        "Add Goal"
    };
    let save_goal_btn = ui::button(cx, "dashboard-goal-save", save_goal_label, Kind::Primary)
        .on_press(|app: &mut App, _| save_goal(app))
        .build(cx);
    let cancel_goal_edit = d.editing_goal_id.is_some().then(|| {
        ui::button(cx, "dashboard-goal-cancel", "Cancel", Kind::Ghost)
            .on_press(|app: &mut App, _| {
                app.dashboard.editing_goal_id = None;
                app.dashboard.goal_title.clear();
                app.dashboard.goal_constraint.clear();
                app.dashboard.goal_proof_note.clear();
            })
            .build(cx)
    });

    let goal_form = if size != Size::Wide {
        col()
            .w_full()
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .child(goal_title_field.w_full())
            .child(goal_constraint_field.w_full())
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(goal_proof_field.min_w(0.0).grow(1.0))
                    .child(save_goal_btn)
                    .children(cancel_goal_edit),
            )
    } else {
        col()
            .w_full()
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(goal_title_field.min_w(0.0).grow(1.0))
                    .child(goal_constraint_field.min_w(0.0).grow(1.0))
                    .child(goal_proof_field.w(200.0).shrink(0.0))
                    .child(save_goal_btn)
                    .children(cancel_goal_edit),
            )
    };

    let mut goals_section = col()
        .key("dashboard-goals-section")
        .w_full()
        .child(ui::section_header(
            cx,
            "dashboard-goals-head",
            &format!("Task Goals & Operational Constraints ({})", d.goals.len()),
            [],
        ))
        .child(goal_form);

    if d.goals.is_empty() {
        goals_section = goals_section.child(
            col()
                .w_full()
                .pad_xy(tk.inset, space::MD)
                .child(
                    role::body(
                        t,
                        "No task goals yet. Define assessment goals and safety constraints to track proof coverage.",
                    )
                    .color(t.colors.text_muted),
                ),
        );
    } else {
        for g in &d.goals {
            let gid = g.id.clone();
            let gid_edit = g.id.clone();
            let proven = g.status.eq_ignore_ascii_case("proven");
            let g_clone = g.clone();
            goals_section = goals_section.child(ui::divider(t)).child(
                row()
                    .key(format!("dashboard-goal-row-{}", g.id))
                    .w_full()
                    .pad_xy(tk.inset, space::SM)
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::tag(
                        cx,
                        g.status.clone(),
                        if proven { Tone::Success } else { Tone::Accent },
                    ))
                    .child(
                        col()
                            .min_w(0.0)
                            .grow(1.0)
                            .gap(space::XXS)
                            .child(
                                role::body_strong(t, g.title.clone())
                                    .tooltip(g.title.clone())
                                    .min_w(0.0),
                            )
                            .child({
                                let meta = if g.proof_note.trim().is_empty() {
                                    g.constraint_rule.clone()
                                } else {
                                    format!("{} · {}", g.constraint_rule, g.proof_note)
                                };
                                role::caption(t, meta.clone()).tooltip(meta).min_w(0.0)
                            }),
                    )
                    .child(
                        ui::button(
                            cx,
                            &format!("dashboard-goal-edit-{}", g.id),
                            "Edit",
                            Kind::Ghost,
                        )
                        .on_press(move |app: &mut App, _| {
                            app.dashboard.editing_goal_id = Some(gid_edit.clone());
                            app.dashboard.goal_title = g_clone.title.clone();
                            app.dashboard.goal_constraint = g_clone.constraint_rule.clone();
                            app.dashboard.goal_proof_note = g_clone.proof_note.clone();
                        })
                        .build(cx),
                    )
                    .child(
                        ui::button(
                            cx,
                            &format!("dashboard-goal-toggle-{}", g.id),
                            if proven { "Reopen" } else { "Mark Proven" },
                            Kind::Quiet,
                        )
                        .on_press(move |app: &mut App, _| toggle_goal_proven(app, gid.clone()))
                        .build(cx),
                    ),
            );
        }
    }

    // ---- RSI Lessons section -------------------------------------------------------------
    let lesson_title_field = ui::field(
        cx,
        "dashboard-lesson-title",
        "RSI lesson title",
        d.lesson_title.clone(),
    )
    .placeholder("Lesson title")
    .on_change(|app: &mut App, _, v| app.dashboard.lesson_title = v)
    .build(cx);
    let lesson_body_field = ui::field(
        cx,
        "dashboard-lesson-body",
        "RSI lesson guidance",
        d.lesson_body.clone(),
    )
    .placeholder("Reusable lesson injected into autonomous prompts")
    .on_change(|app: &mut App, _, v| app.dashboard.lesson_body = v)
    .build(cx);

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

    let save_lesson_label = if d.editing_lesson_id.is_some() {
        "Update Lesson"
    } else {
        "Save Lesson"
    };
    let save_lesson_btn = ui::button(cx, "dashboard-lesson-save", save_lesson_label, Kind::Quiet)
        .on_press(|app: &mut App, _| save_lesson(app))
        .build(cx);
    let cancel_lesson_edit = d.editing_lesson_id.is_some().then(|| {
        ui::button(cx, "dashboard-lesson-cancel", "Cancel", Kind::Ghost)
            .on_press(|app: &mut App, _| {
                app.dashboard.editing_lesson_id = None;
                app.dashboard.lesson_title.clear();
                app.dashboard.lesson_body.clear();
                app.dashboard.lesson_category.clear();
            })
            .build(cx)
    });

    let lesson_form = if size != Size::Wide {
        col()
            .w_full()
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .child(lesson_title_field.w_full())
            .child(lesson_body_field.w_full())
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(mode_select)
                    .child(save_lesson_btn)
                    .children(cancel_lesson_edit),
            )
    } else {
        row()
            .w_full()
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .align(Align::Center)
            .child(lesson_title_field.w(200.0).shrink(0.0))
            .child(lesson_body_field.min_w(0.0).grow(1.0))
            .child(mode_select)
            .child(save_lesson_btn)
            .children(cancel_lesson_edit)
    };

    let mut lessons_section = col()
        .key("dashboard-lessons-section")
        .w_full()
        .child(ui::section_header(
            cx,
            "dashboard-lessons-head",
            &format!("RSI Engagement Lessons ({})", d.lessons.len()),
            [],
        ))
        .child(lesson_form);

    if d.lessons.is_empty() {
        lessons_section = lessons_section.child(
            col()
                .w_full()
                .pad_xy(tk.inset, space::MD)
                .child(
                    role::body(
                        t,
                        "No RSI lessons yet. Capture reusable engagement lessons with off, shadow, or inject prompt modes.",
                    )
                    .color(t.colors.text_muted),
                ),
        );
    } else {
        for l in &d.lessons {
            let lid_mode = l.id.clone();
            let lid_withdraw = l.id.clone();
            let l_clone = l.clone();
            let mode = LessonMode::from_str_lossy(&l.mode);
            let mode_tone = match mode {
                LessonMode::Inject => Tone::Accent,
                LessonMode::Shadow => Tone::Warning,
                LessonMode::Off => Tone::Neutral,
            };
            lessons_section = lessons_section.child(ui::divider(t)).child(
                row()
                    .key(format!("dashboard-lesson-row-{}", l.id))
                    .w_full()
                    .pad_xy(tk.inset, space::SM)
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::tag(cx, mode.as_str(), mode_tone))
                    .children(l.withdrawn.then(|| ui::tag(cx, "withdrawn", Tone::Danger)))
                    .child(
                        col()
                            .min_w(0.0)
                            .grow(1.0)
                            .gap(space::XXS)
                            .child(
                                role::body_strong(t, l.title.clone())
                                    .tooltip(l.title.clone())
                                    .min_w(0.0),
                            )
                            .child(
                                role::caption(t, l.lesson.clone())
                                    .tooltip(l.lesson.clone())
                                    .min_w(0.0),
                            ),
                    )
                    .child(
                        ui::button(
                            cx,
                            &format!("dashboard-lesson-edit-{}", l.id),
                            "Edit",
                            Kind::Ghost,
                        )
                        .on_press(move |app: &mut App, _| {
                            app.dashboard.editing_lesson_id = Some(l_clone.id.clone());
                            app.dashboard.lesson_title = l_clone.title.clone();
                            app.dashboard.lesson_body = l_clone.lesson.clone();
                            app.dashboard.lesson_category = l_clone.category.clone();
                            app.dashboard.lesson_mode = LessonMode::from_str_lossy(&l_clone.mode);
                        })
                        .build(cx),
                    )
                    .child(
                        ui::button(
                            cx,
                            &format!("dashboard-lesson-mode-{}", l.id),
                            format!("Mode: {}", mode.label()).as_str(),
                            Kind::Quiet,
                        )
                        .on_press(move |app: &mut App, _| cycle_lesson_mode(app, lid_mode.clone()))
                        .build(cx),
                    )
                    .child(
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
                    ),
            );
        }
    }

    // ---- Staged Lesson Promotion Gate section --------------------------------------------
    let (staged_pending, staged_verified, staged_rejected) =
        staged_lesson_counts(&d.staged_lessons);

    let staged_title_field = ui::field(
        cx,
        "dashboard-staged-title",
        "Candidate lesson title",
        d.staged_title.clone(),
    )
    .placeholder("Candidate lesson title")
    .on_change(|app: &mut App, _, v| app.dashboard.staged_title = v)
    .build(cx);

    let staged_body_field = ui::field(
        cx,
        "dashboard-staged-body",
        "Candidate lesson body",
        d.staged_body.clone(),
    )
    .placeholder("Lesson guidance (secrets & PII blocked)")
    .on_change(|app: &mut App, _, v| app.dashboard.staged_body = v)
    .build(cx);

    let staged_tags_field = ui::field(
        cx,
        "dashboard-staged-tags",
        "Candidate lesson tags",
        d.staged_tags.clone(),
    )
    .placeholder("Tags (idor, authz)")
    .on_change(|app: &mut App, _, v| app.dashboard.staged_tags = v)
    .build(cx);

    let stage_btn = ui::button(
        cx,
        "dashboard-staged-submit",
        "Stage Candidate",
        Kind::Quiet,
    )
    .on_press(|app: &mut App, _| stage_candidate_action(app))
    .build(cx);

    let staged_evidence_field = ui::field(
        cx,
        "dashboard-staged-evidence",
        "Evidence BLAKE3 digest",
        d.staged_evidence.clone(),
    )
    .placeholder("64-char hex BLAKE3 evidence digest")
    .on_change(|app: &mut App, _, v| app.dashboard.staged_evidence = v)
    .build(cx);

    let staged_reviewer_field = ui::field(
        cx,
        "dashboard-staged-reviewer",
        "Operator sign-off reviewer",
        d.staged_reviewer.clone(),
    )
    .placeholder("Reviewer (operator)")
    .on_change(|app: &mut App, _, v| app.dashboard.staged_reviewer = v)
    .build(cx);

    let staged_reject_field = ui::field(
        cx,
        "dashboard-staged-reject-reason",
        "Rejection reason",
        d.staged_reject_reason.clone(),
    )
    .placeholder("Rejection reason (if rejecting)")
    .on_change(|app: &mut App, _, v| app.dashboard.staged_reject_reason = v)
    .build(cx);

    let staged_forms = if size != Size::Wide {
        col()
            .w_full()
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .child(staged_title_field.w_full())
            .child(staged_body_field.w_full())
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(staged_tags_field.min_w(0.0).grow(1.0))
                    .child(stage_btn),
            )
            .child(staged_evidence_field.w_full())
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(staged_reviewer_field.min_w(0.0).grow(1.0))
                    .child(staged_reject_field.min_w(0.0).grow(1.0)),
            )
    } else {
        col()
            .w_full()
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(staged_title_field.w(220.0).shrink(0.0))
                    .child(staged_body_field.min_w(0.0).grow(1.0))
                    .child(staged_tags_field.w(180.0).shrink(0.0))
                    .child(stage_btn),
            )
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(staged_evidence_field.min_w(0.0).grow(1.0))
                    .child(staged_reviewer_field.w(180.0).shrink(0.0))
                    .child(staged_reject_field.min_w(0.0).grow(1.0)),
            )
    };

    let mut staged_section = col()
        .key("dashboard-staged-section")
        .w_full()
        .child(ui::section_header(
            cx,
            "dashboard-staged-head",
            &format!("Staged Lesson Promotion Gate ({})", d.staged_lessons.len()),
            [role::caption(
                t,
                format!(
                    "{staged_pending} pending · {staged_verified} verified · {staged_rejected} rejected"
                ),
            )],
        ))
        .child(staged_forms);

    if let Some(err) = &d.staged_gate_error {
        staged_section = staged_section.child(
            row()
                .key("dashboard-staged-error")
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .gap(space::SM)
                .align(Align::Center)
                .fill(color::well(t))
                .child(ui::tag(cx, "Fail-Closed", Tone::Danger))
                .child(
                    role::caption(t, err.clone())
                        .color(t.colors.danger)
                        .tooltip(err.clone())
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(
                    ui::button(cx, "dashboard-staged-error-dismiss", "Dismiss", Kind::Ghost)
                        .on_press(|app: &mut App, _| {
                            app.dashboard.staged_gate_error = None;
                        })
                        .build(cx),
                ),
        );
    }

    if d.staged_lessons.is_empty() {
        staged_section = staged_section.child(
            col()
                .w_full()
                .pad_xy(tk.inset, space::MD)
                .child(
                    role::body(
                        t,
                        "No staged candidate lessons yet. Stage a secret-free candidate, then promote with a 64-char hex BLAKE3 evidence digest (OperatorSignOff) or reject with rationale.",
                    )
                    .color(t.colors.text_muted),
                ),
        );
    } else {
        for lesson in &d.staged_lessons {
            let verified_ok = is_lesson_receipt_verified(lesson);
            let (stage_label, stage_tone) = match lesson.stage {
                LessonStage::Pending => ("Pending", Tone::Warning),
                LessonStage::Verified if verified_ok => ("Verified", Tone::Success),
                LessonStage::Verified => ("Receipt Invalid", Tone::Danger),
                LessonStage::Rejected => ("Rejected", Tone::Danger),
            };
            let lid_promote = lesson.id.clone();
            let lid_reject = lesson.id.clone();

            let mut detail_col = col()
                .min_w(0.0)
                .grow(1.0)
                .gap(space::XXS)
                .child(
                    role::body_strong(t, lesson.title.clone())
                        .tooltip(lesson.title.clone())
                        .min_w(0.0),
                )
                .child(
                    role::caption(t, lesson.body.clone())
                        .tooltip(lesson.body.clone())
                        .min_w(0.0),
                );

            if !lesson.tags.is_empty() {
                let mut tag_strip = wrap_row().gap(space::XS).align(Align::Center);
                for tag in &lesson.tags {
                    tag_strip = tag_strip.child(ui::tag(cx, tag.clone(), Tone::Neutral));
                }
                detail_col = detail_col.child(tag_strip);
            }

            if let Some(receipt) = &lesson.receipt {
                let receipt_summary = format!(
                    "BLAKE3 receipt {} · evidence {} · {}",
                    short_blake3(&receipt.receipt_blake3),
                    short_blake3(&receipt.evidence_blake3),
                    receipt.verifier.canonical_label()
                );
                let receipt_full = format!(
                    "receipt={} evidence={} verifier={}",
                    receipt.receipt_blake3,
                    receipt.evidence_blake3,
                    receipt.verifier.canonical_label()
                );
                detail_col = detail_col.child(
                    role::data(t, receipt_summary)
                        .tooltip(receipt_full)
                        .min_w(0.0),
                );
            }

            if let Some(reason) = &lesson.rejection_reason {
                let reason_text = format!("Rejected: {reason}");
                detail_col = detail_col.child(
                    role::caption(t, reason_text.clone())
                        .color(t.colors.danger)
                        .tooltip(reason_text)
                        .min_w(0.0),
                );
            }

            let mut row_el = row()
                .key(format!("dashboard-staged-row-{}", lesson.id))
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .gap(space::SM)
                .align(Align::Center)
                .child(ui::tag(cx, stage_label, stage_tone))
                .child(detail_col);

            if lesson.stage == LessonStage::Pending {
                row_el = row_el
                    .child(
                        ui::button(
                            cx,
                            &format!("dashboard-staged-promote-{}", lesson.id),
                            "Promote",
                            Kind::Quiet,
                        )
                        .on_press(move |app: &mut App, _| {
                            promote_staged_action(app, lid_promote.clone())
                        })
                        .build(cx),
                    )
                    .child(
                        ui::button(
                            cx,
                            &format!("dashboard-staged-reject-{}", lesson.id),
                            "Reject",
                            Kind::Ghost,
                        )
                        .on_press(move |app: &mut App, _| {
                            reject_staged_action(app, lid_reject.clone())
                        })
                        .build(cx),
                    );
            }

            staged_section = staged_section.child(ui::divider(t)).child(row_el);
        }
    }

    col()
        .key("dashboard-goals-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .child(goals_section)
        .child(ui::divider(t))
        .child(staged_section)
        .child(ui::divider(t))
        .child(lessons_section)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use penta_core::{
        Actor, CommandAuditRecord, CoverageEntryRecord, EventBus, EventKind, FindingRecord,
        HypothesisRecord, LlmTurnRecord, PassiveAlertRecord, RsiLessonRecord, TaskGoalRecord,
        TrafficRecord, WorkspaceStore,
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
            penta_agent::lesson_gate::PromotionVerifier::OperatorSignOff {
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
}
