//! Pure data model, analytics aggregation, LLM cost estimation, and log filtering for the
//! Dashboard (Analytics & Logs) pane.

use std::collections::{BTreeMap, HashMap};

use agent::lesson_gate::{
    LessonGateError, LessonStage, PromotionVerifier, StagedLesson, promote_staged_lesson,
    reject_staged_lesson, stage_candidate_lesson, verify_promoted_lesson,
};
use domain::store::{TrafficPage, TrafficQueryFilter, TrafficQueryRow, TrafficSort};
use domain::{
    Actor, CommandAuditRecord, EventKind, FindingRecord, LlmTurnRecord, SlaPolicy, WorkspaceEvent,
    WorkspaceStore,
};

use crate::App;
use crate::panes::findings::{
    IssueRow, Mttr, WeekCount, load_issue_rows, mttr_by_severity, weekly_trend,
};

/// Workspace KV key used to persist staged agent lessons and their verification receipts.
pub const STAGED_LESSONS_KV_KEY: &str = "agent_staged_lessons_v1";

/// Top-level tabs of the Dashboard pane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DashboardTab {
    #[default]
    Overview,
    Logger,
    Logs,
    Goals,
}

impl DashboardTab {
    pub const ALL: [DashboardTab; 4] = [
        DashboardTab::Overview,
        DashboardTab::Logger,
        DashboardTab::Logs,
        DashboardTab::Goals,
    ];

    pub const fn key(self) -> &'static str {
        match self {
            DashboardTab::Overview => "dashboard.tab.overview",
            DashboardTab::Logger => "dashboard.tab.logger",
            DashboardTab::Logs => "dashboard.tab.logs",
            DashboardTab::Goals => "dashboard.tab.goals",
        }
    }
}

/// The streams the log table merges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogStream {
    #[default]
    Telemetry,
    Audits,
    Events,
}

impl LogStream {
    pub const ALL: [LogStream; 3] = [LogStream::Telemetry, LogStream::Audits, LogStream::Events];

    pub const fn key(self) -> &'static str {
        match self {
            LogStream::Telemetry => "dashboard.stream.turns",
            LogStream::Audits => "dashboard.stream.audits",
            LogStream::Events => "dashboard.stream.events",
        }
    }

    const fn index(self) -> usize {
        match self {
            LogStream::Telemetry => 0,
            LogStream::Audits => 1,
            LogStream::Events => 2,
        }
    }
}

/// How much a log line asks for attention.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Info,
    Warning,
    Error,
}

impl LogLevel {
    pub const ALL: [LogLevel; 3] = [LogLevel::Info, LogLevel::Warning, LogLevel::Error];

    pub const fn key(self) -> &'static str {
        match self {
            LogLevel::Info => "dashboard.level.info",
            LogLevel::Warning => "dashboard.level.warning",
            LogLevel::Error => "dashboard.level.error",
        }
    }

    const fn index(self) -> usize {
        match self {
            LogLevel::Info => 0,
            LogLevel::Warning => 1,
            LogLevel::Error => 2,
        }
    }
}

/// A command audit's level by its risk score: 75 and up is an error, 40 and up a warning.
pub const fn audit_level(risk_score: u8) -> LogLevel {
    if risk_score >= 75 {
        LogLevel::Error
    } else if risk_score >= 40 {
        LogLevel::Warning
    } else {
        LogLevel::Info
    }
}

/// An event's level: failures and blocked or leaked secrets are errors, pauses for a person
/// and baseline changes warnings.
pub const fn event_level(kind: EventKind) -> LogLevel {
    match kind {
        EventKind::TrafficExchangeFailed
        | EventKind::SecretLeakDetected
        | EventKind::SecretBindingBlocked
        | EventKind::HoneytokenTriggered => LogLevel::Error,
        EventKind::ApprovalRequested
        | EventKind::WorkflowPausedForApproval
        | EventKind::BaselineDeltaDetected
        | EventKind::TrafficInterceptPaused => LogLevel::Warning,
        _ => LogLevel::Info,
    }
}

/// One line of the merged log table.
#[derive(Clone, Debug, PartialEq)]
pub struct LogEntry {
    /// Unique across streams: `turn-12`, `audit-3`, `event-40`.
    pub id: String,
    pub stream: LogStream,
    pub level: LogLevel,
    pub at_ms: i64,
    /// Who or what wrote it: the model, the actor.
    pub source: String,
    pub summary: String,
}

/// The lines of the three streams that hold `query` and whose stream and level are shown,
/// newest first, worded in `app`'s language.
pub fn log_entries(
    app: &App,
    turns: &[LlmTurnRecord],
    audits: &[CommandAuditRecord],
    events: &[WorkspaceEvent],
    query: &str,
    streams: &[bool; 3],
    levels: &[bool; 3],
) -> Vec<LogEntry> {
    let mut out = Vec::new();
    if streams[LogStream::Telemetry.index()] {
        out.extend(
            filter_telemetry(turns, query)
                .into_iter()
                .map(|t| LogEntry {
                    id: format!("turn-{}", t.id),
                    stream: LogStream::Telemetry,
                    level: LogLevel::Info,
                    at_ms: t.timestamp_ms,
                    source: format!("{}/{}", t.provider, t.model),
                    summary: app.format(
                        "dashboard.logs.turn_summary",
                        &[
                            ("turn", &(t.turn_index + 1)),
                            ("session", &t.session_id),
                            ("input", &format_tokens(t.prompt_tokens)),
                            ("output", &format_tokens(t.completion_tokens)),
                        ],
                    ),
                }),
        );
    }
    if streams[LogStream::Audits.index()] {
        out.extend(filter_audits(audits, query).into_iter().map(|a| LogEntry {
            id: format!("audit-{}", a.id),
            stream: LogStream::Audits,
            level: audit_level(a.risk_score),
            at_ms: a.timestamp_ms,
            source: a.actor.clone(),
            summary: a.command.clone(),
        }));
    }
    if streams[LogStream::Events.index()] {
        out.extend(filter_events(events, query).into_iter().map(|e| LogEntry {
            id: format!("event-{}", e.id),
            stream: LogStream::Events,
            level: event_level(e.kind),
            at_ms: i64::try_from(e.timestamp_ms).unwrap_or(i64::MAX),
            source: app.text(actor_key(e.actor)),
            summary: e.summary.clone(),
        }));
    }
    out.retain(|e| levels[e.level.index()]);
    out.sort_by_key(|e| std::cmp::Reverse(e.at_ms));
    out
}

/// RSI lesson injection modes (`off`, `shadow`, `inject`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LessonMode {
    #[default]
    Inject,
    Shadow,
    Off,
}

impl LessonMode {
    pub const ALL: [LessonMode; 3] = [LessonMode::Inject, LessonMode::Shadow, LessonMode::Off];

    pub const fn as_str(self) -> &'static str {
        match self {
            LessonMode::Inject => "inject",
            LessonMode::Shadow => "shadow",
            LessonMode::Off => "off",
        }
    }

    pub const fn key(self) -> &'static str {
        match self {
            LessonMode::Inject => "dashboard.mode.inject",
            LessonMode::Shadow => "dashboard.mode.shadow",
            LessonMode::Off => "dashboard.mode.off",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => LessonMode::Off,
            "shadow" => LessonMode::Shadow,
            _ => LessonMode::Inject,
        }
    }

    pub const fn next(self) -> Self {
        match self {
            LessonMode::Inject => LessonMode::Shadow,
            LessonMode::Shadow => LessonMode::Off,
            LessonMode::Off => LessonMode::Inject,
        }
    }
}

/// Severity counts for findings in the workspace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeverityBreakdown {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl SeverityBreakdown {
    pub const fn total(self) -> usize {
        self.critical + self.high + self.medium + self.low + self.info
    }

    pub fn from_findings(findings: &[FindingRecord]) -> Self {
        let mut out = Self::default();
        for f in findings {
            match f.severity.trim().to_ascii_lowercase().as_str() {
                "critical" | "crit" => out.critical += 1,
                "high" => out.high += 1,
                "medium" | "med" => out.medium += 1,
                "low" => out.low += 1,
                _ => out.info += 1,
            }
        }
        out
    }
}

/// Per-provider / per-model aggregated LLM token and estimated cost totals.
#[derive(Clone, Debug, PartialEq)]
pub struct ProviderUsageRow {
    pub provider: String,
    pub model: String,
    pub turns: usize,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub estimated_cost_usd: f64,
}

/// Aggregated workspace metrics shown on the Overview tab.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WorkspaceAnalytics {
    pub traffic_count: u64,
    pub findings_total: usize,
    pub findings_verified: usize,
    pub findings_by_severity: SeverityBreakdown,
    pub passive_alerts_count: usize,
    pub coverage_count: usize,
    pub hypotheses_open: usize,
    pub hypotheses_total: usize,
    pub llm_turns_total: usize,
    pub llm_prompt_tokens: u64,
    pub llm_completion_tokens: u64,
    pub llm_estimated_cost_usd: f64,
    pub command_audits_count: usize,
    pub provider_usage: Vec<ProviderUsageRow>,
    pub traffic: TrafficStats,
}

impl WorkspaceAnalytics {
    pub const fn llm_total_tokens(&self) -> u64 {
        self.llm_prompt_tokens
            .saturating_add(self.llm_completion_tokens)
    }
}

/// Response-time bins of the distribution chart: each holds exchanges that took under its bound
/// (ms); the last has no bound.
pub const DURATION_BOUNDS_MS: [u64; 6] = [50, 100, 250, 500, 1000, 2500];
/// Status classes counted: 1xx to 5xx, then exchanges with no response.
pub const STATUS_CLASSES: usize = 6;
/// Buckets of the requests-over-time series.
pub const TIME_BUCKETS: usize = 24;
/// Hosts the chart lists.
pub const TOP_HOSTS: usize = 8;

/// What the traffic charts draw, counted from the stored exchanges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrafficStats {
    pub total: u64,
    /// `(bucket start in ms, exchanges)`, equal-width buckets from the first exchange to the last.
    pub over_time: Vec<(i64, u64)>,
    /// How long one bucket of `over_time` is, in ms; 0 when all traffic is at one instant.
    pub bin_ms: i64,
    /// 1xx..5xx at 0..=4, no response at 5.
    pub status_classes: [u64; STATUS_CLASSES],
    /// Busiest first, then by name.
    pub methods: Vec<(String, u64)>,
    pub hosts: Vec<(String, u64)>,
    /// One more than [`DURATION_BOUNDS_MS`]; counts only exchanges with a recorded time.
    pub durations: [u64; DURATION_BOUNDS_MS.len() + 1],
    pub tools: Vec<(domain::TrafficTool, u64)>,
}

/// Counts exchanges one by one so a workspace is never held in memory whole.
#[derive(Default)]
pub struct TrafficTally {
    stamps: Vec<i64>,
    classes: [u64; STATUS_CLASSES],
    methods: HashMap<String, u64>,
    hosts: HashMap<String, u64>,
    durations: [u64; DURATION_BOUNDS_MS.len() + 1],
    tools: Vec<(domain::TrafficTool, u64)>,
}

impl TrafficTally {
    pub fn add(&mut self, row: &TrafficQueryRow) {
        let r = &row.record;
        self.stamps.push(r.timestamp_ms);
        let class = match r.status_code {
            100..=599 => usize::from(r.status_code / 100 - 1),
            _ => STATUS_CLASSES - 1,
        };
        self.classes[class] += 1;
        *self
            .methods
            .entry(r.method.to_ascii_uppercase())
            .or_default() += 1;
        *self.hosts.entry(r.host.clone()).or_default() += 1;
        if let Some(ms) = row.duration_ms {
            let bin = DURATION_BOUNDS_MS
                .iter()
                .position(|&b| ms < b)
                .unwrap_or(DURATION_BOUNDS_MS.len());
            self.durations[bin] += 1;
        }
        match self.tools.iter_mut().find(|(t, _)| *t == r.tool) {
            Some((_, n)) => *n += 1,
            None => self.tools.push((r.tool, 1)),
        }
    }

    pub fn finish(self) -> TrafficStats {
        fn ranked(m: HashMap<String, u64>) -> Vec<(String, u64)> {
            let mut v: Vec<_> = m.into_iter().collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            v
        }
        let total = self.stamps.len() as u64;
        let mut over_time = Vec::new();
        let mut bin_ms = 0;
        if let (Some(&first), Some(&last)) = (self.stamps.iter().min(), self.stamps.iter().max()) {
            if first == last {
                over_time.push((first, total));
            } else {
                let n = TIME_BUCKETS as i64;
                bin_ms = ((last - first) / n + 1).max(1);
                over_time = (0..n).map(|i| (first + i * bin_ms, 0)).collect();
                for ts in &self.stamps {
                    let i = usize::try_from((ts - first) / bin_ms).unwrap_or(0);
                    if let Some(b) = over_time.get_mut(i) {
                        b.1 += 1;
                    }
                }
            }
        }
        let mut hosts = ranked(self.hosts);
        hosts.truncate(TOP_HOSTS);
        let mut tools = self.tools;
        tools.sort_by_key(|&(_, n)| std::cmp::Reverse(n));
        TrafficStats {
            total,
            over_time,
            bin_ms,
            status_classes: self.classes,
            methods: ranked(self.methods),
            hosts,
            durations: self.durations,
            tools,
        }
    }
}

/// Count every stored exchange as it was when the count began.
pub fn compute_traffic_stats(store: &WorkspaceStore) -> Result<TrafficStats, String> {
    traffic_stats_paged(store, 5000, || {})
}

/// [`compute_traffic_stats`] in pages of `page`, calling `between` after each. The newest id is
/// read first and the pages follow by id up to it, so an exchange stored during the scan is
/// neither counted nor does it shift a page: the totals are the store's at that instant.
pub(super) fn traffic_stats_paged(
    store: &WorkspaceStore,
    page: usize,
    mut between: impl FnMut(),
) -> Result<TrafficStats, String> {
    let read = |filter: &TrafficQueryFilter, sort: TrafficSort, limit: usize| {
        store
            .query_traffic(filter, sort, TrafficPage { offset: 0, limit })
            .map_err(|e| format!("read traffic: {e}"))
    };
    let newest = read(
        &TrafficQueryFilter::default(),
        TrafficSort {
            descending: true,
            ..TrafficSort::default()
        },
        1,
    )?;
    let mut tally = TrafficTally::default();
    let Some(bound) = newest.rows.first().map(|r| r.record.id) else {
        return Ok(tally.finish());
    };
    let mut after = None;
    loop {
        let filter = TrafficQueryFilter {
            after_id: after,
            up_to_id: Some(bound),
            ..TrafficQueryFilter::default()
        };
        let rows = read(
            &filter,
            TrafficSort {
                descending: false,
                ..TrafficSort::default()
            },
            page,
        )?
        .rows;
        for row in &rows {
            tally.add(row);
        }
        between();
        match rows.last() {
            Some(last) if rows.len() == page => after = Some(last.record.id),
            _ => break,
        }
    }
    Ok(tally.finish())
}

/// Estimate USD cost for a single LLM turn using standard per-1M-token rates (0 for local Ollama).
pub fn estimate_turn_cost_usd(turn: &LlmTurnRecord) -> f64 {
    let provider = turn.provider.trim().to_ascii_lowercase();
    let model = turn.model.trim().to_ascii_lowercase();
    if provider == "ollama" || provider == "local" || model.contains("local") {
        return 0.0;
    }
    let (in_per_m, out_per_m) = if model.contains("opus") {
        (15.0, 75.0)
    } else if model.contains("sonnet") {
        (3.0, 15.0)
    } else if model.contains("haiku") {
        (0.80, 4.0)
    } else if model.contains("gpt-4o-mini")
        || model.contains("o4-mini")
        || model.contains("o3-mini")
    {
        (0.15, 0.60)
    } else if model.contains("gpt-4o") || model.contains("gpt-4.1") {
        (2.50, 10.0)
    } else if model.contains("gemini") && model.contains("flash") {
        (0.10, 0.40)
    } else if model.contains("gemini") {
        (1.25, 5.0)
    } else if model.contains("deepseek") {
        (0.27, 1.10)
    } else {
        // Conservative default estimate for OpenAI-compatible hosted models.
        (1.0, 3.0)
    };
    (turn.prompt_tokens as f64 / 1_000_000.0) * in_per_m
        + (turn.completion_tokens as f64 / 1_000_000.0) * out_per_m
}

/// Group LLM turns by `(provider, model)` with token counts and estimated costs.
pub fn aggregate_provider_usage(turns: &[LlmTurnRecord]) -> Vec<ProviderUsageRow> {
    let mut map: BTreeMap<(String, String), ProviderUsageRow> = BTreeMap::new();
    for turn in turns {
        let key = (turn.provider.clone(), turn.model.clone());
        let entry = map.entry(key).or_insert_with(|| ProviderUsageRow {
            provider: turn.provider.clone(),
            model: turn.model.clone(),
            turns: 0,
            prompt_tokens: 0,
            completion_tokens: 0,
            estimated_cost_usd: 0.0,
        });
        entry.turns += 1;
        entry.prompt_tokens = entry.prompt_tokens.saturating_add(turn.prompt_tokens);
        entry.completion_tokens = entry
            .completion_tokens
            .saturating_add(turn.completion_tokens);
        entry.estimated_cost_usd += estimate_turn_cost_usd(turn);
    }
    let mut rows: Vec<ProviderUsageRow> = map.into_values().collect();
    rows.sort_by(|a, b| {
        b.prompt_tokens
            .saturating_add(b.completion_tokens)
            .cmp(&a.prompt_tokens.saturating_add(a.completion_tokens))
            .then_with(|| a.provider.cmp(&b.provider))
            .then_with(|| a.model.cmp(&b.model))
    });
    rows
}

/// Compute workspace analytics from the store, matching `DashboardPane.tsx` / `build_workspace_analytics`.
/// A table that cannot be read fails the whole snapshot: a zero in its place would be a lie.
pub fn compute_workspace_analytics(store: &WorkspaceStore) -> Result<WorkspaceAnalytics, String> {
    let traffic_count = store
        .query_traffic(
            &TrafficQueryFilter::default(),
            TrafficSort::default(),
            TrafficPage {
                offset: 0,
                limit: 0,
            },
        )
        .map_err(|e| format!("count traffic: {e}"))?
        .total;
    let findings = store
        .list_findings()
        .map_err(|e| format!("list findings: {e}"))?;
    let findings_verified = findings
        .iter()
        .filter(|f| f.status.eq_ignore_ascii_case("verified"))
        .count();
    let findings_by_severity = SeverityBreakdown::from_findings(&findings);
    let passive = store
        .all_passive_alerts()
        .map_err(|e| format!("list passive alerts: {e}"))?;
    let coverage = store
        .list_coverage_entries()
        .map_err(|e| format!("list coverage entries: {e}"))?;
    let hyps = store
        .list_hypotheses()
        .map_err(|e| format!("list hypotheses: {e}"))?;
    let hypotheses_open = hyps
        .iter()
        .filter(|h| h.status.eq_ignore_ascii_case("open"))
        .count();
    let turns = store
        .list_all_llm_turns(500)
        .map_err(|e| format!("list LLM turns: {e}"))?;
    let llm_prompt_tokens = turns
        .iter()
        .fold(0u64, |sum, t| sum.saturating_add(t.prompt_tokens));
    let llm_completion_tokens = turns
        .iter()
        .fold(0u64, |sum, t| sum.saturating_add(t.completion_tokens));
    let llm_estimated_cost_usd: f64 = turns.iter().map(estimate_turn_cost_usd).sum();
    let provider_usage = aggregate_provider_usage(&turns);
    let audits = store
        .list_command_audits(500)
        .map_err(|e| format!("list command audits: {e}"))?;

    Ok(WorkspaceAnalytics {
        traffic_count,
        findings_total: findings.len(),
        findings_verified,
        findings_by_severity,
        passive_alerts_count: passive.len(),
        coverage_count: coverage.len(),
        hypotheses_open,
        hypotheses_total: hyps.len(),
        llm_turns_total: turns.len(),
        llm_prompt_tokens,
        llm_completion_tokens,
        llm_estimated_cost_usd,
        command_audits_count: audits.len(),
        provider_usage,
        traffic: compute_traffic_stats(store)?,
    })
}

/// Filter LLM turn telemetry rows by a free-text query across session, provider, and model.
pub fn filter_telemetry<'a>(turns: &'a [LlmTurnRecord], query: &str) -> Vec<&'a LlmTurnRecord> {
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return turns.iter().collect();
    }
    turns
        .iter()
        .filter(|t| {
            t.session_id.to_ascii_lowercase().contains(&needle)
                || t.provider.to_ascii_lowercase().contains(&needle)
                || t.model.to_ascii_lowercase().contains(&needle)
        })
        .collect()
}

/// Filter command audit records by command, decision, actor, or risk reasons.
pub fn filter_audits<'a>(
    audits: &'a [CommandAuditRecord],
    query: &str,
) -> Vec<&'a CommandAuditRecord> {
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return audits.iter().collect();
    }
    audits
        .iter()
        .filter(|a| {
            a.command.to_ascii_lowercase().contains(&needle)
                || a.decision.to_ascii_lowercase().contains(&needle)
                || a.actor.to_ascii_lowercase().contains(&needle)
                || a.risk_reasons
                    .iter()
                    .any(|r| r.to_ascii_lowercase().contains(&needle))
        })
        .collect()
}

/// Filter workspace event bus records by actor, kind, or summary.
pub fn filter_events<'a>(events: &'a [WorkspaceEvent], query: &str) -> Vec<&'a WorkspaceEvent> {
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return events.iter().collect();
    }
    events
        .iter()
        .filter(|e| {
            actor_label(e.actor).to_ascii_lowercase().contains(&needle)
                || event_kind_label(e.kind)
                    .to_ascii_lowercase()
                    .contains(&needle)
                || e.summary.to_ascii_lowercase().contains(&needle)
                || e.id.to_string() == needle
        })
        .collect()
}

/// The actor as the log search matches it.
pub const fn actor_label(actor: Actor) -> &'static str {
    match actor {
        Actor::Operator => "Operator",
        Actor::Agent => "Agent",
        Actor::Plugin => "Plugin",
        Actor::System => "System",
    }
}

/// The actor's name on screen.
const fn actor_key(actor: Actor) -> &'static str {
    match actor {
        Actor::Operator => "dashboard.actor.operator",
        Actor::Agent => "dashboard.actor.agent",
        Actor::Plugin => "dashboard.actor.plugin",
        Actor::System => "dashboard.actor.system",
    }
}

pub const fn event_kind_label(kind: EventKind) -> &'static str {
    match kind {
        EventKind::TerminalCommandStarted => "terminal_command_started",
        EventKind::TerminalCommandFinished => "terminal_command_finished",
        EventKind::TrafficExchangeStarted => "traffic_exchange_started",
        EventKind::TrafficExchangeCaptured => "traffic_exchange_captured",
        EventKind::TrafficExchangeFailed => "traffic_exchange_failed",
        EventKind::TrafficInterceptPaused => "traffic_intercept_paused",
        EventKind::TrafficInterceptResolved => "traffic_intercept_resolved",
        EventKind::TrafficRewritten => "traffic_rewritten",
        EventKind::WebSocketFrameCaptured => "websocket_frame_captured",
        EventKind::AssetDiscovered => "asset_discovered",
        EventKind::AssetUpdated => "asset_updated",
        EventKind::PluginSuggested => "plugin_suggested",
        EventKind::PluginInstalled => "plugin_installed",
        EventKind::PluginExecuted => "plugin_executed",
        EventKind::ApprovalRequested => "approval_requested",
        EventKind::ApprovalResolved => "approval_resolved",
        EventKind::FindingCandidate => "finding_candidate",
        EventKind::FindingVerified => "finding_verified",
        EventKind::MentorExplanationReady => "mentor_explanation_ready",
        EventKind::AgentToolInvoked => "agent_tool_invoked",
        EventKind::AgentTurnCompleted => "agent_turn_completed",
        EventKind::SecretLeakDetected => "secret_leak_detected",
        EventKind::SecretBindingAllowed => "secret_binding_allowed",
        EventKind::SecretBindingBlocked => "secret_binding_blocked",
        EventKind::HoneytokenTriggered => "honeytoken_triggered",
        EventKind::WorkflowStarted => "workflow_started",
        EventKind::WorkflowNodeCompleted => "workflow_node_completed",
        EventKind::WorkflowPausedForApproval => "workflow_paused_for_approval",
        EventKind::WorkflowCompleted => "workflow_completed",
        EventKind::WorkflowCleanupFinished => "workflow_cleanup_finished",
        EventKind::BaselineDeltaDetected => "baseline_delta_detected",
    }
}

/// Format token counts compactly with thousands grouping or K/M suffixes.
pub fn format_tokens(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 10_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

/// Format an estimated USD amount.
pub fn format_usd(usd: f64) -> String {
    if usd <= 0.0 {
        "$0.00".to_string()
    } else if usd < 0.01 {
        format!("${usd:.4}")
    } else {
        format!("${usd:.2}")
    }
}

/// Parse a comma-separated tag list into trimmed, non-empty tag strings.
pub fn parse_lesson_tags_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .map(str::to_string)
        .collect()
}

/// The form's name for one of the gate's fields.
fn field_name(app: &App, field: &str) -> String {
    let key = match field {
        "title" => "dashboard.gate.title",
        "body" => "dashboard.gate.guidance",
        "reviewer" => "dashboard.gate.reviewer",
        "reason" | "rejection_reason" => "dashboard.gate.reason",
        "tag" | "tags" => "dashboard.gate.tags",
        other => return other.to_string(),
    };
    app.text(key)
}

/// What a [`LessonGateError`] says under the form's fields.
fn format_lesson_gate_error(app: &App, err: &LessonGateError) -> String {
    match err {
        LessonGateError::SensitiveDataDetected { field, category } => app.format(
            "dashboard.gate.sensitive",
            &[("field", &field_name(app, field)), ("category", category)],
        ),
        LessonGateError::InvalidEvidenceDigest => app.text("dashboard.gate.bad_digest"),
        LessonGateError::EmptyField { field } => app.format(
            "dashboard.gate.required",
            &[("field", &field_name(app, field))],
        ),
        other => other.to_string(),
    }
}

/// Stage a candidate lesson into [`LessonStage::Pending`] via the fail-closed lesson gate.
pub fn stage_lesson_candidate(
    app: &App,
    id: &str,
    title: &str,
    body: &str,
    tags_csv: &str,
) -> Result<StagedLesson, String> {
    let tags = parse_lesson_tags_csv(tags_csv);
    stage_candidate_lesson(id, title, body, tags).map_err(|err| format_lesson_gate_error(app, &err))
}

/// Promote a [`LessonStage::Pending`] lesson to [`LessonStage::Verified`] under operator sign-off,
/// then verify the minted BLAKE3 receipt before returning.
pub fn promote_lesson_with_operator_signoff(
    app: &App,
    lesson: &StagedLesson,
    evidence_blake3: &str,
    reviewer: &str,
) -> Result<StagedLesson, String> {
    let digest = evidence_blake3.trim();
    let verifier = PromotionVerifier::OperatorSignOff {
        reviewer: reviewer.trim().to_string(),
    };
    let promoted = promote_staged_lesson(lesson, digest, verifier)
        .map_err(|err| format_lesson_gate_error(app, &err))?;
    if !verify_promoted_lesson(&promoted) {
        return Err(app.text("dashboard.gate.bad_receipt"));
    }
    Ok(promoted)
}

/// Reject a [`LessonStage::Pending`] lesson with a bounded, secret-free rationale.
pub fn reject_lesson_with_reason(
    app: &App,
    lesson: &StagedLesson,
    reason: &str,
) -> Result<StagedLesson, String> {
    reject_staged_lesson(lesson, reason).map_err(|err| format_lesson_gate_error(app, &err))
}

/// Return `true` iff `lesson` is promoted and its cryptographic BLAKE3 receipt verifies cleanly.
pub fn is_lesson_receipt_verified(lesson: &StagedLesson) -> bool {
    verify_promoted_lesson(lesson)
}

/// Count `(pending, verified, rejected)` staged lessons for header summary badges.
pub fn staged_lesson_counts(lessons: &[StagedLesson]) -> (usize, usize, usize) {
    let mut pending = 0;
    let mut verified = 0;
    let mut rejected = 0;
    for lesson in lessons {
        match lesson.stage {
            LessonStage::Pending => pending += 1,
            LessonStage::Verified => verified += 1,
            LessonStage::Rejected => rejected += 1,
        }
    }
    (pending, verified, rejected)
}

/// Compact representation of a 64-char hex BLAKE3 digest for inline display (full digest goes in tooltip).
/// Uses Unicode-scalar slicing so corrupted/non-ASCII workspace KV values never panic during render.
pub fn short_blake3(hex: &str) -> String {
    let char_count = hex.chars().count();
    if char_count <= 18 {
        hex.to_string()
    } else {
        let prefix: String = hex.chars().take(10).collect();
        let suffix: String = hex.chars().skip(char_count - 6).collect();
        format!("{prefix}…{suffix}")
    }
}

/// Load persisted staged lessons from the workspace KV store.
pub fn load_staged_lessons_kv(store: &WorkspaceStore) -> Result<Vec<StagedLesson>, String> {
    let Some(raw) = store
        .get_kv(STAGED_LESSONS_KV_KEY)
        .map_err(|e| format!("read staged lessons KV: {e}"))?
    else {
        return Ok(Vec::new());
    };
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<StagedLesson>>(&raw)
        .map_err(|e| format!("decode staged lessons KV: {e}"))
}

/// Persist staged lessons to the workspace KV store.
pub fn save_staged_lessons_kv(
    store: &WorkspaceStore,
    lessons: &[StagedLesson],
    now_ms: i64,
) -> Result<(), String> {
    let json =
        serde_json::to_string(lessons).map_err(|e| format!("encode staged lessons KV: {e}"))?;
    store
        .set_kv(STAGED_LESSONS_KV_KEY, &json, now_ms)
        .map_err(|e| format!("write staged lessons KV: {e}"))
}

/// Weeks the remediation trend covers.
pub const TREND_WEEKS: usize = 8;

/// The findings' remediation record: opened vs closed per week, MTTR per severity and the
/// open findings past their SLA, all from stored findings and close times.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemediationMetrics {
    /// How many findings the workspace holds; 0 means there is nothing to chart.
    pub findings: usize,
    pub open: usize,
    pub overdue: usize,
    pub weeks: Vec<WeekCount>,
    /// Per [`crate::panes::findings`] severity bucket (critical first).
    pub mttr: [Option<Mttr>; 5],
    pub sla: SlaPolicy,
}

pub fn remediation_metrics(
    store: &WorkspaceStore,
    now_ms: i64,
) -> Result<RemediationMetrics, String> {
    let rows = load_issue_rows(store)?;
    let sla = store.finding_sla_policy().map_err(|e| e.to_string())?;
    Ok(remediation_from_rows(&rows, sla, now_ms))
}

pub fn remediation_from_rows(rows: &[IssueRow], sla: SlaPolicy, now_ms: i64) -> RemediationMetrics {
    RemediationMetrics {
        findings: rows.len(),
        open: rows.iter().filter(|r| r.is_open()).count(),
        overdue: rows.iter().filter(|r| r.is_overdue(&sla, now_ms)).count(),
        weeks: weekly_trend(rows, now_ms, TREND_WEEKS),
        mttr: mttr_by_severity(rows),
        sla,
    }
}
