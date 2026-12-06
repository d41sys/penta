import { useCallback, useEffect, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import type {
  CommandAuditItem,
  LlmTelemetryItem,
  RsiLessonItem,
  TaskGoalItem,
  WorkspaceAnalyticsItem,
} from "../lib/types";
import { AddIcon, RefreshIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

interface EventItem {
  id: number;
  timestamp_ms: number;
  actor: string;
  kind: string;
  summary: string;
}

export function DashboardPane() {
  const [tab, setTab] = useState<"overview" | "logs" | "goals">("overview");
  const [analytics, setAnalytics] = useState<WorkspaceAnalyticsItem>({
    traffic_count: 0,
    findings_total: 0,
    findings_verified: 0,
    passive_alerts_count: 0,
    coverage_count: 0,
    hypotheses_open: 0,
    llm_turns_total: 0,
    llm_prompt_tokens: 0,
    llm_completion_tokens: 0,
    command_audits_count: 0,
  });
  const [telemetry, setTelemetry] = useState<LlmTelemetryItem[]>([]);
  const [audits, setAudits] = useState<CommandAuditItem[]>([]);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [goals, setGoals] = useState<TaskGoalItem[]>([]);
  const [lessons, setLessons] = useState<RsiLessonItem[]>([]);

  const [goalTitle, setGoalTitle] = useState("");
  const [goalConstraint, setGoalConstraint] = useState("");
  const [lessonTitle, setLessonTitle] = useState("");
  const [lessonBody, setLessonBody] = useState("");
  const [lessonMode, setLessonMode] = useState<"off" | "shadow" | "inject">("inject");
  const [errorNotice, setErrorNotice] = useState<string | null>(null);
  const nextIdSeqRef = useRef(1);

  const nextLocalId = (prefix: string) => `${prefix}-${Date.now()}-${nextIdSeqRef.current++}`;

  const refresh = useCallback(async () => {
    const [anRes, telRes, audRes, evsRes, glsRes, lsnsRes] = await Promise.allSettled([
      invokeNative<WorkspaceAnalyticsItem>("get_workspace_analytics_cmd"),
      invokeNative<LlmTelemetryItem[]>("list_llm_telemetry_cmd", { limit: 50 }),
      invokeNative<CommandAuditItem[]>("list_command_audits_cmd", { limit: 80 }),
      invokeNative<EventItem[]>("list_recent_events_cmd"),
      invokeNative<TaskGoalItem[]>("list_task_goals_cmd"),
      invokeNative<RsiLessonItem[]>("list_rsi_lessons_cmd"),
    ]);
    const failures: string[] = [];
    if (anRes.status === "fulfilled") {
      if (anRes.value) {
        setAnalytics(anRes.value);
      }
    } else {
      failures.push(`analytics (${String(anRes.reason)})`);
    }
    if (telRes.status === "fulfilled") {
      if (telRes.value) {
        setTelemetry(telRes.value);
      }
    } else {
      failures.push(`telemetry (${String(telRes.reason)})`);
    }
    if (audRes.status === "fulfilled") {
      if (audRes.value) {
        setAudits(audRes.value);
      }
    } else {
      failures.push(`command audits (${String(audRes.reason)})`);
    }
    if (evsRes.status === "fulfilled") {
      if (evsRes.value) {
        setEvents(evsRes.value.slice().reverse());
      }
    } else {
      failures.push(`events (${String(evsRes.reason)})`);
    }
    if (glsRes.status === "fulfilled") {
      if (glsRes.value) {
        setGoals(glsRes.value);
      }
    } else {
      failures.push(`goals (${String(glsRes.reason)})`);
    }
    if (lsnsRes.status === "fulfilled") {
      if (lsnsRes.value) {
        setLessons(lsnsRes.value);
      }
    } else {
      failures.push(`lessons (${String(lsnsRes.reason)})`);
    }
    setErrorNotice(failures.length > 0 ? `Partial refresh failure: ${failures.join("; ")}` : null);
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleAddGoal = async () => {
    const title = goalTitle.trim();
    if (!title) {
      return;
    }
    setErrorNotice(null);
    const id = nextLocalId("goal");
    const draft: TaskGoalItem = {
      id,
      title,
      constraint_rule: goalConstraint.trim() || "Stay within allowlisted scope",
      status: "open",
      proof_traffic_id: null,
      proof_note: "",
      updated_at_ms: Date.now(),
    };
    try {
      const saved = await invokeNative<TaskGoalItem>("upsert_task_goal_cmd", {
        id: draft.id,
        title: draft.title,
        constraintRule: draft.constraint_rule,
        status: draft.status,
        proofTrafficId: null,
        proofNote: "",
      });
      setGoals((prev) => [saved ?? draft, ...prev]);
      setGoalTitle("");
      setGoalConstraint("");
    } catch (err) {
      setErrorNotice(`Failed to save task goal: ${String(err)}`);
    }
  };

  const handleProveGoal = async (g: TaskGoalItem) => {
    setErrorNotice(null);
    const next: TaskGoalItem = {
      ...g,
      status: g.status === "proven" ? "open" : "proven",
      proof_note: g.status === "proven" ? "" : "Verified against captured workspace traffic",
      updated_at_ms: Date.now(),
    };
    try {
      const saved = await invokeNative<TaskGoalItem>("upsert_task_goal_cmd", {
        id: next.id,
        title: next.title,
        constraintRule: next.constraint_rule,
        status: next.status,
        proofTrafficId: next.proof_traffic_id ?? null,
        proofNote: next.proof_note,
      });
      setGoals((prev) => prev.map((x) => (x.id === g.id ? (saved ?? next) : x)));
    } catch (err) {
      setErrorNotice(`Failed to update goal status: ${String(err)}`);
    }
  };

  const handleAddLesson = async () => {
    const title = lessonTitle.trim();
    const lesson = lessonBody.trim();
    if (!title || !lesson) {
      return;
    }
    setErrorNotice(null);
    const draft: RsiLessonItem = {
      id: nextLocalId("rsi"),
      title,
      lesson,
      category: "engagement",
      mode: lessonMode,
      evidence_count: 1,
      withdrawn: false,
      updated_at_ms: Date.now(),
    };
    try {
      const saved = await invokeNative<RsiLessonItem>("upsert_rsi_lesson_cmd", {
        id: draft.id,
        title: draft.title,
        lesson: draft.lesson,
        category: draft.category,
        mode: draft.mode,
        withdrawn: false,
      });
      setLessons((prev) => [saved ?? draft, ...prev]);
      setLessonTitle("");
      setLessonBody("");
    } catch (err) {
      setErrorNotice(`Failed to save RSI lesson: ${String(err)}`);
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={tab}>
          <button
            type="button"
            className={`wb-seg-btn ${tab === "overview" ? "active" : ""}`}
            onClick={() => setTab("overview")}
          >
            Telemetry
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${tab === "logs" ? "active" : ""}`}
            onClick={() => setTab("logs")}
          >
            Audit &amp; Event Logs
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${tab === "goals" ? "active" : ""}`}
            onClick={() => setTab("goals")}
          >
            Goals &amp; RSI Lessons
          </button>
        </SlidingSeg>
        <button type="button" className="wb-btn" onClick={() => void refresh()}>
          <RefreshIcon size={14} />
          Refresh
        </button>
      </div>

      {errorNotice && (
        <div style={{ padding: "var(--space-xs) var(--space-md) 0" }}>
          <RuneCallout
            tone="warn"
            description={errorNotice}
            onDismiss={() => setErrorNotice(null)}
          />
        </div>
      )}

      {tab === "overview" && (
        <div
          className="wb-scroll"
          style={{
            padding: "var(--space-md)",
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-md)",
          }}
        >
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))",
              gap: "var(--space-sm)",
            }}
          >
            {[
              { label: "HTTP Exchanges", value: analytics.traffic_count },
              {
                label: "Verified / Findings",
                value: `${analytics.findings_verified} / ${analytics.findings_total}`,
              },
              { label: "Passive Alerts", value: analytics.passive_alerts_count },
              { label: "Coverage Surfaces", value: analytics.coverage_count },
              { label: "Open Hypotheses", value: analytics.hypotheses_open },
              {
                label: "LLM Tokens",
                value: (analytics.llm_prompt_tokens ?? 0) + (analytics.llm_completion_tokens ?? 0),
              },
            ].map((kpi) => (
              <div key={kpi.label} className="pro-card" style={{ padding: "var(--space-sm)" }}>
                <div style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                  {kpi.label}
                </div>
                <div
                  className="mono"
                  style={{ fontSize: "var(--text-lg)", fontWeight: 700, marginTop: 4 }}
                >
                  {kpi.value}
                </div>
              </div>
            ))}
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
            <strong style={{ fontSize: "var(--text-sm)" }}>LLM Turn Telemetry</strong>
            {telemetry.length === 0 ? (
              <div
                className="pro-card"
                style={{ padding: "var(--space-sm)", color: "var(--ink-muted)" }}
              >
                No LLM turns recorded yet. Run an autonomous assessment to track provider, model,
                and token counts here.
              </div>
            ) : (
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>Session</th>
                    <th>Turn</th>
                    <th>Provider</th>
                    <th>Model</th>
                    <th>Prompt</th>
                    <th>Completion</th>
                  </tr>
                </thead>
                <tbody>
                  {telemetry.map((t) => (
                    <tr key={t.id}>
                      <td className="mono">{t.session_id}</td>
                      <td className="mono">#{t.turn_index + 1}</td>
                      <td>{t.provider}</td>
                      <td className="mono">{t.model}</td>
                      <td className="mono">{t.prompt_tokens ?? 0}</td>
                      <td className="mono">{t.completion_tokens ?? 0}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {tab === "logs" && (
        <div
          className="wb-scroll"
          style={{
            padding: "var(--space-md)",
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-md)",
          }}
        >
          <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
            <strong style={{ fontSize: "var(--text-sm)" }}>
              Risk-Scored Command Audit Log ({audits.length})
            </strong>
            {audits.length === 0 ? (
              <div
                className="pro-card"
                style={{ padding: "var(--space-sm)", color: "var(--ink-muted)" }}
              >
                Commands evaluated by the Shell AST policy and 0-100 risk scorer appear here.
              </div>
            ) : (
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>Risk</th>
                    <th>Decision</th>
                    <th>Command</th>
                    <th>Reasons</th>
                  </tr>
                </thead>
                <tbody>
                  {audits.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <RuneBadge
                          variant={
                            a.risk_score >= 75 ? "danger" : a.risk_score >= 40 ? "warn" : "ok"
                          }
                          mono
                        >
                          {a.risk_score}/100
                        </RuneBadge>
                      </td>
                      <td className="mono">{a.decision}</td>
                      <td className="mono">{a.command}</td>
                      <td style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                        {a.risk_reasons.join("; ")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
            <strong style={{ fontSize: "var(--text-sm)" }}>
              Live EventBus Stream ({events.length})
            </strong>
            {events.length === 0 ? (
              <div
                className="pro-card"
                style={{ padding: "var(--space-sm)", color: "var(--ink-muted)" }}
              >
                No workspace events emitted yet.
              </div>
            ) : (
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Actor</th>
                    <th>Kind</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {events.slice(0, 60).map((ev) => (
                    <tr key={ev.id}>
                      <td className="mono">{ev.id}</td>
                      <td>{ev.actor}</td>
                      <td className="mono">{ev.kind}</td>
                      <td>{ev.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {tab === "goals" && (
        <div
          className="wb-scroll"
          style={{
            padding: "var(--space-md)",
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-md)",
          }}
        >
          <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
            <strong style={{ fontSize: "var(--text-sm)" }}>
              Task Goals &amp; Operational Constraints ({goals.length})
            </strong>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1.5fr 1.5fr auto",
                gap: "var(--space-xs)",
              }}
            >
              <input
                aria-label="Goal title"
                className="wb-input"
                value={goalTitle}
                onChange={(e) => setGoalTitle(e.target.value)}
                placeholder="Goal (e.g., Verify multi-tenant invoice isolation)"
              />
              <input
                aria-label="Operational constraint"
                className="wb-input"
                value={goalConstraint}
                onChange={(e) => setGoalConstraint(e.target.value)}
                placeholder="Constraint (e.g., Read-only probes on billing endpoints)"
              />
              <button
                type="button"
                className="wb-btn wb-btn-primary"
                onClick={() => void handleAddGoal()}
              >
                <AddIcon size={14} />
                Add goal
              </button>
            </div>
            {goals.length > 0 && (
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>Status</th>
                    <th>Goal</th>
                    <th>Constraint</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {goals.map((g) => (
                    <tr key={g.id}>
                      <td>
                        <RuneBadge variant={g.status === "proven" ? "ok" : "accent"} mono>
                          {g.status}
                        </RuneBadge>
                      </td>
                      <td style={{ fontWeight: 500 }}>{g.title}</td>
                      <td style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                        {g.constraint_rule}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="wb-btn wb-btn-xs"
                          onClick={() => void handleProveGoal(g)}
                        >
                          {g.status === "proven" ? "Reopen" : "Mark proven"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
            <strong style={{ fontSize: "var(--text-sm)" }}>
              RSI Engagement Lessons ({lessons.length})
            </strong>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 1.6fr 120px auto",
                gap: "var(--space-xs)",
              }}
            >
              <input
                aria-label="RSI lesson title"
                className="wb-input"
                value={lessonTitle}
                onChange={(e) => setLessonTitle(e.target.value)}
                placeholder="Lesson title"
              />
              <input
                aria-label="RSI lesson guidance"
                className="wb-input"
                value={lessonBody}
                onChange={(e) => setLessonBody(e.target.value)}
                placeholder="Reusable lesson injected into autonomous prompts"
              />
              <ProSelect
                ariaLabel="RSI lesson mode"
                value={lessonMode}
                options={[
                  { value: "inject", label: "Inject" },
                  { value: "shadow", label: "Shadow" },
                  { value: "off", label: "Off" },
                ]}
                onChange={(v) => setLessonMode(v as "off" | "shadow" | "inject")}
              />
              <button
                type="button"
                className="wb-btn wb-btn-primary"
                onClick={() => void handleAddLesson()}
              >
                <AddIcon size={14} />
                Save
              </button>
            </div>
            {lessons.length > 0 && (
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>Mode</th>
                    <th>Title</th>
                    <th>Lesson</th>
                  </tr>
                </thead>
                <tbody>
                  {lessons.map((l) => (
                    <tr key={l.id}>
                      <td>
                        <RuneBadge variant={l.mode === "inject" ? "accent" : "neutral"} mono>
                          {l.mode}
                        </RuneBadge>
                      </td>
                      <td style={{ fontWeight: 500 }}>{l.title}</td>
                      <td style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                        {l.lesson}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
