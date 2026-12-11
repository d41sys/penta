import { useCallback, useEffect, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import { notify } from "../lib/notify";
import type {
  CommandAuditItem,
  LlmTelemetryItem,
  RsiLessonItem,
  TaskGoalItem,
  WorkspaceAnalyticsItem,
} from "../lib/types";
import { AddIcon, RefreshIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";
import {
  Button,
  Pressable,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
  TextInput,
} from "./ui";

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
    if (failures.length > 0) notify(`Partial refresh failure: ${failures.join("; ")}`, "error");
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleAddGoal = async () => {
    const title = goalTitle.trim();
    if (!title) {
      return;
    }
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
      notify(`Failed to save task goal: ${String(err)}`, "error");
    }
  };

  const handleProveGoal = async (g: TaskGoalItem) => {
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
      notify(`Failed to update goal status: ${String(err)}`, "error");
    }
  };

  const handleAddLesson = async () => {
    const title = lessonTitle.trim();
    const lesson = lessonBody.trim();
    if (!title || !lesson) {
      return;
    }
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
      notify(`Failed to save RSI lesson: ${String(err)}`, "error");
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={tab}>
          <Pressable
            className={`wb-seg-btn ${tab === "overview" ? "active" : ""}`}
            onClick={() => setTab("overview")}
          >
            Telemetry
          </Pressable>
          <Pressable
            className={`wb-seg-btn ${tab === "logs" ? "active" : ""}`}
            onClick={() => setTab("logs")}
          >
            Audit &amp; Event Logs
          </Pressable>
          <Pressable
            className={`wb-seg-btn ${tab === "goals" ? "active" : ""}`}
            onClick={() => setTab("goals")}
          >
            Goals &amp; RSI Lessons
          </Pressable>
        </SlidingSeg>
        <Button onClick={() => void refresh()}>
          <RefreshIcon size={14} />
          Refresh
        </Button>
      </div>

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
              <Table>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>Session</TableHeaderCell>
                    <TableHeaderCell>Turn</TableHeaderCell>
                    <TableHeaderCell>Provider</TableHeaderCell>
                    <TableHeaderCell>Model</TableHeaderCell>
                    <TableHeaderCell>Prompt</TableHeaderCell>
                    <TableHeaderCell>Completion</TableHeaderCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {telemetry.map((t) => (
                    <TableRow key={t.id}>
                      <TableCell className="mono">{t.session_id}</TableCell>
                      <TableCell className="mono">#{t.turn_index + 1}</TableCell>
                      <TableCell>{t.provider}</TableCell>
                      <TableCell className="mono">{t.model}</TableCell>
                      <TableCell className="mono">{t.prompt_tokens ?? 0}</TableCell>
                      <TableCell className="mono">{t.completion_tokens ?? 0}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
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
              <Table>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>Risk</TableHeaderCell>
                    <TableHeaderCell>Decision</TableHeaderCell>
                    <TableHeaderCell>Command</TableHeaderCell>
                    <TableHeaderCell>Reasons</TableHeaderCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {audits.map((a) => (
                    <TableRow key={a.id}>
                      <TableCell>
                        <RuneBadge
                          variant={
                            a.risk_score >= 75 ? "danger" : a.risk_score >= 40 ? "warn" : "ok"
                          }
                          mono
                        >
                          {a.risk_score}/100
                        </RuneBadge>
                      </TableCell>
                      <TableCell className="mono">{a.decision}</TableCell>
                      <TableCell className="mono">{a.command}</TableCell>
                      <TableCell
                        style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}
                      >
                        {a.risk_reasons.join("; ")}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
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
              <Table>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>#</TableHeaderCell>
                    <TableHeaderCell>Actor</TableHeaderCell>
                    <TableHeaderCell>Kind</TableHeaderCell>
                    <TableHeaderCell>Summary</TableHeaderCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {events.slice(0, 60).map((ev) => (
                    <TableRow key={ev.id}>
                      <TableCell className="mono">{ev.id}</TableCell>
                      <TableCell>{ev.actor}</TableCell>
                      <TableCell className="mono">{ev.kind}</TableCell>
                      <TableCell>{ev.summary}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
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
              <TextInput
                aria-label="Goal title"
                value={goalTitle}
                onChange={(e) => setGoalTitle(e.target.value)}
                placeholder="Goal (e.g., Verify multi-tenant invoice isolation)"
              />
              <TextInput
                aria-label="Operational constraint"
                value={goalConstraint}
                onChange={(e) => setGoalConstraint(e.target.value)}
                placeholder="Constraint (e.g., Read-only probes on billing endpoints)"
              />
              <Button variant="primary" onClick={() => void handleAddGoal()}>
                <AddIcon size={14} />
                Add goal
              </Button>
            </div>
            {goals.length > 0 && (
              <Table>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>Status</TableHeaderCell>
                    <TableHeaderCell>Goal</TableHeaderCell>
                    <TableHeaderCell>Constraint</TableHeaderCell>
                    <TableHeaderCell />
                  </TableRow>
                </TableHead>
                <TableBody>
                  {goals.map((g) => (
                    <TableRow key={g.id}>
                      <TableCell>
                        <RuneBadge variant={g.status === "proven" ? "ok" : "accent"} mono>
                          {g.status}
                        </RuneBadge>
                      </TableCell>
                      <TableCell style={{ fontWeight: 500 }}>{g.title}</TableCell>
                      <TableCell
                        style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}
                      >
                        {g.constraint_rule}
                      </TableCell>
                      <TableCell>
                        <Button size="sm" onClick={() => void handleProveGoal(g)}>
                          {g.status === "proven" ? "Reopen" : "Mark proven"}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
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
              <TextInput
                aria-label="RSI lesson title"
                value={lessonTitle}
                onChange={(e) => setLessonTitle(e.target.value)}
                placeholder="Lesson title"
              />
              <TextInput
                aria-label="RSI lesson guidance"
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
              <Button variant="primary" onClick={() => void handleAddLesson()}>
                <AddIcon size={14} />
                Save
              </Button>
            </div>
            {lessons.length > 0 && (
              <Table>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>Mode</TableHeaderCell>
                    <TableHeaderCell>Title</TableHeaderCell>
                    <TableHeaderCell>Lesson</TableHeaderCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {lessons.map((l) => (
                    <TableRow key={l.id}>
                      <TableCell>
                        <RuneBadge variant={l.mode === "inject" ? "accent" : "neutral"} mono>
                          {l.mode}
                        </RuneBadge>
                      </TableCell>
                      <TableCell style={{ fontWeight: 500 }}>{l.title}</TableCell>
                      <TableCell
                        style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}
                      >
                        {l.lesson}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
