import { useEffect, useRef, useState } from "react";
import type { LoaderStyle, UiLocale } from "../lib/appearance";
import { t } from "../lib/i18n";
import { invokeNative, listenNative } from "../lib/ipc";
import { MarkdownView } from "../lib/markdown";
import { createRafBatcher, DEFAULT_RAF_BATCH_CAPACITY } from "../lib/rafBatch";
import type {
  AcpProvider,
  AgentToolTrace,
  ApprovalRecord,
  LlmConfig,
  MentorCardItem,
  OperatingMode,
} from "../lib/types";
import { useDirectionalSlide } from "../lib/useFlipSlide";
import { CodeViewer } from "./CodeViewer";
import {
  AddIcon,
  AltArrowDownIcon,
  ArrowUpIcon,
  BoltIcon,
  BotIcon,
  CheckIcon,
  CloseIcon,
  CopyIcon,
  InfoCircleIcon,
  ShieldWarningIcon,
} from "./PentaIcons";
import { PentaSpinner } from "./PentaSpinner";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SideQuestionDrawer } from "./SideQuestionDrawer";
import { SlidingChips } from "./SlidingChips";
import { SlidingSeg } from "./SlidingSeg";

export interface AgentStreamEvent {
  run_id?: string;
  kind: "token" | "tool_start" | "tool_end" | "done" | "error";
  delta?: string;
  tool_name?: string;
  summary?: string;
  error?: string;
  provider?: string;
}

export interface AgentStreamToolChip {
  id: string;
  toolName: string;
  status: "running" | "completed";
  summary?: string;
}

export interface AgentStreamState {
  active: boolean;
  runId: string | null;
  provider: string | null;
  draftText: string;
  tools: AgentStreamToolChip[];
  error: string | null;
}

export type AgentStreamSubscriber = (
  handler: (event: AgentStreamEvent) => void,
) => Promise<() => void>;

export const MAX_STREAM_DRAFT_CHARS = 128_000;
export const MAX_STREAM_TOOLS = 64;
export const MAX_AGENT_STREAM_BATCH_QUEUE = DEFAULT_RAF_BATCH_CAPACITY;

export const INITIAL_AGENT_STREAM_STATE: AgentStreamState = {
  active: false,
  runId: null,
  provider: null,
  draftText: "",
  tools: [],
  error: null,
};

export function defaultSubscribeAgentStream(
  handler: (event: AgentStreamEvent) => void,
): Promise<() => void> {
  return listenNative<AgentStreamEvent>("penta://agent-stream", handler);
}

function readStringField(obj: object, key: string): string | undefined {
  if (!Object.hasOwn(obj, key)) {
    return undefined;
  }
  const value: unknown = Reflect.get(obj, key);
  return typeof value === "string" ? value : undefined;
}

function appendBoundedDraft(base: string, delta: string): string {
  const combined = `${base}${delta}`;
  if (combined.length <= MAX_STREAM_DRAFT_CHARS) {
    return combined;
  }
  return combined.slice(combined.length - MAX_STREAM_DRAFT_CHARS);
}

function appendBoundedTool(
  tools: readonly AgentStreamToolChip[],
  nextChip: AgentStreamToolChip,
): AgentStreamToolChip[] {
  const next = [...tools, nextChip];
  if (next.length <= MAX_STREAM_TOOLS) {
    return next;
  }
  return next.slice(next.length - MAX_STREAM_TOOLS);
}

export function reduceAgentStreamEvent(state: AgentStreamState, event: unknown): AgentStreamState {
  if (!event || typeof event !== "object" || Array.isArray(event)) {
    return state;
  }

  const kind = readStringField(event, "kind");
  if (
    kind !== "token" &&
    kind !== "tool_start" &&
    kind !== "tool_end" &&
    kind !== "done" &&
    kind !== "error"
  ) {
    return state;
  }

  const runId = readStringField(event, "run_id");
  const delta = readStringField(event, "delta");
  const toolNameRaw = readStringField(event, "tool_name");
  const summary = readStringField(event, "summary");
  const errorMsg = readStringField(event, "error");
  const provider = readStringField(event, "provider");

  if (
    (kind === "done" || kind === "error") &&
    state.active &&
    state.runId &&
    runId &&
    runId !== state.runId
  ) {
    return state;
  }

  const isNewRun = Boolean(runId && state.runId && runId !== state.runId);
  const baseDraft = isNewRun ? "" : state.draftText;
  const baseTools = isNewRun ? [] : state.tools;
  const nextRunId = runId ?? state.runId;
  const nextProvider = provider ?? (isNewRun ? null : state.provider);

  switch (kind) {
    case "token":
      return {
        active: true,
        runId: nextRunId,
        provider: nextProvider,
        draftText: appendBoundedDraft(baseDraft, delta ?? ""),
        tools: baseTools,
        error: null,
      };
    case "tool_start": {
      const toolName = toolNameRaw?.trim() || "tool";
      const nextChip: AgentStreamToolChip = {
        id: `${nextRunId ?? "run"}-${toolName}-${baseTools.length + 1}`,
        toolName,
        status: "running",
        summary,
      };
      return {
        active: true,
        runId: nextRunId,
        provider: nextProvider,
        draftText: baseDraft,
        tools: appendBoundedTool(baseTools, nextChip),
        error: null,
      };
    }
    case "tool_end": {
      const toolName = toolNameRaw?.trim() || "tool";
      let updatedIndex = -1;
      for (let i = baseTools.length - 1; i >= 0; i--) {
        const chip = baseTools[i];
        if (chip && chip.toolName === toolName && chip.status === "running") {
          updatedIndex = i;
          break;
        }
      }
      const nextTools: AgentStreamToolChip[] =
        updatedIndex >= 0
          ? baseTools.map((chip, idx) =>
              idx === updatedIndex
                ? {
                    ...chip,
                    status: "completed",
                    summary: summary ?? chip.summary,
                  }
                : chip,
            )
          : appendBoundedTool(baseTools, {
              id: `${nextRunId ?? "run"}-${toolName}-${baseTools.length + 1}`,
              toolName,
              status: "completed",
              summary,
            });
      return {
        active: true,
        runId: nextRunId,
        provider: nextProvider,
        draftText: baseDraft,
        tools: nextTools,
        error: null,
      };
    }
    case "done":
      return INITIAL_AGENT_STREAM_STATE;
    case "error":
      return {
        active: false,
        runId: nextRunId,
        provider: nextProvider,
        draftText: "",
        tools: [],
        error: errorMsg?.trim() || "Agent stream failed.",
      };
    default: {
      const _exhaustive: never = kind;
      void _exhaustive;
      return state;
    }
  }
}

export function reduceAgentStreamBatch(
  state: AgentStreamState,
  events: readonly unknown[],
): AgentStreamState {
  if (events.length === 0) {
    return state;
  }

  let current = state;
  let pendingTokenChunks: string[] | null = null;
  let pendingRunId: string | null = null;
  let pendingProvider: string | null = null;
  let pendingBaseDraft = "";
  let pendingBaseTools: AgentStreamToolChip[] = [];

  const flushPendingTokens = (): void => {
    if (!pendingTokenChunks) {
      return;
    }
    const mergedDelta =
      pendingTokenChunks.length === 1 ? (pendingTokenChunks[0] ?? "") : pendingTokenChunks.join("");
    current = {
      active: true,
      runId: pendingRunId,
      provider: pendingProvider,
      draftText: appendBoundedDraft(pendingBaseDraft, mergedDelta),
      tools: pendingBaseTools,
      error: null,
    };
    pendingTokenChunks = null;
  };

  for (let i = 0; i < events.length; i += 1) {
    const event = events[i];
    if (
      event &&
      typeof event === "object" &&
      !Array.isArray(event) &&
      readStringField(event, "kind") === "token"
    ) {
      const runId = readStringField(event, "run_id");
      const delta = readStringField(event, "delta") ?? "";
      const provider = readStringField(event, "provider");

      if (!pendingTokenChunks) {
        const isNewRun = Boolean(runId && current.runId && runId !== current.runId);
        pendingBaseDraft = isNewRun ? "" : current.draftText;
        pendingBaseTools = isNewRun ? [] : current.tools;
        pendingRunId = runId ?? current.runId;
        pendingProvider = provider ?? (isNewRun ? null : current.provider);
        pendingTokenChunks = [delta];
        continue;
      }

      const isNewRun = Boolean(runId && pendingRunId && runId !== pendingRunId);
      if (isNewRun) {
        flushPendingTokens();
        pendingBaseDraft = "";
        pendingBaseTools = [];
        pendingRunId = runId ?? null;
        pendingProvider = provider ?? null;
        pendingTokenChunks = [delta];
      } else {
        pendingRunId = runId ?? pendingRunId;
        if (provider !== undefined) {
          pendingProvider = provider;
        }
        pendingTokenChunks.push(delta);
      }
      continue;
    }

    flushPendingTokens();
    current = reduceAgentStreamEvent(current, event);
  }

  flushPendingTokens();
  return current;
}

export function attachAgentStreamSubscription(
  subscribe: AgentStreamSubscriber,
  onEvent: (event: AgentStreamEvent) => void,
): () => void {
  let disposed = false;
  let unlisten: (() => void) | null = null;

  const safeHandler = (event: AgentStreamEvent) => {
    if (!disposed) {
      onEvent(event);
    }
  };

  try {
    void Promise.resolve(subscribe(safeHandler))
      .then((fn) => {
        if (typeof fn !== "function") {
          return;
        }
        if (disposed) {
          try {
            fn();
          } catch {
            // ignore cleanup errors after unmount
          }
          return;
        }
        unlisten = fn;
      })
      .catch((err: unknown) => {
        if (!disposed) {
          onEvent({
            kind: "error",
            error: err instanceof Error ? err.message : String(err),
          });
        }
      });
  } catch (err: unknown) {
    if (!disposed) {
      onEvent({
        kind: "error",
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return () => {
    disposed = true;
    if (unlisten) {
      const fn = unlisten;
      unlisten = null;
      try {
        fn();
      } catch {
        // ignore cleanup errors during unmount
      }
    }
  };
}

interface Props {
  mode: OperatingMode;
  acpProvider: AcpProvider;
  llmConfig: LlmConfig;
  spinnerStyle: LoaderStyle;
  cards: MentorCardItem[];
  approvalRecords: ApprovalRecord[];
  toolTraces: AgentToolTrace[];
  onChangeMode: (m: OperatingMode) => void;
  onChangeAcpProvider: (p: AcpProvider) => void;
  onSendToTerminal: (cmd: string) => void;
  onClearApprovals: () => void;
  onRefreshWorkspace: () => void;
  locale?: UiLocale;
  subscribeAgentStream?: AgentStreamSubscriber;
  initialStreamState?: AgentStreamState;
}

interface AgentLogEntry {
  id: number;
  role: "user" | "agent" | "system";
  text: string;
  timestamp: number;
  tools?: AgentToolTrace[];
}

type AgentSubTab = "mentor" | "autonomous" | "acp_agent" | "approvals";
type ApprovalFilter = "all" | "approved" | "denied";

const STARTER_PROMPTS: Record<
  "autonomous" | "acp_agent",
  Array<{ label: string; prompt: string }>
> = {
  autonomous: [
    {
      label: "Map attack surface",
      prompt:
        "Probe the in-scope target, fingerprint endpoints and tech stack, and summarize likely entry points.",
    },
    {
      label: "Check IDOR across roles",
      prompt:
        "Compare responses across configured Vault roles to test for broken object-level authorization (IDOR).",
    },
    {
      label: "Audit auth & headers",
      prompt:
        "Inspect captured HTTP traffic for missing security headers, weak cookies, or JWT validation flaws.",
    },
  ],
  acp_agent: [
    {
      label: "Run scoped recon plan",
      prompt:
        "Draft and execute a passive reconnaissance plan against the allowed scope and log verified observations.",
    },
    {
      label: "Verify latest finding",
      prompt:
        "Reproduce the highest-severity candidate finding with a minimal curl PoC and confirm impact.",
    },
    {
      label: "Summarize engagement",
      prompt:
        "Synthesize captured traffic, graph assets, and verified findings into a concise triage brief.",
    },
  ],
};

const ACP_LABELS: Record<AcpProvider, string> = {
  claude_code: "Claude Code",
  codex: "Codex",
  github_copilot: "GitHub Copilot",
};

function formatClock(ts: number): string {
  try {
    return new Date(ts).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return "";
  }
}

export function MentorPane({
  mode,
  acpProvider,
  llmConfig,
  spinnerStyle,
  cards,
  approvalRecords,
  toolTraces,
  onChangeMode,
  onChangeAcpProvider,
  onSendToTerminal,
  onClearApprovals,
  onRefreshWorkspace,
  locale = "en",
  subscribeAgentStream = defaultSubscribeAgentStream,
  initialStreamState = INITIAL_AGENT_STREAM_STATE,
}: Props) {
  const [subTab, setSubTab] = useState<AgentSubTab>(
    mode === "autonomous" ? "autonomous" : mode === "acp_agent" ? "acp_agent" : "mentor",
  );
  const [approvalFilter, setApprovalFilter] = useState<ApprovalFilter>("all");
  const [objective, setObjective] = useState("");
  const [busy, setBusy] = useState(false);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [logs, setLogs] = useState<AgentLogEntry[]>([]);
  const [streamState, setStreamState] = useState<AgentStreamState>(initialStreamState);
  const [expandedTools, setExpandedTools] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState<number | null>(null);
  const [btwOpen, setBtwOpen] = useState(false);
  const subBodyRef = useRef<HTMLDivElement | null>(null);
  const threadScrollRef = useRef<HTMLDivElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const toolTracesRef = useRef<AgentToolTrace[]>(toolTraces);
  const copyTimerRef = useRef<number | null>(null);
  const nextLogIdRef = useRef(1);

  useEffect(() => {
    toolTracesRef.current = toolTraces;
  }, [toolTraces]);

  useEffect(() => {
    const batcher = createRafBatcher<AgentStreamEvent>({
      maxQueueSize: MAX_AGENT_STREAM_BATCH_QUEUE,
      onFlush: (batch) => {
        setStreamState((prev) => reduceAgentStreamBatch(prev, batch));
      },
    });
    const unsubscribe = attachAgentStreamSubscription(subscribeAgentStream, (event) => {
      batcher.push(event);
    });
    return () => {
      unsubscribe();
      batcher.dispose();
    };
  }, [subscribeAgentStream]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const activeTab: AgentSubTab =
    subTab === "approvals"
      ? "approvals"
      : mode === "autonomous"
        ? "autonomous"
        : mode === "acp_agent"
          ? "acp_agent"
          : "mentor";

  useDirectionalSlide(
    subBodyRef,
    activeTab,
    ["mentor", "autonomous", "acp_agent", "approvals"],
    32,
    250,
  );

  // Elapsed timer while agent is reasoning
  useEffect(() => {
    if (!busy) {
      setElapsedSec(0);
      return;
    }
    const started = Date.now();
    const timer = window.setInterval(() => {
      setElapsedSec(Math.floor((Date.now() - started) / 1000));
    }, 500);
    return () => window.clearInterval(timer);
  }, [busy]);

  const streamDraftLength = streamState.draftText.length;
  const streamToolCount = streamState.tools.length;
  const hasLiveStream = streamState.active || streamDraftLength > 0 || streamToolCount > 0;

  // Auto-scroll conversation thread when new messages or live stream deltas arrive
  useEffect(() => {
    const el = threadScrollRef.current;
    if (el && (logs.length > 0 || busy || streamDraftLength > 0 || streamToolCount > 0)) {
      el.scrollTop = el.scrollHeight;
    }
  }, [logs.length, busy, streamDraftLength, streamToolCount]);

  // Auto-resize multi-line composer textarea cleanly up to 160px
  // biome-ignore lint/correctness/useExhaustiveDependencies: resize textarea whenever objective text updates
  useEffect(() => {
    const el = textareaRef.current;
    if (!el) {
      return;
    }
    el.style.height = "auto";
    el.style.height = `${Math.min(160, Math.max(44, el.scrollHeight))}px`;
  }, [objective]);

  const handleSelectTab = (next: AgentSubTab) => {
    setSubTab(next);
    if (next === "mentor") {
      onChangeMode("guided_learn");
    } else if (next === "autonomous") {
      onChangeMode("autonomous");
    } else if (next === "acp_agent") {
      onChangeMode("acp_agent");
    }
  };

  const handleRunAgent = async (overridePrompt?: string) => {
    const prompt = (overridePrompt ?? objective).trim();
    if (!prompt || busy) {
      return;
    }
    const startTs = Date.now();
    const userMsgId = nextLogIdRef.current++;
    setBusy(true);
    setObjective("");
    setLogs((prev) => [...prev, { id: userMsgId, role: "user", text: prompt, timestamp: startTs }]);
    try {
      const res = await invokeNative<{
        turns_executed: number;
        tool_calls_executed: number;
        final_answer: string;
        verified_findings: unknown[];
      }>("run_autonomous_agent", {
        objective: prompt,
        provider: llmConfig.provider,
        baseUrl: llmConfig.baseUrl,
        model: llmConfig.model,
        apiKey: llmConfig.apiKey || null,
      });
      const relatedTools = toolTracesRef.current.filter((t) => t.timestamp >= startTs);
      const doneTs = Date.now();
      const replyId = nextLogIdRef.current++;
      if (res) {
        setLogs((prev) => [
          ...prev,
          {
            id: replyId,
            role: "agent",
            timestamp: doneTs,
            text: `Completed ${res.turns_executed} turns, ${res.tool_calls_executed} tool calls, ${res.verified_findings.length} verified findings\n\n${res.final_answer}`,
            tools: relatedTools,
          },
        ]);
        onRefreshWorkspace();
      } else {
        setLogs((prev) => [
          ...prev,
          {
            id: replyId,
            role: "system",
            timestamp: doneTs,
            text: `Autonomous tool loop runs inside Penta.app (${llmConfig.provider} / ${llmConfig.model}).`,
          },
        ]);
      }
    } catch (err) {
      const errTs = Date.now();
      const errId = nextLogIdRef.current++;
      setLogs((prev) => [
        ...prev,
        {
          id: errId,
          role: "system",
          timestamp: errTs,
          text: `Agent error: ${String(err)}`,
        },
      ]);
    } finally {
      setBusy(false);
    }
  };

  const handleCopyMessage = (entry: AgentLogEntry) => {
    if (typeof navigator === "undefined" || !navigator.clipboard) {
      return;
    }
    void navigator.clipboard
      .writeText(entry.text)
      .then(() => {
        setCopiedId(entry.id);
        if (copyTimerRef.current !== null) {
          window.clearTimeout(copyTimerRef.current);
        }
        copyTimerRef.current = window.setTimeout(() => {
          setCopiedId((prev) => (prev === entry.id ? null : prev));
          copyTimerRef.current = null;
        }, 1500);
      })
      .catch(() => {
        setCopiedId((prev) => (prev === entry.id ? null : prev));
      });
  };

  const filteredApprovals = approvalRecords.filter((rec) =>
    approvalFilter === "all" ? true : rec.decision === approvalFilter,
  );

  const isChatTab = activeTab === "autonomous" || activeTab === "acp_agent";
  const isChatEmpty = logs.length === 0 && !busy && !hasLiveStream && !streamState.error;
  const agentDisplayName = activeTab === "acp_agent" ? ACP_LABELS[acpProvider] : "Penta Agent";
  const starterChips =
    activeTab === "acp_agent" ? STARTER_PROMPTS.acp_agent : STARTER_PROMPTS.autonomous;

  const liveStreamSection =
    hasLiveStream || streamState.error ? (
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: "var(--space-xs)",
        }}
      >
        {hasLiveStream && (
          <section
            className="codex-turn codex-turn-agent"
            role="status"
            aria-live="polite"
            aria-label={t(locale, "mentor.stream.streaming")}
            data-agent-stream="active"
            style={{
              padding: "var(--space-sm)",
              borderRadius: "var(--radius-sm)",
              border: "1px solid var(--border-subtle)",
              background: "var(--layer-02)",
            }}
          >
            <div className="codex-agent-head">
              <span className="codex-agent-id">
                <PentaSpinner
                  variant={
                    spinnerStyle === "neural" || spinnerStyle === "matrix" ? spinnerStyle : "neural"
                  }
                  size={14}
                  label={t(locale, "mentor.stream.streaming")}
                />
                <span>{t(locale, "mentor.stream.live")}</span>
                {streamState.provider && (
                  <RuneBadge variant="accent" mono>
                    {streamState.provider}
                  </RuneBadge>
                )}
              </span>
            </div>

            {streamState.tools.length > 0 && (
              <div
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  gap: "var(--space-2xs)",
                  marginTop: "var(--space-2xs)",
                }}
              >
                {streamState.tools.map((tool) => (
                  <span key={tool.id} data-tool-chip={tool.toolName} data-tool-status={tool.status}>
                    <RuneBadge variant={tool.status === "completed" ? "ok" : "info"} mono>
                      {tool.status === "completed" ? (
                        <CheckIcon size={11} aria-hidden="true" />
                      ) : (
                        <BoltIcon size={11} aria-hidden="true" />
                      )}{" "}
                      {tool.toolName} ·{" "}
                      {tool.status === "completed"
                        ? t(locale, "mentor.stream.toolCompleted")
                        : t(locale, "mentor.stream.toolRunning")}
                      {tool.summary ? ` — ${tool.summary}` : ""}
                    </RuneBadge>
                  </span>
                ))}
              </div>
            )}

            {streamState.draftText.length > 0 && (
              <div
                className="codex-agent-body"
                data-stream-draft="true"
                style={{
                  whiteSpace: "pre-wrap",
                  marginTop: "var(--space-xs)",
                  color: "var(--ink-primary)",
                }}
              >
                {streamState.draftText}
              </div>
            )}
          </section>
        )}

        {streamState.error && (
          <div className="rune-callout danger" role="alert" data-agent-stream="error">
            <span className="rune-callout-rule" aria-hidden="true" />
            <div className="rune-callout-body">
              <div className="rune-callout-head">
                <div className="rune-callout-title-row">
                  <ShieldWarningIcon size={15} className="rune-callout-icon" aria-hidden="true" />
                  <span className="rune-callout-title">
                    {t(locale, "mentor.stream.errorTitle")}
                  </span>
                  {streamState.provider && (
                    <RuneBadge variant="danger" mono>
                      {streamState.provider}
                    </RuneBadge>
                  )}
                </div>
                <button
                  type="button"
                  className="wb-term-icon-btn"
                  aria-label={t(locale, "mentor.stream.dismissError")}
                  onClick={() => setStreamState((prev) => ({ ...prev, error: null }))}
                >
                  <CloseIcon size={13} />
                </button>
              </div>
              <div className="rune-callout-desc">{streamState.error}</div>
            </div>
          </div>
        )}
      </div>
    ) : null;

  const composerCard = (
    <div className="codex-composer">
      <textarea
        ref={textareaRef}
        rows={2}
        aria-label="Autonomous agent objective"
        className="codex-textarea"
        value={objective}
        onChange={(e) => setObjective(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && !e.shiftKey && !busy) {
            e.preventDefault();
            void handleRunAgent();
          }
        }}
        placeholder={
          activeTab === "acp_agent"
            ? `Ask ${ACP_LABELS[acpProvider]} to run scoped checks…`
            : "Ask Penta to probe endpoints, inspect traffic, or verify a finding…"
        }
      />
      <div className="codex-composer-bar">
        <div className="codex-composer-meta">
          {activeTab === "acp_agent" ? (
            <ProSelect
              ariaLabel="ACP Provider"
              value={acpProvider}
              options={[
                { value: "claude_code", label: "Claude Code" },
                { value: "codex", label: "Codex" },
                { value: "github_copilot", label: "GitHub Copilot" },
              ]}
              onChange={onChangeAcpProvider}
            />
          ) : (
            <RuneBadge variant="subtle" mono>
              {llmConfig.provider} / {llmConfig.model}
            </RuneBadge>
          )}
          <span className="codex-scope-hint">Scope-gated</span>
        </div>

        <div className="codex-composer-actions">
          <span className="codex-key-hint">Shift+↵ newline</span>
          <button
            type="button"
            aria-label={busy ? "Agent running" : "Send message"}
            title="Send (Enter)"
            className={`codex-send-btn ${busy ? "busy" : ""}`}
            aria-busy={busy}
            disabled={busy || !objective.trim()}
            onClick={() => void handleRunAgent()}
          >
            {busy ? (
              <PentaSpinner variant={spinnerStyle} size={14} label="Running agent" />
            ) : (
              <ArrowUpIcon size={15} />
            )}
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={activeTab}>
          <button
            type="button"
            className={`wb-seg-btn ${activeTab === "mentor" ? "active" : ""}`}
            onClick={() => handleSelectTab("mentor")}
          >
            Mentor
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${activeTab === "autonomous" ? "active" : ""}`}
            onClick={() => handleSelectTab("autonomous")}
          >
            Autonomous
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${activeTab === "acp_agent" ? "active" : ""}`}
            onClick={() => handleSelectTab("acp_agent")}
          >
            ACP Bridge
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${activeTab === "approvals" ? "active" : ""}`}
            onClick={() => handleSelectTab("approvals")}
          >
            Approvals{approvalRecords.length > 0 ? ` (${approvalRecords.length})` : ""}
          </button>
        </SlidingSeg>

        {isChatTab ? (
          <div className="wb-toolbar-group">
            <button
              type="button"
              className={`wb-btn wb-btn-xs ${btwOpen ? "wb-btn-primary" : "wb-btn-ghost"}`}
              title="Open read-only context-isolated /btw side question drawer"
              onClick={() => setBtwOpen((v) => !v)}
            >
              <InfoCircleIcon size={13} />
              /btw
            </button>
            {logs.length > 0 && (
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-ghost"
                disabled={busy}
                onClick={() => setLogs([])}
              >
                <AddIcon size={13} />
                New thread
              </button>
            )}
            <RuneBadge variant="subtle" mono>
              {activeTab === "acp_agent" ? ACP_LABELS[acpProvider] : llmConfig.model}
            </RuneBadge>
          </div>
        ) : activeTab === "approvals" ? (
          <div className="wb-toolbar-group">
            <SlidingChips activeKey={approvalFilter}>
              {(["all", "approved", "denied"] as const).map((chip) => (
                <button
                  key={chip}
                  type="button"
                  className={`pro-chip ${approvalFilter === chip ? "active" : ""}`}
                  onClick={() => setApprovalFilter(chip)}
                >
                  {chip === "all" ? "All" : chip === "approved" ? "Approved" : "Denied"}
                </button>
              ))}
            </SlidingChips>
            {approvalRecords.length > 0 && (
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-ghost"
                onClick={onClearApprovals}
              >
                Clear
              </button>
            )}
          </div>
        ) : (
          <RuneBadge variant="subtle" mono>
            {llmConfig.provider} / {llmConfig.model}
          </RuneBadge>
        )}
      </div>

      <div ref={subBodyRef} className="wb-pane" style={{ flex: 1 }}>
        {!isChatTab && liveStreamSection && (
          <div style={{ padding: "var(--space-sm) var(--space-lg) 0" }}>{liveStreamSection}</div>
        )}

        {activeTab === "mentor" &&
          (cards.length === 0 ? (
            <div className="wb-empty">
              <strong>No mentor context yet</strong>
              <span>
                Capture HTTP traffic or run an assessment to get OWASP ASVS explanations and live
                terminal commands here.
              </span>
            </div>
          ) : (
            <div className="wb-scroll" style={{ padding: "var(--space-md) var(--space-lg)" }}>
              <div
                style={{
                  maxWidth: 740,
                  margin: "0 auto",
                  display: "flex",
                  flexDirection: "column",
                  gap: "var(--space-sm)",
                }}
              >
                {cards.map((card) => (
                  <RuneCallout key={card.conceptKey} tone="info" title={card.title}>
                    <div
                      style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}
                    >
                      <div>
                        <RuneBadge variant="accent" mono>
                          {card.asvsRef}
                        </RuneBadge>
                      </div>
                      <p style={{ color: "var(--ink-secondary)", lineHeight: 1.55 }}>
                        <strong style={{ color: "var(--ink-primary)", fontWeight: 500 }}>
                          What:
                        </strong>{" "}
                        {renderInlineCode(card.what)}
                      </p>
                      <p style={{ color: "var(--ink-secondary)", lineHeight: 1.55 }}>
                        <strong style={{ color: "var(--ink-primary)", fontWeight: 500 }}>
                          Why now:
                        </strong>{" "}
                        {renderInlineCode(card.whyNow)}
                      </p>
                      {card.tryInTerminal && (
                        <CodeViewer
                          code={card.tryInTerminal}
                          language="bash"
                          label="Try in terminal"
                          onPasteToTerminal={onSendToTerminal}
                        />
                      )}
                    </div>
                  </RuneCallout>
                ))}
              </div>
            </div>
          ))}

        {isChatTab && (
          <div className="codex-chat-workspace">
            <div className="codex-chat-shell">
              {isChatEmpty ? (
                <div className="codex-hero-wrap">
                  <div className="codex-hero">
                    <div className="codex-hero-head">
                      <span className="codex-hero-badge" aria-hidden="true">
                        <BotIcon size={18} />
                      </span>
                      <h2 className="codex-hero-title">
                        {activeTab === "acp_agent"
                          ? `${ACP_LABELS[acpProvider]} bridge`
                          : "What should we test?"}
                      </h2>
                      <p className="codex-hero-sub">
                        {activeTab === "acp_agent"
                          ? "Delegate scoped tasks to your local ACP adapter with redaction and approval gates."
                          : "Run scoped checks, inspect HTTP flows, and verify proof-of-concept findings inside your allowlist."}
                      </p>
                    </div>

                    {composerCard}

                    <div className="codex-starters">
                      {starterChips.map((item) => (
                        <button
                          key={item.label}
                          type="button"
                          className="codex-starter-btn"
                          onClick={() => {
                            setObjective(item.prompt);
                            textareaRef.current?.focus();
                          }}
                        >
                          <BoltIcon size={13} className="tern-pane-icon" />
                          <span>{item.label}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              ) : (
                <>
                  <div ref={threadScrollRef} className="wb-scroll codex-thread-scroll">
                    <div className="codex-thread-inner">
                      {logs.map((entry) => {
                        if (entry.role === "user") {
                          return (
                            <div key={entry.id} className="codex-turn codex-turn-user">
                              <div className="codex-user-bubble">{entry.text}</div>
                            </div>
                          );
                        }
                        if (entry.role === "system") {
                          return (
                            <div key={entry.id} className="codex-turn codex-turn-system">
                              <span>{entry.text}</span>
                            </div>
                          );
                        }
                        return (
                          <article key={entry.id} className="codex-turn codex-turn-agent">
                            <div className="codex-agent-head">
                              <span className="codex-agent-id">
                                <BotIcon size={14} className="tern-pane-icon" />
                                <span>{agentDisplayName}</span>
                                <span className="codex-turn-time">
                                  {formatClock(entry.timestamp)}
                                </span>
                              </span>
                              <button
                                type="button"
                                className="wb-term-icon-btn"
                                aria-label="Copy response"
                                title="Copy response"
                                onClick={() => handleCopyMessage(entry)}
                              >
                                {copiedId === entry.id ? (
                                  <CheckIcon size={13} />
                                ) : (
                                  <CopyIcon size={13} />
                                )}
                              </button>
                            </div>

                            {entry.tools && entry.tools.length > 0 && (
                              <div className="codex-tool-stack">
                                {entry.tools.map((trace) => {
                                  const open = Boolean(expandedTools[trace.id]);
                                  return (
                                    <div key={trace.id} className="pro-tool-card">
                                      <button
                                        type="button"
                                        className="pro-tool-head"
                                        onClick={() =>
                                          setExpandedTools((prev) => ({
                                            ...prev,
                                            [trace.id]: !open,
                                          }))
                                        }
                                      >
                                        <span className="wb-toolbar-group">
                                          <BoltIcon size={13} className="tern-pane-icon" />
                                          <span className="mono">{trace.kind}</span>
                                          <span style={{ color: "var(--ink-secondary)" }}>
                                            {trace.summary}
                                          </span>
                                        </span>
                                        <AltArrowDownIcon size={12} />
                                      </button>
                                      {open && trace.detail && (
                                        <div className="pro-tool-body">{trace.detail}</div>
                                      )}
                                    </div>
                                  );
                                })}
                              </div>
                            )}

                            <div className="codex-agent-body">
                              <MarkdownView markdown={entry.text} onPasteCode={onSendToTerminal} />
                            </div>
                          </article>
                        );
                      })}

                      {liveStreamSection}

                      {busy && (
                        <div className="codex-turn codex-turn-thinking">
                          <PentaSpinner
                            variant={
                              spinnerStyle === "neural" || spinnerStyle === "matrix"
                                ? spinnerStyle
                                : "neural"
                            }
                            size={16}
                            label="Agent reasoning"
                          />
                          <span className="codex-thinking-label">
                            Thinking{elapsedSec > 0 ? ` · ${elapsedSec}s` : ""}
                          </span>
                          <span className="codex-thinking-sub">Planning scoped tool calls…</span>
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="codex-composer-dock">{composerCard}</div>
                </>
              )}
            </div>
            <SideQuestionDrawer
              open={btwOpen}
              llmConfig={llmConfig}
              spinnerStyle={spinnerStyle}
              onClose={() => setBtwOpen(false)}
              onSendToTerminal={onSendToTerminal}
            />
          </div>
        )}

        {activeTab === "approvals" &&
          (filteredApprovals.length === 0 ? (
            <div className="wb-empty">
              <strong>No approval records yet</strong>
              <span>
                Allowed and denied intrusive commands or plugin installs are logged here with
                timestamps and risk tiers.
              </span>
            </div>
          ) : (
            <div className="wb-scroll">
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Decision</th>
                    <th>Risk</th>
                    <th>Action &amp; Command</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredApprovals.map((rec) => (
                    <tr key={rec.id}>
                      <td
                        className="mono"
                        style={{ color: "var(--ink-muted)", whiteSpace: "nowrap" }}
                      >
                        {formatClock(rec.timestamp)}
                      </td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <RuneBadge variant={rec.decision === "approved" ? "ok" : "danger"}>
                          {rec.decision}
                        </RuneBadge>
                      </td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <RuneBadge variant={rec.risk === "intrusive" ? "danger" : "warn"}>
                          {rec.risk}
                        </RuneBadge>
                      </td>
                      <td>
                        <div style={{ fontWeight: 500, color: "var(--ink-bright)" }}>
                          {rec.actionSummary}
                        </div>
                        <div
                          className="mono"
                          style={{ fontSize: "var(--text-2xs)", color: "var(--ink-secondary)" }}
                        >
                          {rec.commandPreview}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
      </div>
    </div>
  );
}

function renderInlineCode(text: string) {
  return text.split(/(`[^`]+`)/g).map((part, idx) => {
    const key = `${idx}-${part.slice(0, 10)}`;
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return (
        <code key={key} className="penta-inline-code">
          {part.slice(1, -1)}
        </code>
      );
    }
    return <span key={key}>{part}</span>;
  });
}
