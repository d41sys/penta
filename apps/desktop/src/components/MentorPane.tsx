import { useEffect, useRef, useState } from "react";
import type { LoaderStyle, UiLocale } from "../lib/appearance";
import { t } from "../lib/i18n";
import { listenNative } from "../lib/ipc";
import type {
  ApprovalRecord,
  LlmConfig,
  MentorCardItem,
  OperatingMode,
  PendingApproval,
} from "../lib/types";
import { useDirectionalSlide } from "../lib/useFlipSlide";
import { AcpBridgePanel } from "./agent/AcpBridgePanel";
import { AgentTasksPanel } from "./agent/AgentTasksPanel";
import { CodeViewer } from "./CodeViewer";
import { BoltIcon, CheckIcon, CloseIcon, InfoCircleIcon, ShieldWarningIcon } from "./PentaIcons";
import { PentaSpinner } from "./PentaSpinner";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SideQuestionDrawer } from "./SideQuestionDrawer";
import { SlidingChips } from "./SlidingChips";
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
} from "./ui";

export interface AgentStreamEvent {
  run_id?: string;
  kind: "token" | "tool_start" | "tool_end" | "done" | "error";
  delta?: string;
  tool_name?: string;
  summary?: string;
  error?: string;
  provider?: string;
}

interface AgentStreamToolChip {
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
  llmConfig: LlmConfig;
  spinnerStyle: LoaderStyle;
  cards: MentorCardItem[];
  approvalRecords: ApprovalRecord[];
  onChangeMode: (m: OperatingMode) => void;
  onSendToTerminal: (cmd: string) => void;
  onClearApprovals: () => void;
  /** Log an ACP Bridge tool call the operator allowed or denied. */
  onRecordApproval: (item: PendingApproval, decision: "approved" | "denied") => void;
  locale?: UiLocale;
  subscribeAgentStream?: AgentStreamSubscriber;
  initialStreamState?: AgentStreamState;
}

type AgentSubTab = "mentor" | "autonomous" | "acp_agent" | "approvals";
type ApprovalFilter = "all" | "approved" | "denied";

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
  llmConfig,
  spinnerStyle,
  cards,
  approvalRecords,
  onChangeMode,
  onSendToTerminal,
  onClearApprovals,
  onRecordApproval,
  locale = "en",
  subscribeAgentStream = defaultSubscribeAgentStream,
  initialStreamState = INITIAL_AGENT_STREAM_STATE,
}: Props) {
  const [subTab, setSubTab] = useState<AgentSubTab>(
    mode === "autonomous" ? "autonomous" : mode === "acp_agent" ? "acp_agent" : "mentor",
  );
  const [approvalFilter, setApprovalFilter] = useState<ApprovalFilter>("all");
  const [streamState, setStreamState] = useState<AgentStreamState>(initialStreamState);
  const [btwOpen, setBtwOpen] = useState(false);
  const subBodyRef = useRef<HTMLDivElement | null>(null);

  useEffect(
    () =>
      attachAgentStreamSubscription(subscribeAgentStream, (event) => {
        setStreamState((prev) => reduceAgentStreamEvent(prev, event));
      }),
    [subscribeAgentStream],
  );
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
  const filteredApprovals = approvalRecords.filter((rec) =>
    approvalFilter === "all" ? true : rec.decision === approvalFilter,
  );

  const isChatTab = activeTab === "acp_agent";
  const hasLiveStream =
    streamState.active || streamState.draftText.length > 0 || streamState.tools.length > 0;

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
                <Pressable
                  type="button"
                  className="wb-term-icon-btn"
                  aria-label={t(locale, "mentor.stream.dismissError")}
                  onClick={() => setStreamState((prev) => ({ ...prev, error: null }))}
                >
                  <CloseIcon size={13} />
                </Pressable>
              </div>
              <div className="rune-callout-desc">{streamState.error}</div>
            </div>
          </div>
        )}
      </div>
    ) : null;
  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={activeTab}>
          <Pressable
            type="button"
            className={`wb-seg-btn ${activeTab === "mentor" ? "active" : ""}`}
            onClick={() => handleSelectTab("mentor")}
          >
            Mentor
          </Pressable>
          <Pressable
            type="button"
            className={`wb-seg-btn ${activeTab === "autonomous" ? "active" : ""}`}
            onClick={() => handleSelectTab("autonomous")}
          >
            Autonomous
          </Pressable>
          <Pressable
            type="button"
            className={`wb-seg-btn ${activeTab === "acp_agent" ? "active" : ""}`}
            onClick={() => handleSelectTab("acp_agent")}
          >
            ACP Bridge
          </Pressable>
          <Pressable
            type="button"
            className={`wb-seg-btn ${activeTab === "approvals" ? "active" : ""}`}
            onClick={() => handleSelectTab("approvals")}
          >
            Approvals{approvalRecords.length > 0 ? ` (${approvalRecords.length})` : ""}
          </Pressable>
        </SlidingSeg>

        {isChatTab ? (
          <Button
            size="sm"
            variant={btwOpen ? "primary" : "ghost"}
            title="Ask a read-only side question without touching the agent's context"
            icon={<InfoCircleIcon size={13} />}
            onClick={() => setBtwOpen((v) => !v)}
          >
            /btw
          </Button>
        ) : activeTab === "approvals" ? (
          <div className="wb-toolbar-group">
            <SlidingChips activeKey={approvalFilter}>
              {(["all", "approved", "denied"] as const).map((chip) => (
                <Pressable
                  key={chip}
                  type="button"
                  className={`pro-chip ${approvalFilter === chip ? "active" : ""}`}
                  onClick={() => setApprovalFilter(chip)}
                >
                  {chip === "all" ? "All" : chip === "approved" ? "Approved" : "Denied"}
                </Pressable>
              ))}
            </SlidingChips>
            {approvalRecords.length > 0 && (
              <Button variant="ghost" size="sm" onClick={onClearApprovals}>
                Clear
              </Button>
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

        {activeTab === "autonomous" && <AgentTasksPanel llmConfig={llmConfig} />}

        <AcpBridgePanel
          active={isChatTab}
          spinnerStyle={spinnerStyle}
          onSendToTerminal={onSendToTerminal}
          onRecordApproval={onRecordApproval}
        >
          <SideQuestionDrawer
            open={btwOpen && isChatTab}
            llmConfig={llmConfig}
            spinnerStyle={spinnerStyle}
            onClose={() => setBtwOpen(false)}
            onSendToTerminal={onSendToTerminal}
          />
        </AcpBridgePanel>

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
              <Table>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>Time</TableHeaderCell>
                    <TableHeaderCell>Decision</TableHeaderCell>
                    <TableHeaderCell>Risk</TableHeaderCell>
                    <TableHeaderCell>Action &amp; Command</TableHeaderCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {filteredApprovals.map((rec) => (
                    <TableRow key={rec.id}>
                      <TableCell
                        className="mono"
                        style={{ color: "var(--ink-muted)", whiteSpace: "nowrap" }}
                      >
                        {formatClock(rec.timestamp)}
                      </TableCell>
                      <TableCell style={{ whiteSpace: "nowrap" }}>
                        <RuneBadge variant={rec.decision === "approved" ? "ok" : "danger"}>
                          {rec.decision}
                        </RuneBadge>
                      </TableCell>
                      <TableCell style={{ whiteSpace: "nowrap" }}>
                        <RuneBadge variant={rec.risk === "intrusive" ? "danger" : "warn"}>
                          {rec.risk}
                        </RuneBadge>
                      </TableCell>
                      <TableCell>
                        <div style={{ fontWeight: 500, color: "var(--ink-bright)" }}>
                          {rec.actionSummary}
                        </div>
                        <div
                          className="mono"
                          style={{ fontSize: "var(--text-2xs)", color: "var(--ink-secondary)" }}
                        >
                          {rec.commandPreview}
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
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
