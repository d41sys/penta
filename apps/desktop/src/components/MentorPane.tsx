import { useRef, useState } from "react";
import type { LoaderStyle } from "../lib/appearance";
import { invokeNative } from "../lib/ipc";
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
import { AltArrowDownIcon, BoltIcon, SendSquareIcon } from "./PentaIcons";
import { PentaSpinner } from "./PentaSpinner";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingChips } from "./SlidingChips";
import { SlidingSeg } from "./SlidingSeg";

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
}

interface AgentLogEntry {
  id: number;
  role: "user" | "agent" | "system";
  text: string;
  tools?: AgentToolTrace[];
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
}: Props) {
  const [subTab, setSubTab] = useState<AgentSubTab>(
    mode === "autonomous" ? "autonomous" : mode === "acp_agent" ? "acp_agent" : "mentor",
  );
  const [approvalFilter, setApprovalFilter] = useState<ApprovalFilter>("all");
  const [objective, setObjective] = useState("");
  const [busy, setBusy] = useState(false);
  const [logs, setLogs] = useState<AgentLogEntry[]>([]);
  const [expandedTools, setExpandedTools] = useState<Record<string, boolean>>({});
  const subBodyRef = useRef<HTMLDivElement | null>(null);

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

  const handleRunAgent = async () => {
    const prompt = objective.trim();
    if (!prompt || busy) {
      return;
    }
    const startTs = Date.now();
    setBusy(true);
    setObjective("");
    setLogs((prev) => [...prev, { id: startTs, role: "user", text: prompt }]);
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
      const relatedTools = toolTraces.filter((t) => t.timestamp >= startTs);
      if (res) {
        setLogs((prev) => [
          ...prev,
          {
            id: Date.now() + 1,
            role: "agent",
            text: `Completed ${res.turns_executed} turns, ${res.tool_calls_executed} tool calls, ${res.verified_findings.length} verified findings\n\n${res.final_answer}`,
            tools: relatedTools,
          },
        ]);
        onRefreshWorkspace();
      } else {
        setLogs((prev) => [
          ...prev,
          {
            id: Date.now() + 1,
            role: "system",
            text: `Autonomous tool loop runs inside Penta.app (${llmConfig.provider} / ${llmConfig.model}).`,
          },
        ]);
      }
    } catch (err) {
      setLogs((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          role: "system",
          text: `Agent error: ${String(err)}`,
        },
      ]);
    } finally {
      setBusy(false);
    }
  };

  const filteredApprovals = approvalRecords.filter((rec) =>
    approvalFilter === "all" ? true : rec.decision === approvalFilter,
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

        {activeTab === "acp_agent" ? (
          <ProSelect
            ariaLabel="ACP Provider"
            value={acpProvider}
            options={[
              { value: "claude_code", label: "Claude Code (claude-agent-acp)" },
              { value: "codex", label: "Codex (codex-acp)" },
              { value: "github_copilot", label: "GitHub Copilot (github-copilot-cli)" },
            ]}
            onChange={onChangeAcpProvider}
          />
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
        {activeTab === "mentor" &&
          (cards.length === 0 ? (
            <div className="wb-empty wb-empty-composer-offset">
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

        {(activeTab === "autonomous" || activeTab === "acp_agent") && (
          <div className="wb-pane" style={{ flex: 1 }}>
            {logs.length === 0 && !busy ? (
              <div className="wb-empty">
                <strong>
                  {activeTab === "acp_agent" ? "ACP agent bridge" : "Scoped autonomous agent"}
                </strong>
                <span>
                  {activeTab === "acp_agent"
                    ? "Send an objective below to run your selected ACP adapter. Tool calls stay scope-gated and redacted."
                    : "Describe an objective below to run scoped checks and verify proof-of-concept findings within your allowlist."}
                </span>
              </div>
            ) : (
              <div className="wb-scroll pro-chat-log">
                {logs.map((entry) => (
                  <div
                    key={entry.id}
                    className={`pro-chat-msg ${entry.role === "user" ? "user" : ""}`}
                  >
                    <div className="pro-chat-role">{entry.role}</div>
                    <div>{entry.text}</div>
                    {entry.tools && entry.tools.length > 0 && (
                      <div
                        style={{
                          display: "flex",
                          flexDirection: "column",
                          gap: "var(--space-2xs)",
                          marginTop: "var(--space-2xs)",
                        }}
                      >
                        {entry.tools.map((trace) => {
                          const open = Boolean(expandedTools[trace.id]);
                          return (
                            <div key={trace.id} className="pro-tool-card">
                              <button
                                type="button"
                                className="pro-tool-head"
                                onClick={() =>
                                  setExpandedTools((prev) => ({ ...prev, [trace.id]: !open }))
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
                  </div>
                ))}
                {busy && (
                  <div className="pro-chat-msg">
                    <div className="wb-toolbar-group">
                      <PentaSpinner
                        variant={
                          spinnerStyle === "neural" || spinnerStyle === "matrix"
                            ? spinnerStyle
                            : "matrix"
                        }
                        size={16}
                        label="Agent reasoning"
                      />
                      <span className="pro-chat-role">
                        Reasoning &amp; planning scoped tool calls…
                      </span>
                    </div>
                  </div>
                )}
              </div>
            )}

            <div className="pro-chat-composer">
              <input
                aria-label="Autonomous agent objective"
                className="wb-input"
                style={{ flex: 1 }}
                value={objective}
                onChange={(e) => setObjective(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !busy) {
                    void handleRunAgent();
                  }
                }}
                placeholder="Message the scoped agent (Enter to send)…"
              />
              <button
                type="button"
                className={`wb-btn wb-btn-primary wb-btn-fixed ${busy ? "busy" : ""}`}
                disabled={busy || !objective.trim()}
                onClick={() => void handleRunAgent()}
              >
                {busy ? (
                  <PentaSpinner variant={spinnerStyle} size={14} />
                ) : (
                  <SendSquareIcon size={14} />
                )}
                <span>Send</span>
              </button>
            </div>
          </div>
        )}

        {activeTab === "approvals" &&
          (filteredApprovals.length === 0 ? (
            <div className="wb-empty wb-empty-composer-offset">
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
