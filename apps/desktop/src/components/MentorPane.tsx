import { useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { AcpProvider, LlmConfig, MentorCardItem, OperatingMode } from "../lib/types";
import { CodeViewer } from "./CodeViewer";
import { PlaySendIcon, SendPaperIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";

interface Props {
  mode: OperatingMode;
  acpProvider: AcpProvider;
  llmConfig: LlmConfig;
  cards: MentorCardItem[];
  onChangeMode: (m: OperatingMode) => void;
  onChangeAcpProvider: (p: AcpProvider) => void;
  onSendToTerminal: (cmd: string) => void;
  onRefreshWorkspace: () => void;
}

interface AgentLogEntry {
  id: number;
  role: "user" | "agent" | "system";
  text: string;
}

export function MentorPane({
  mode,
  acpProvider,
  llmConfig,
  cards,
  onChangeMode,
  onChangeAcpProvider,
  onSendToTerminal,
  onRefreshWorkspace,
}: Props) {
  const [objective, setObjective] = useState("");
  const [busy, setBusy] = useState(false);
  const [logs, setLogs] = useState<AgentLogEntry[]>([]);

  const handleRunAgent = async () => {
    const prompt = objective.trim();
    if (!prompt) {
      return;
    }
    setBusy(true);
    setObjective("");
    setLogs((prev) => [...prev, { id: Date.now(), role: "user", text: prompt }]);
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
      if (res) {
        setLogs((prev) => [
          ...prev,
          {
            id: Date.now() + 1,
            role: "agent",
            text: `Completed ${res.turns_executed} turns, ${res.tool_calls_executed} tool calls, ${res.verified_findings.length} verified findings\n\n${res.final_answer}`,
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

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-seg">
          <button
            type="button"
            className={`wb-seg-btn ${mode === "guided_learn" || mode === "manual_copilot" ? "active" : ""}`}
            onClick={() => onChangeMode("guided_learn")}
          >
            Mentor
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${mode === "autonomous" ? "active" : ""}`}
            onClick={() => onChangeMode("autonomous")}
          >
            Autonomous
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${mode === "acp_agent" ? "active" : ""}`}
            onClick={() => onChangeMode("acp_agent")}
          >
            ACP Bridge
          </button>
        </div>

        <span className="wb-pill mono">
          {llmConfig.provider} / {llmConfig.model}
        </span>
      </div>

      {(mode === "guided_learn" || mode === "manual_copilot") && (
        <div className="wb-scroll" style={{ padding: "var(--space-md) var(--space-lg)" }}>
          {cards.length === 0 ? (
            <div className="wb-empty">
              <strong>No mentor context yet</strong>
              <span>
                Capture HTTP traffic or run an assessment to get OWASP ASVS explanations and live
                terminal commands here.
              </span>
            </div>
          ) : (
            <div
              style={{
                maxWidth: 740,
                margin: "0 auto",
                display: "flex",
                flexDirection: "column",
                gap: 14,
              }}
            >
              {cards.map((card) => (
                <section
                  key={card.conceptKey}
                  className="pro-card"
                  style={{
                    padding: 16,
                    display: "flex",
                    flexDirection: "column",
                    gap: 8,
                  }}
                >
                  <span className="wb-pill mono" style={{ alignSelf: "flex-start" }}>
                    {card.asvsRef}
                  </span>
                  <h3
                    style={{
                      fontSize: "var(--text-md)",
                      fontWeight: 600,
                      color: "var(--ink-bright)",
                    }}
                  >
                    {card.title}
                  </h3>
                  <p style={{ color: "var(--ink-secondary)", lineHeight: 1.55 }}>
                    <strong style={{ color: "var(--ink-primary)", fontWeight: 500 }}>What:</strong>{" "}
                    {renderInlineCode(card.what)}
                  </p>
                  <p style={{ color: "var(--ink-secondary)", lineHeight: 1.55 }}>
                    <strong style={{ color: "var(--ink-primary)", fontWeight: 500 }}>
                      Why now:
                    </strong>{" "}
                    {renderInlineCode(card.whyNow)}
                  </p>
                  {card.tryInTerminal && (
                    <div style={{ marginTop: 4 }}>
                      <CodeViewer
                        code={card.tryInTerminal}
                        language="bash"
                        label="Try in terminal"
                        onPasteToTerminal={onSendToTerminal}
                      />
                    </div>
                  )}
                </section>
              ))}
            </div>
          )}
        </div>
      )}

      {(mode === "autonomous" || mode === "acp_agent") && (
        <div className="wb-pane" style={{ flex: 1 }}>
          {mode === "acp_agent" && (
            <div
              style={{
                padding: "8px var(--space-md)",
                borderBottom: "1px solid var(--border-subtle)",
                display: "flex",
                alignItems: "center",
                gap: 10,
              }}
            >
              <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                ACP adapter
              </span>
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
              <span style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}>
                Tool calls are scope-gated and redacted by penta-policy.
              </span>
            </div>
          )}

          <div
            className="wb-scroll"
            style={{
              padding: "var(--space-md) var(--space-lg)",
              display: "flex",
              flexDirection: "column",
              gap: 10,
            }}
          >
            {logs.length === 0 ? (
              <div className="wb-empty">
                <strong>Scoped autonomous agent</strong>
                <span>
                  Describe an objective below (for example: “Test /api/invoices/102 for cross-user
                  IDOR and verify with verify_poc”). All requests stay within your scope allowlist.
                </span>
              </div>
            ) : (
              logs.map((entry) => (
                <div
                  key={entry.id}
                  style={{
                    alignSelf: entry.role === "user" ? "flex-end" : "flex-start",
                    maxWidth: "82%",
                    padding: "9px 13px",
                    borderRadius: 9,
                    background: entry.role === "user" ? "var(--bg-active)" : "var(--surface-tint)",
                    border:
                      entry.role === "user"
                        ? "1px solid var(--border-strong)"
                        : "1px solid var(--border-subtle)",
                    fontSize: "var(--text-xs)",
                    whiteSpace: "pre-wrap",
                    lineHeight: 1.55,
                  }}
                >
                  <div
                    className="mono"
                    style={{
                      fontWeight: 600,
                      marginBottom: 4,
                      color: "var(--ink-muted)",
                      fontSize: 10.5,
                    }}
                  >
                    {entry.role}
                  </div>
                  <div>{entry.text}</div>
                </div>
              ))
            )}
          </div>

          <div
            style={{
              padding: "var(--space-xs) var(--space-md)",
              borderTop: "1px solid var(--border-subtle)",
              display: "flex",
              alignItems: "center",
              gap: "var(--space-xs)",
            }}
          >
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
              className="wb-btn wb-btn-primary"
              disabled={busy || !objective.trim()}
              onClick={() => void handleRunAgent()}
            >
              {busy ? (
                <PlaySendIcon size={12} strokeWidth={1.6} />
              ) : (
                <SendPaperIcon size={13} strokeWidth={1.6} />
              )}
              {busy ? "Running…" : "Send"}
            </button>
          </div>
        </div>
      )}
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
