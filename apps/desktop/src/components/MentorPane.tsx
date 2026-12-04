import { Play, Send, Terminal, X } from "lucide-react";
import { useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { AcpProvider, LlmConfig, MentorCardItem, OperatingMode } from "../lib/types";

interface Props {
  open: boolean;
  mode: OperatingMode;
  acpProvider: AcpProvider;
  llmConfig: LlmConfig;
  cards: MentorCardItem[];
  onClose: () => void;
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
  open,
  mode,
  acpProvider,
  llmConfig,
  cards,
  onClose,
  onChangeMode,
  onChangeAcpProvider,
  onSendToTerminal,
  onRefreshWorkspace,
}: Props) {
  const [objective, setObjective] = useState(
    "Test /api/invoices/102 for cross-user IDOR and verify with verify_poc.",
  );
  const [busy, setBusy] = useState(false);
  const [logs, setLogs] = useState<AgentLogEntry[]>([]);

  if (!open) {
    return null;
  }

  const handleRunAgent = async () => {
    const prompt = objective.trim();
    if (!prompt) {
      return;
    }
    setBusy(true);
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
            text: `Completed ${res.turns_executed} turns, ${res.tool_calls_executed} tool calls, ${res.verified_findings.length} verified findings.\n${res.final_answer}`,
          },
        ]);
        onRefreshWorkspace();
      } else {
        setLogs((prev) => [
          ...prev,
          {
            id: Date.now() + 1,
            role: "system",
            text: `Queued for ${llmConfig.provider} (${llmConfig.model}). Launch Penta.app to execute live tool calls.`,
          },
        ]);
      }
    } catch (err) {
      setLogs((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          role: "system",
          text: `Agent error: ${String(err)}. Check provider settings.`,
        },
      ]);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="penta-drawer-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Assistant drawer"
    >
      <button
        type="button"
        className="penta-drawer-scrim"
        aria-label="Close assistant"
        onClick={onClose}
      />
      <aside className="penta-drawer">
        <div className="penta-subbar">
          <div className="penta-tabs">
            <button
              type="button"
              className={`penta-tab ${mode === "guided_learn" || mode === "manual_copilot" ? "active" : ""}`}
              onClick={() => onChangeMode("guided_learn")}
            >
              Mentor
            </button>
            <button
              type="button"
              className={`penta-tab ${mode === "autonomous" ? "active" : ""}`}
              onClick={() => onChangeMode("autonomous")}
            >
              Agent
            </button>
            <button
              type="button"
              className={`penta-tab ${mode === "acp_agent" ? "active" : ""}`}
              onClick={() => onChangeMode("acp_agent")}
            >
              ACP
            </button>
          </div>
          <button
            type="button"
            className="penta-btn penta-btn-sm penta-btn-ghost"
            aria-label="Close assistant"
            onClick={onClose}
          >
            <X size={14} />
          </button>
        </div>

        <div
          className="penta-pane-scroll"
          style={{ display: "flex", flexDirection: "column", gap: "var(--space-md)" }}
        >
          {mode === "acp_agent" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
              <label htmlFor="acp-provider-select" style={{ fontWeight: 600 }}>
                External ACP adapter
              </label>
              <select
                id="acp-provider-select"
                aria-label="ACP Provider"
                className="penta-select"
                value={acpProvider}
                onChange={(e) => onChangeAcpProvider(e.target.value as AcpProvider)}
              >
                <option value="claude_code">Claude Code (claude-agent-acp)</option>
                <option value="codex">Codex (codex-acp)</option>
                <option value="github_copilot">GitHub Copilot (github-copilot-cli)</option>
              </select>
              <p style={{ fontSize: "var(--text-xs)", color: "var(--color-muted)" }}>
                Tool calls are redacted and checked by penta-policy before execution.
              </p>
            </div>
          )}

          {(mode === "autonomous" || mode === "acp_agent") && (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
              <div className="penta-subbar-group" style={{ justifyContent: "space-between" }}>
                <span style={{ fontWeight: 600 }}>Objective</span>
                <span className="penta-tag">{llmConfig.model}</span>
              </div>
              <textarea
                aria-label="Autonomous agent objective"
                className="penta-textarea"
                rows={3}
                value={objective}
                onChange={(e) => setObjective(e.target.value)}
              />
              <button
                type="button"
                className="penta-btn penta-btn-primary"
                disabled={busy}
                onClick={() => void handleRunAgent()}
              >
                {busy ? <Play size={12} /> : <Send size={12} />}
                {busy ? "Running loop..." : "Run scoped agent"}
              </button>

              {logs.map((entry) => (
                <div
                  key={entry.id}
                  style={{
                    padding: "var(--space-xs) var(--space-sm)",
                    borderRadius: "var(--radius-card)",
                    background:
                      entry.role === "user" ? "var(--color-accent-tint)" : "var(--color-paper)",
                    border: "var(--rule-hair) solid var(--color-rule)",
                    fontSize: "var(--text-xs)",
                    whiteSpace: "pre-wrap",
                  }}
                >
                  <div style={{ fontWeight: 600, marginBottom: "var(--space-3xs)" }}>
                    {entry.role}
                  </div>
                  <div>{entry.text}</div>
                </div>
              ))}
            </div>
          )}

          {(mode === "guided_learn" || mode === "manual_copilot") && (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-md)" }}>
              {cards.map((card) => (
                <section
                  key={card.conceptKey}
                  style={{
                    paddingBottom: "var(--space-md)",
                    borderBottom: "var(--rule-hair) solid var(--color-rule)",
                    display: "flex",
                    flexDirection: "column",
                    gap: "var(--space-xs)",
                  }}
                >
                  <span className="penta-tag" style={{ alignSelf: "flex-start" }}>
                    {card.asvsRef}
                  </span>
                  <h3>{card.title}</h3>
                  <p style={{ color: "var(--color-ink-2)" }}>
                    <strong>What:</strong> {renderInlineCode(card.what)}
                  </p>
                  <p style={{ color: "var(--color-ink-2)" }}>
                    <strong>Why now:</strong> {renderInlineCode(card.whyNow)}
                  </p>
                  {card.tryInTerminal && (
                    <div>
                      <button
                        type="button"
                        className="penta-btn penta-btn-sm penta-btn-accent"
                        onClick={() => {
                          onSendToTerminal(card.tryInTerminal ?? "");
                          onClose();
                        }}
                      >
                        <Terminal size={12} />
                        Paste to terminal
                      </button>
                    </div>
                  )}
                </section>
              ))}
            </div>
          )}
        </div>
      </aside>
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
