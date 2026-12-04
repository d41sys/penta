import { Bot, GraduationCap, Play, Send, Terminal } from "lucide-react";
import { useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { AcpProvider, LlmConfig, MentorCardItem, OperatingMode } from "../lib/types";

interface Props {
  mode: OperatingMode;
  acpProvider: AcpProvider;
  llmConfig: LlmConfig;
  cards: MentorCardItem[];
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
  onChangeAcpProvider,
  onSendToTerminal,
  onRefreshWorkspace,
}: Props) {
  const [objective, setObjective] = useState(
    "Check /api/invoices/102 for cross-user IDOR and verify any finding with verify_poc.",
  );
  const [busy, setBusy] = useState(false);
  const [logs, setLogs] = useState<AgentLogEntry[]>([]);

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
            text: `Completed ${res.turns_executed} turn(s), ${res.tool_calls_executed} tool call(s), ${res.verified_findings.length} verified finding(s).\n${res.final_answer}`,
          },
        ]);
        onRefreshWorkspace();
      } else {
        setLogs((prev) => [
          ...prev,
          {
            id: Date.now() + 1,
            role: "system",
            text: `Agent request queued (${llmConfig.provider}/${llmConfig.model}). Launch native Tauri app (\`npm run tauri:dev\`) with a reachable LLM endpoint to execute live tool calls.`,
          },
        ]);
      }
    } catch (err) {
      setLogs((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          role: "system",
          text: `Agent error: ${String(err)} — verify LLM URL & API key in Scope & Vault.`,
        },
      ]);
    } finally {
      setBusy(false);
    }
  };

  return (
    <aside className="penta-mentor-rail">
      <div className="penta-pane-header">
        <span className="penta-pane-title">
          {mode === "autonomous" || mode === "acp_agent" ? (
            <Bot size={14} strokeWidth={1.75} color="var(--penta-accent)" />
          ) : (
            <GraduationCap size={14} strokeWidth={1.75} color="var(--penta-accent)" />
          )}
          {mode === "autonomous"
            ? "Autonomous Agent"
            : mode === "acp_agent"
              ? "ACP Agent Block"
              : "Mentor Lens"}
        </span>
        <span className="penta-pill penta-pill-accent">{mode.replace("_", " ")}</span>
      </div>

      <div
        style={{
          flex: 1,
          overflow: "auto",
          padding: "0.75rem",
          display: "flex",
          flexDirection: "column",
          gap: "0.7rem",
        }}
      >
        {mode === "acp_agent" && (
          <div
            style={{
              padding: "0.65rem",
              borderRadius: "6px",
              background: "var(--penta-paper)",
              border: "1px solid var(--penta-rule)",
              display: "flex",
              flexDirection: "column",
              gap: "0.45rem",
            }}
          >
            <div className="penta-section-heading">External ACP Adapter</div>
            <select
              aria-label="ACP Provider"
              className="penta-select"
              value={acpProvider}
              onChange={(e) => onChangeAcpProvider(e.target.value as AcpProvider)}
            >
              <option value="claude_code">
                Claude Code (@agentclientprotocol/claude-agent-acp)
              </option>
              <option value="codex">Codex (@agentclientprotocol/codex-acp)</option>
              <option value="github_copilot">GitHub Copilot (github-copilot-cli)</option>
            </select>
            <p style={{ fontSize: "11px", color: "var(--penta-soft)" }}>
              All ACP tool calls are redacted and gated by <code>penta-policy</code> + Bash AST.
            </p>
          </div>
        )}

        {(mode === "autonomous" || mode === "acp_agent") && (
          <div
            style={{
              padding: "0.65rem",
              borderRadius: "6px",
              background: "var(--penta-paper)",
              border: "1px solid var(--penta-accent-border)",
              display: "flex",
              flexDirection: "column",
              gap: "0.45rem",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="penta-section-heading">Objective Prompt</span>
              <span className="penta-pill">{llmConfig.model}</span>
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
              {busy ? "Running Tool Loop..." : "Run Scoped Agent"}
            </button>

            {logs.length > 0 && (
              <div
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: "0.35rem",
                  marginTop: "0.25rem",
                }}
              >
                {logs.map((entry) => (
                  <div
                    key={entry.id}
                    style={{
                      padding: "0.45rem 0.55rem",
                      borderRadius: "5px",
                      background:
                        entry.role === "user" ? "var(--penta-accent-tint)" : "var(--penta-surface)",
                      border: "1px solid var(--penta-rule)",
                      fontSize: "11.5px",
                      whiteSpace: "pre-wrap",
                    }}
                  >
                    <strong
                      style={{
                        fontSize: "10px",
                        textTransform: "uppercase",
                        color: "var(--penta-soft)",
                      }}
                    >
                      {entry.role}
                    </strong>
                    <div>{entry.text}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        <div className="penta-section-heading">Contextual Learning Cards ({cards.length})</div>

        {cards.map((card) => (
          <article
            key={card.conceptKey}
            style={{
              padding: "0.75rem",
              borderRadius: "6px",
              border: "1px solid var(--penta-rule)",
              background: "var(--penta-paper)",
              display: "flex",
              flexDirection: "column",
              gap: "0.4rem",
            }}
          >
            <span className="penta-pill" style={{ alignSelf: "flex-start" }}>
              {card.asvsRef}
            </span>
            <h3 style={{ fontSize: "12.5px", fontWeight: 600, color: "var(--penta-ink)" }}>
              {card.title}
            </h3>
            <p style={{ fontSize: "12px", color: "var(--penta-muted)", lineHeight: 1.48 }}>
              <strong style={{ color: "var(--penta-ink)" }}>What:</strong>{" "}
              {renderInlineCode(card.what)}
            </p>
            <p style={{ fontSize: "12px", color: "var(--penta-muted)", lineHeight: 1.48 }}>
              <strong style={{ color: "var(--penta-ink)" }}>Why now:</strong>{" "}
              {renderInlineCode(card.whyNow)}
            </p>
            {card.tryInTerminal && (
              <button
                type="button"
                className="penta-btn penta-btn-sm penta-btn-accent-ghost"
                style={{ marginTop: "0.2rem" }}
                onClick={() => onSendToTerminal(card.tryInTerminal ?? "")}
              >
                <Terminal size={12} />
                Send to Terminal (Review First)
              </button>
            )}
          </article>
        ))}
      </div>
    </aside>
  );
}

function renderInlineCode(text: string) {
  return text.split(/(`[^`]+`)/g).map((part, idx) => {
    const key = `${idx}-${part.slice(0, 10)}`;
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return (
        <code
          key={key}
          className="penta-mono"
          style={{
            fontSize: "11px",
            padding: "0.08rem 0.28rem",
            borderRadius: "3px",
            background: "var(--penta-paper-2)",
            border: "1px solid var(--penta-rule)",
            color: "var(--penta-ink)",
          }}
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    return <span key={key}>{part}</span>;
  });
}
