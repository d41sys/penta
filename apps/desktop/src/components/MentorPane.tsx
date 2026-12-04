import type { AcpProvider, MentorCardItem, OperatingMode } from "../lib/types";

interface Props {
  mode: OperatingMode;
  acpProvider: AcpProvider;
  onChangeAcpProvider: (p: AcpProvider) => void;
  cards: MentorCardItem[];
  onSendToTerminal: (cmd: string) => void;
}

export function MentorPane({
  mode,
  acpProvider,
  onChangeAcpProvider,
  cards,
  onSendToTerminal,
}: Props) {
  return (
    <aside
      style={{
        display: "flex",
        flexDirection: "column",
        gap: "0.75rem",
        height: "100%",
        overflow: "auto",
        background: "#ffffff",
        border: "1px solid rgba(29, 78, 216, 0.28)",
        borderRadius: "6px",
        padding: "0.85rem",
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <strong style={{ color: "var(--penta-accent)", fontSize: "13px" }}>Mentor Lens</strong>
        <span className="penta-pill penta-pill-accent">{mode.replace("_", " ")}</span>
      </div>

      {mode === "acp_agent" && (
        <div
          style={{
            padding: "0.6rem",
            borderRadius: "5px",
            background: "var(--penta-paper-2)",
            border: "1px solid var(--penta-rule)",
          }}
        >
          <div style={{ fontSize: "11px", color: "var(--penta-muted)", marginBottom: "0.35rem" }}>
            ACP Adapter (governed by penta-policy)
          </div>
          <select
            aria-label="ACP Provider"
            value={acpProvider}
            onChange={(e) => onChangeAcpProvider(e.target.value as AcpProvider)}
            style={{
              width: "100%",
              padding: "0.3rem",
              borderRadius: "4px",
              border: "1px solid var(--penta-rule-solid)",
              background: "#ffffff",
            }}
          >
            <option value="claude_code">Claude Code (ACP)</option>
            <option value="codex">Codex (ACP)</option>
            <option value="github_copilot">GitHub Copilot (ACP)</option>
          </select>
        </div>
      )}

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
            gap: "0.45rem",
          }}
        >
          <span className="penta-pill">{card.asvsRef}</span>
          <h3 style={{ fontSize: "12.5px", fontWeight: 600 }}>{card.title}</h3>
          <p style={{ fontSize: "12px", color: "var(--penta-muted)", lineHeight: 1.45 }}>
            <strong>What:</strong> {card.what}
          </p>
          <p style={{ fontSize: "12px", color: "var(--penta-muted)", lineHeight: 1.45 }}>
            <strong>Why now:</strong> {card.whyNow}
          </p>
          {card.tryInTerminal && (
            <button
              type="button"
              className="penta-btn penta-btn-accent-ghost"
              onClick={() => onSendToTerminal(card.tryInTerminal ?? "")}
            >
              Send to Terminal
            </button>
          )}
        </article>
      ))}
    </aside>
  );
}
