import { Copy, Download, ShieldCheck, Terminal } from "lucide-react";
import { useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { FindingItem } from "../lib/types";

interface Props {
  findings: FindingItem[];
  onSendToTerminal: (cmd: string) => void;
}

export function FindingsPane({ findings, onSendToTerminal }: Props) {
  const [sevFilter, setSevFilter] = useState<"all" | "critical" | "high" | "medium" | "low">("all");
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const visible = sevFilter === "all" ? findings : findings.filter((f) => f.severity === sevFilter);

  const handleExport = async (format: "md" | "sarif") => {
    const out = await invokeNative<string>("export_findings_report", { format });
    const content =
      out ??
      (format === "sarif"
        ? JSON.stringify(
            {
              version: "2.1.0",
              runs: [{ tool: { driver: { name: "Penta" } }, results: findings }],
            },
            null,
            2,
          )
        : findings
            .map(
              (f) => `## ${f.id} — ${f.title}\n\n${f.summary}\n\n\`\`\`bash\n${f.pocCurl}\n\`\`\``,
            )
            .join("\n\n"));

    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(content);
    }
    setExportNotice(
      `Copied ${format.toUpperCase()} report (${findings.length} verified finding(s), ${content.length} bytes) to clipboard.`,
    );
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      <div className="penta-pane-header">
        <span className="penta-pane-title">
          <ShieldCheck size={14} strokeWidth={1.75} color="var(--penta-accent)" />
          Verified Findings ({visible.length})
        </span>
        <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
          <div className="penta-tabs">
            {(["all", "critical", "high", "medium"] as const).map((level) => (
              <button
                key={level}
                type="button"
                className={`penta-tab ${sevFilter === level ? "active" : ""}`}
                onClick={() => setSevFilter(level)}
              >
                {level === "all" ? "All" : level.toUpperCase()}
              </button>
            ))}
          </div>
          <button
            type="button"
            className="penta-btn penta-btn-sm"
            onClick={() => void handleExport("md")}
          >
            <Download size={12} />
            Markdown
          </button>
          <button
            type="button"
            className="penta-btn penta-btn-sm penta-btn-accent-ghost"
            onClick={() => void handleExport("sarif")}
          >
            <Copy size={12} />
            SARIF 2.1.0
          </button>
        </div>
      </div>

      {exportNotice && (
        <div className="penta-notice">
          <span>{exportNotice}</span>
          <button
            type="button"
            className="penta-btn penta-btn-sm penta-btn-ghost"
            onClick={() => setExportNotice(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      <div
        style={{
          flex: 1,
          overflow: "auto",
          padding: "0.85rem 1rem",
          display: "flex",
          flexDirection: "column",
          gap: "0.75rem",
        }}
      >
        {visible.length === 0 ? (
          <div
            style={{
              padding: "2rem",
              background: "var(--penta-surface)",
              border: "1px dashed var(--penta-rule-solid)",
              borderRadius: "6px",
              textAlign: "center",
              color: "var(--penta-soft)",
              fontSize: "12px",
            }}
          >
            No verified findings match this filter. Run an assessment or verify a PoC to populate
            evidence-backed findings.
          </div>
        ) : (
          visible.map((f) => (
            <article
              key={f.id}
              style={{
                background: "var(--penta-surface)",
                border: "1px solid var(--penta-rule)",
                borderRadius: "6px",
                padding: "0.95rem 1rem",
                display: "flex",
                flexDirection: "column",
                gap: "0.5rem",
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: "0.5rem",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                  <span className="penta-pill penta-pill-solid">{f.id}</span>
                  <strong style={{ fontSize: "13px" }}>{f.title}</strong>
                </div>
                <div style={{ display: "flex", gap: "0.35rem" }}>
                  <span
                    className={
                      f.severity === "critical" || f.severity === "high"
                        ? "penta-pill penta-pill-accent"
                        : "penta-pill"
                    }
                  >
                    {f.severity}
                  </span>
                  <span className="penta-pill">{f.status}</span>
                </div>
              </div>

              <div className="penta-mono" style={{ fontSize: "11px", color: "var(--penta-soft)" }}>
                {f.vulnClass} · {f.assetId}
              </div>

              <p style={{ fontSize: "12.5px", color: "var(--penta-muted)", lineHeight: 1.5 }}>
                {f.summary.split(/(`[^`]+`)/g).map((part, idx) => {
                  const key = `${idx}-${part.slice(0, 10)}`;
                  if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
                    return (
                      <code
                        key={key}
                        className="penta-mono"
                        style={{
                          fontSize: "11.5px",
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
                })}
              </p>

              {f.pocCurl && (
                <div className="penta-code-block" style={{ margin: 0 }}>
                  <div className="penta-code-bar">
                    <span>Verified PoC Replay Command</span>
                    <button
                      type="button"
                      className="penta-btn penta-btn-sm penta-btn-accent-ghost"
                      onClick={() => onSendToTerminal(f.pocCurl)}
                    >
                      <Terminal size={12} />
                      Send PoC to Terminal
                    </button>
                  </div>
                  <pre>{f.pocCurl}</pre>
                </div>
              )}
            </article>
          ))
        )}
      </div>
    </div>
  );
}
