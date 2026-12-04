import { Copy, Download, Terminal } from "lucide-react";
import { useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { FindingItem } from "../lib/types";

interface Props {
  findings: FindingItem[];
  onSendToTerminal: (cmd: string) => void;
  onStartLab: () => void;
}

function severityDotClass(sev: FindingItem["severity"]): string {
  switch (sev) {
    case "critical":
      return "wb-dot err";
    case "high":
      return "wb-dot high";
    case "medium":
      return "wb-dot warn";
    default:
      return "wb-dot accent";
  }
}

export function FindingsPane({ findings, onSendToTerminal, onStartLab }: Props) {
  const [sevFilter, setSevFilter] = useState<"all" | "critical" | "high" | "medium" | "low">("all");
  const [selectedId, setSelectedId] = useState<string>("");
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const counts = {
    total: findings.length,
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
  };

  const visible = sevFilter === "all" ? findings : findings.filter((f) => f.severity === sevFilter);
  const selected = visible.find((f) => f.id === selectedId) ?? visible[0] ?? null;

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
              (f) => `## ${f.id}: ${f.title}\n\n${f.summary}\n\n\`\`\`bash\n${f.pocCurl}\n\`\`\``,
            )
            .join("\n\n"));

    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(content);
    }
    setExportNotice(
      `Copied ${format.toUpperCase()} report (${findings.length} findings, ${content.length} bytes).`,
    );
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <span className="wb-page-title">Findings</span>
          <div className="wb-seg">
            {(["all", "critical", "high", "medium", "low"] as const).map((level) => (
              <button
                key={level}
                type="button"
                className={`wb-seg-btn ${sevFilter === level ? "active" : ""}`}
                onClick={() => setSevFilter(level)}
              >
                {level === "all" ? "All" : level[0]?.toUpperCase() + level.slice(1)}
              </button>
            ))}
          </div>
        </div>

        <div className="wb-toolbar-group">
          <button
            type="button"
            className="wb-btn"
            disabled={findings.length === 0}
            onClick={() => void handleExport("md")}
          >
            <Download size={12} />
            Export Markdown
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={findings.length === 0}
            onClick={() => void handleExport("sarif")}
          >
            <Copy size={12} />
            Export SARIF
          </button>
        </div>
      </div>

      <div className="wb-stat-strip">
        <div className="wb-stat-card">
          <span className="wb-stat-label">Total</span>
          <span className="wb-stat-value">{counts.total}</span>
        </div>
        <div className="wb-stat-card">
          <span
            className="wb-stat-label"
            style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
          >
            <span className="wb-dot err" />
            Critical
          </span>
          <span
            className="wb-stat-value"
            style={{ color: counts.critical > 0 ? "var(--sem-err)" : undefined }}
          >
            {counts.critical}
          </span>
        </div>
        <div className="wb-stat-card">
          <span
            className="wb-stat-label"
            style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
          >
            <span className="wb-dot high" />
            High
          </span>
          <span
            className="wb-stat-value"
            style={{ color: counts.high > 0 ? "var(--sem-high)" : undefined }}
          >
            {counts.high}
          </span>
        </div>
        <div className="wb-stat-card">
          <span
            className="wb-stat-label"
            style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
          >
            <span className="wb-dot warn" />
            Medium
          </span>
          <span
            className="wb-stat-value"
            style={{ color: counts.medium > 0 ? "var(--sem-warn)" : undefined }}
          >
            {counts.medium}
          </span>
        </div>
        <div className="wb-stat-card">
          <span
            className="wb-stat-label"
            style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
          >
            <span className="wb-dot accent" />
            Low
          </span>
          <span className="wb-stat-value">{counts.low}</span>
        </div>
      </div>

      {exportNotice && (
        <div className="wb-banner">
          <span>{exportNotice}</span>
          <button
            type="button"
            className="wb-btn wb-btn-xs wb-btn-ghost"
            onClick={() => setExportNotice(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {findings.length === 0 ? (
        <div className="wb-empty">
          <strong>No verified findings in this workspace</strong>
          <span>
            Findings appear here only after concrete proof-of-concept verification by the scanner or
            autonomous agent.
          </span>
          <button type="button" className="wb-btn" onClick={onStartLab}>
            Start local practice lab
          </button>
        </div>
      ) : (
        <div className="wb-split-master">
          <div className="wb-pane wb-pane-right-border">
            <div className="wb-scroll">
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Severity</th>
                    <th>Title</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((f) => (
                    <tr
                      key={f.id}
                      className={selected?.id === f.id ? "selected" : ""}
                      onClick={() => setSelectedId(f.id)}
                    >
                      <td className="mono" style={{ color: "var(--ink-muted)" }}>
                        {f.id}
                      </td>
                      <td>
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                          <span className={severityDotClass(f.severity)} />
                          {f.severity}
                        </span>
                      </td>
                      <td style={{ fontWeight: 500 }}>{f.title}</td>
                      <td style={{ color: "var(--ink-muted)" }}>{f.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="wb-pane">
            {selected ? (
              <div
                className="wb-scroll"
                style={{
                  padding: "var(--space-md) var(--space-lg)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 12,
                }}
              >
                <div className="wb-toolbar-group">
                  <span className="wb-pill">
                    <span className={severityDotClass(selected.severity)} />
                    {selected.severity}
                  </span>
                  <span className="wb-pill mono">{selected.vulnClass}</span>
                  <span className="wb-pill">{selected.status}</span>
                </div>
                <h2 style={{ fontSize: "var(--text-lg)", fontWeight: 600 }}>{selected.title}</h2>
                <div
                  className="mono"
                  style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}
                >
                  Asset: {selected.assetId}
                </div>
                <p style={{ color: "var(--ink-secondary)", lineHeight: 1.6, maxWidth: "68ch" }}>
                  {selected.summary.split(/(`[^`]+`)/g).map((part, idx) => {
                    const key = `${idx}-${part.slice(0, 10)}`;
                    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
                      return (
                        <code key={key} className="penta-inline-code">
                          {part.slice(1, -1)}
                        </code>
                      );
                    }
                    return <span key={key}>{part}</span>;
                  })}
                </p>

                {selected.pocCurl && (
                  <div className="penta-code-block" style={{ margin: 0 }}>
                    <div className="penta-code-bar">
                      <span>Replayable PoC</span>
                      <button
                        type="button"
                        className="wb-btn wb-btn-xs"
                        onClick={() => onSendToTerminal(selected.pocCurl)}
                      >
                        <Terminal size={11} />
                        Paste to terminal
                      </button>
                    </div>
                    <pre>{selected.pocCurl}</pre>
                  </div>
                )}
              </div>
            ) : (
              <div className="wb-empty">
                <span>Select a finding to inspect its proof of concept.</span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
