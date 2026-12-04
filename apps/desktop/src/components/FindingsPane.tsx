import { Copy, Download, Terminal } from "lucide-react";
import { useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { FindingItem } from "../lib/types";

interface Props {
  findings: FindingItem[];
  onSendToTerminal: (cmd: string) => void;
}

export function FindingsPane({ findings, onSendToTerminal }: Props) {
  const [sevFilter, setSevFilter] = useState<"all" | "critical" | "high" | "medium">("all");
  const [selectedId, setSelectedId] = useState<string>(findings[0]?.id ?? "");
  const [exportNotice, setExportNotice] = useState<string | null>(null);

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
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      <div className="penta-subbar">
        <div className="penta-tabs">
          {(["all", "critical", "high", "medium"] as const).map((level) => (
            <button
              key={level}
              type="button"
              className={`penta-tab ${sevFilter === level ? "active" : ""}`}
              onClick={() => setSevFilter(level)}
            >
              {level === "all" ? `All (${findings.length})` : level}
            </button>
          ))}
        </div>

        <div className="penta-subbar-group">
          <button
            type="button"
            className="penta-btn penta-btn-sm"
            onClick={() => void handleExport("md")}
          >
            <Download size={12} />
            Export Markdown
          </button>
          <button
            type="button"
            className="penta-btn penta-btn-sm penta-btn-accent"
            onClick={() => void handleExport("sarif")}
          >
            <Copy size={12} />
            Export SARIF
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

      <div className="penta-split-even">
        <div className="penta-pane penta-pane-bordered">
          {visible.length === 0 ? (
            <div className="penta-empty">
              No verified findings match this filter. Run an assessment to populate findings.
            </div>
          ) : (
            <div style={{ flex: 1, overflow: "auto" }}>
              <table className="penta-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Title</th>
                    <th>Severity</th>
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
                      <td className="penta-mono">{f.id}</td>
                      <td style={{ fontWeight: 500 }}>{f.title}</td>
                      <td>
                        <span
                          className={
                            f.severity === "critical" || f.severity === "high"
                              ? "penta-tag penta-tag-accent"
                              : "penta-tag"
                          }
                        >
                          {f.severity}
                        </span>
                      </td>
                      <td>
                        <span className="penta-tag">{f.status}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="penta-pane">
          {selected ? (
            <div
              className="penta-pane-scroll"
              style={{ display: "flex", flexDirection: "column", gap: "var(--space-md)" }}
            >
              <div className="penta-subbar-group">
                <span className="penta-tag penta-tag-accent">{selected.severity}</span>
                <span className="penta-tag">{selected.vulnClass}</span>
                <span className="penta-tag">{selected.status}</span>
              </div>
              <h2>{selected.title}</h2>
              <div
                className="penta-mono"
                style={{ fontSize: "var(--text-xs)", color: "var(--color-muted)" }}
              >
                Asset: {selected.assetId}
              </div>
              <p style={{ color: "var(--color-ink-2)" }}>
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
                <div className="penta-code-block" style={{ marginBlock: 0 }}>
                  <div className="penta-code-bar">
                    <span>Replayable PoC</span>
                    <button
                      type="button"
                      className="penta-btn penta-btn-sm penta-btn-accent"
                      onClick={() => onSendToTerminal(selected.pocCurl)}
                    >
                      <Terminal size={12} />
                      Paste to terminal
                    </button>
                  </div>
                  <pre>{selected.pocCurl}</pre>
                </div>
              )}
            </div>
          ) : (
            <div className="penta-empty">Select a finding to inspect its proof of concept.</div>
          )}
        </div>
      </div>
    </div>
  );
}
