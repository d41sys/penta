import { useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { FindingItem } from "../lib/types";
import { useDirectionalSlide, useFlipIndicator } from "../lib/useFlipSlide";
import { CodeViewer } from "./CodeViewer";
import { ArrowRightUpIcon, CopyIcon, DownloadMinimalisticIcon } from "./PentaIcons";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

interface Props {
  findings: FindingItem[];
  onSendToTerminal: (cmd: string) => void;
  onOpenInRepeater: (method: string, url: string) => void;
  onStartLab: () => void;
}

function extractRequestFromPoc(poc: string): { method: string; url: string } | null {
  const urlMatch = poc.match(/https?:\/\/[^\s'"]+/);
  if (!urlMatch) {
    return null;
  }
  const methodMatch = poc.match(/-X\s+([A-Z]+)/);
  return {
    method: methodMatch?.[1] ?? (poc.includes(" -d ") ? "POST" : "GET"),
    url: urlMatch[0],
  };
}

type SevLevel = "all" | "critical" | "high" | "medium" | "low";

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

export function FindingsPane({ findings, onSendToTerminal, onOpenInRepeater, onStartLab }: Props) {
  const [sevFilter, setSevFilter] = useState<SevLevel>("all");
  const [selectedId, setSelectedId] = useState<string>("");
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const statStripRef = useRef<HTMLDivElement | null>(null);
  const statSliderRef = useRef<HTMLSpanElement | null>(null);
  const tableWrapRef = useRef<HTMLDivElement | null>(null);
  const rowSliderRef = useRef<HTMLSpanElement | null>(null);
  const rowHoverSliderRef = useRef<HTMLSpanElement | null>(null);
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());
  const detailPaneRef = useRef<HTMLDivElement | null>(null);

  const counts = {
    all: findings.length,
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
  };

  const visible = sevFilter === "all" ? findings : findings.filter((f) => f.severity === sevFilter);
  const selected = visible.find((f) => f.id === selectedId) ?? visible[0] ?? null;

  useFlipIndicator(statStripRef, statSliderRef, {
    activeKey: sevFilter,
    getTarget: (el) => el.querySelector<HTMLElement>(".wb-stat-card.active"),
    duration: 260,
  });

  useFlipIndicator(tableWrapRef, rowSliderRef, {
    activeKey: selected ? `${sevFilter}:${selected.id}` : null,
    getTarget: (el) => el.querySelector<HTMLElement>("tbody tr.selected"),
    duration: 260,
  });

  useFlipIndicator(tableWrapRef, rowHoverSliderRef, {
    activeKey: hoveredId && hoveredId !== selected?.id ? `${sevFilter}:${hoveredId}` : null,
    getTarget: () => (hoveredId ? (rowRefs.current.get(hoveredId) ?? null) : null),
    duration: 190,
  });

  useDirectionalSlide(
    detailPaneRef,
    selected?.id ?? "",
    visible.map((f) => f.id),
    22,
    220,
  );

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

  const statItems: Array<{
    key: SevLevel;
    label: string;
    dot?: string;
    valueColor?: string;
  }> = [
    { key: "all", label: "Total" },
    {
      key: "critical",
      label: "Critical",
      dot: "wb-dot err",
      valueColor: counts.critical > 0 ? "var(--sem-err)" : undefined,
    },
    {
      key: "high",
      label: "High",
      dot: "wb-dot high",
      valueColor: counts.high > 0 ? "var(--sem-high)" : undefined,
    },
    {
      key: "medium",
      label: "Medium",
      dot: "wb-dot warn",
      valueColor: counts.medium > 0 ? "var(--sem-warn)" : undefined,
    },
    { key: "low", label: "Low", dot: "wb-dot accent" },
  ];

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={sevFilter}>
          {(["all", "critical", "high", "medium", "low"] as const).map((level) => (
            <button
              key={level}
              type="button"
              className={`wb-seg-btn ${sevFilter === level ? "active" : ""}`}
              onClick={() => setSevFilter(level)}
            >
              {level === "all" ? "All" : `${level[0]?.toUpperCase() ?? ""}${level.slice(1)}`}
            </button>
          ))}
        </SlidingSeg>

        <div className="wb-toolbar-group">
          <button
            type="button"
            className="wb-btn"
            disabled={findings.length === 0}
            onClick={() => void handleExport("md")}
          >
            <DownloadMinimalisticIcon size={14} />
            Markdown
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={findings.length === 0}
            onClick={() => void handleExport("sarif")}
          >
            <CopyIcon size={14} />
            SARIF
          </button>
        </div>
      </div>

      <div ref={statStripRef} className="wb-stat-strip">
        <span ref={statSliderRef} aria-hidden="true" className="wb-stat-slider" />
        {statItems.map((item) => (
          <button
            key={item.key}
            type="button"
            className={`wb-stat-card ${sevFilter === item.key ? "active" : ""}`}
            onClick={() => setSevFilter(item.key)}
          >
            <span
              className="wb-stat-label"
              style={{ display: "inline-flex", alignItems: "center", gap: "var(--space-xs)" }}
            >
              {item.dot && <span className={item.dot} />}
              {item.label}
            </span>
            <span className="wb-stat-value" style={{ color: item.valueColor }}>
              {counts[item.key]}
            </span>
          </button>
        ))}
      </div>

      {exportNotice && (
        <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
          <RuneCallout
            tone="ok"
            description={exportNotice}
            onDismiss={() => setExportNotice(null)}
          />
        </div>
      )}

      {findings.length === 0 ? (
        <div className="wb-empty">
          <strong>No verified findings in this workspace</strong>
          <span>
            Findings appear here only after concrete proof-of-concept verification by the scanner or
            autonomous agent.
          </span>
          <button type="button" className="wb-btn wb-btn-primary" onClick={onStartLab}>
            Start Practice Lab
          </button>
        </div>
      ) : (
        <div className="wb-split-master">
          <div className="wb-pane wb-pane-right-border">
            <div ref={tableWrapRef} className="wb-scroll tern-table-wrap">
              <span ref={rowHoverSliderRef} aria-hidden="true" className="tern-row-hover-slider" />
              <span ref={rowSliderRef} aria-hidden="true" className="tern-row-slider" />
              <table className="wb-table" onMouseLeave={() => setHoveredId(null)}>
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
                      ref={(node) => {
                        if (node) {
                          rowRefs.current.set(f.id, node);
                        } else {
                          rowRefs.current.delete(f.id);
                        }
                      }}
                      className={selected?.id === f.id ? "selected" : ""}
                      onMouseEnter={() => setHoveredId(f.id)}
                      onClick={() => setSelectedId(f.id)}
                    >
                      <td
                        className="mono"
                        style={{ color: "var(--ink-muted)", whiteSpace: "nowrap" }}
                      >
                        {f.id}
                      </td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <span
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "var(--space-xs)",
                          }}
                        >
                          <span className={severityDotClass(f.severity)} />
                          {f.severity}
                        </span>
                      </td>
                      <td style={{ fontWeight: 500 }}>{f.title}</td>
                      <td style={{ color: "var(--ink-muted)", whiteSpace: "nowrap" }}>
                        {f.status}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div ref={detailPaneRef} className="wb-pane">
            {selected ? (
              <div
                className="wb-scroll"
                style={{
                  padding: "var(--space-md) var(--space-lg)",
                  display: "flex",
                  flexDirection: "column",
                  gap: "var(--space-sm)",
                }}
              >
                <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                  <div className="wb-toolbar-group">
                    <RuneBadge
                      variant={
                        selected.severity === "critical"
                          ? "danger"
                          : selected.severity === "high" || selected.severity === "medium"
                            ? "warn"
                            : "info"
                      }
                    >
                      <span className={severityDotClass(selected.severity)} />
                      {selected.severity}
                    </RuneBadge>
                    <RuneBadge variant="subtle" mono>
                      {selected.vulnClass}
                    </RuneBadge>
                    <RuneBadge variant={selected.status === "verified" ? "ok" : "neutral"}>
                      {selected.status}
                    </RuneBadge>
                  </div>
                  {selected.pocCurl && extractRequestFromPoc(selected.pocCurl) && (
                    <button
                      type="button"
                      className="wb-btn wb-btn-xs"
                      onClick={() => {
                        const req = extractRequestFromPoc(selected.pocCurl);
                        if (req) {
                          onOpenInRepeater(req.method, req.url);
                        }
                      }}
                    >
                      <ArrowRightUpIcon size={12} />
                      Open in Repeater
                    </button>
                  )}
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
                  <CodeViewer
                    code={selected.pocCurl}
                    language="bash"
                    label="Replayable PoC"
                    onPasteToTerminal={onSendToTerminal}
                  />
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
