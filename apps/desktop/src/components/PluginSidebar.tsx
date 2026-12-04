import { useState } from "react";
import { MarkdownView } from "../lib/markdown";
import type { PluginItem } from "../lib/types";
import { SearchLensIcon, ShellBlockIcon } from "./PentaIcons";

interface Props {
  plugins: PluginItem[];
  activeGuide: PluginItem | null;
  onSelectGuide: (plugin: PluginItem) => void;
  onRequestInstall: (plugin: PluginItem) => void;
  onPasteToTerminal: (cmd: string) => void;
}

type ToolFilter = "all" | "installed" | "tier1";

export function PluginSidebar({
  plugins,
  activeGuide,
  onSelectGuide,
  onRequestInstall,
  onPasteToTerminal,
}: Props) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<ToolFilter>("all");
  const q = query.trim().toLowerCase();

  const visible = plugins.filter((p) => {
    if (filter === "installed" && !p.installed) {
      return false;
    }
    if (filter === "tier1" && p.tier !== 1) {
      return false;
    }
    if (!q) {
      return true;
    }
    return (
      p.id.toLowerCase().includes(q) ||
      p.summary.toLowerCase().includes(q) ||
      p.capabilities.some((c) => c.toLowerCase().includes(q))
    );
  });

  const detectedCount = plugins.filter((p) => p.installed).length;
  const selected = visible.find((p) => p.id === activeGuide?.id) ?? visible[0] ?? null;

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" style={{ flex: 1, minWidth: 200 }}>
          <SearchLensIcon
            size={14}
            strokeWidth={1.6}
            style={{ color: "var(--ink-muted)", flexShrink: 0 }}
          />
          <input
            aria-label="Filter plugins"
            className="wb-input"
            style={{ flex: 1, maxWidth: 280 }}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter tools or capabilities…"
          />
          <div className="wb-toolbar-group" style={{ gap: 2 }}>
            {(
              [
                { id: "all", label: "All" },
                { id: "installed", label: `On PATH (${detectedCount})` },
                { id: "tier1", label: "Tier 1" },
              ] as const
            ).map((chip) => (
              <button
                key={chip.id}
                type="button"
                className={`pro-chip ${filter === chip.id ? "active" : ""}`}
                onClick={() => setFilter(chip.id)}
              >
                {chip.label}
              </button>
            ))}
          </div>
        </div>
        <span className="wb-pill mono">
          {detectedCount}/{plugins.length} installed
        </span>
      </div>

      <div className="wb-split-master">
        <div className="wb-pane wb-pane-right-border">
          <div className="wb-scroll">
            <table className="wb-table">
              <thead>
                <tr>
                  <th>Tool</th>
                  <th>Risk</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {visible.map((p) => {
                  const isSelected = selected?.id === p.id;
                  return (
                    <tr
                      key={p.id}
                      className={isSelected ? "selected" : ""}
                      onClick={() => onSelectGuide(p)}
                    >
                      <td>
                        <div
                          className="mono"
                          style={{ fontWeight: 600, color: "var(--ink-bright)" }}
                        >
                          {p.id}
                        </div>
                        <div style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}>
                          {p.summary}
                        </div>
                      </td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <span className="wb-pill">{p.risk}</span>
                      </td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                          <span className={`wb-dot ${p.installed ? "ok" : ""}`} />
                          {p.installed ? "On PATH" : "Not found"}
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="wb-btn wb-btn-xs"
                          onClick={(e) => {
                            e.stopPropagation();
                            onRequestInstall(p);
                          }}
                        >
                          <ShellBlockIcon size={12} strokeWidth={1.6} />
                          Install cmd
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="wb-pane">
          <div className="wb-pane-header">
            <span>{selected ? `${selected.name} usage guide` : "Tool guide"}</span>
            {selected && (
              <div className="wb-toolbar-group">
                <span className="wb-pill mono">Tier {selected.tier}</span>
                <span className="wb-pill mono">v{selected.version}</span>
              </div>
            )}
          </div>
          <div className="wb-scroll" style={{ padding: "var(--space-md) var(--space-lg)" }}>
            <MarkdownView
              markdown={
                selected
                  ? selected.guideMarkdown
                  : "# Tools & Guides\n\nSelect a tool to read its guide and paste example commands into your active shell."
              }
              onPasteCode={onPasteToTerminal}
            />
          </div>
        </div>
      </div>
    </div>
  );
}
