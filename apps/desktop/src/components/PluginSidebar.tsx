import { Search, Terminal } from "lucide-react";
import { useState } from "react";
import { MarkdownView } from "../lib/markdown";
import type { PluginItem } from "../lib/types";

interface Props {
  plugins: PluginItem[];
  activeGuide: PluginItem | null;
  onSelectGuide: (plugin: PluginItem) => void;
  onRequestInstall: (plugin: PluginItem) => void;
  onPasteToTerminal: (cmd: string) => void;
}

export function PluginSidebar({
  plugins,
  activeGuide,
  onSelectGuide,
  onRequestInstall,
  onPasteToTerminal,
}: Props) {
  const [query, setQuery] = useState("");
  const q = query.trim().toLowerCase();
  const visible = q
    ? plugins.filter(
        (p) =>
          p.id.toLowerCase().includes(q) ||
          p.summary.toLowerCase().includes(q) ||
          p.capabilities.some((c) => c.toLowerCase().includes(q)),
      )
    : plugins;

  const detectedCount = plugins.filter((p) => p.installed).length;
  const selected = visible.find((p) => p.id === activeGuide?.id) ?? visible[0] ?? null;

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <span className="wb-page-title">Tools & Guides</span>
          <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
            {detectedCount} detected on PATH
          </span>
        </div>
        <div className="wb-toolbar-group" style={{ width: "min(300px, 45%)" }}>
          <Search size={13} style={{ color: "var(--ink-muted)" }} />
          <input
            aria-label="Filter plugins"
            className="wb-input"
            style={{ flex: 1 }}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter tools or capabilities..."
          />
        </div>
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
                        <div className="mono" style={{ fontWeight: 600 }}>
                          {p.id}
                        </div>
                        <div style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}>
                          {p.summary}
                        </div>
                      </td>
                      <td style={{ whiteSpace: "nowrap" }}>{p.risk}</td>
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
                          <Terminal size={11} />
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
            <span>{selected ? `${selected.name} — Usage guide` : "Tool guide"}</span>
            {selected && (
              <span className="mono" style={{ fontWeight: 400, color: "var(--ink-muted)" }}>
                Tier {selected.tier} · v{selected.version}
              </span>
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
