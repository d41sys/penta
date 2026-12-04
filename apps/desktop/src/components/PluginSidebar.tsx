import { Check, Plus, Search, Trash2 } from "lucide-react";
import { useState } from "react";
import { MarkdownView } from "../lib/markdown";
import type { PluginItem } from "../lib/types";

interface Props {
  plugins: PluginItem[];
  activeGuide: PluginItem | null;
  onSelectGuide: (plugin: PluginItem) => void;
  onToggleInstall: (plugin: PluginItem) => void;
  onPasteToTerminal: (cmd: string) => void;
}

export function PluginSidebar({
  plugins,
  activeGuide,
  onSelectGuide,
  onToggleInstall,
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

  const installedCount = plugins.filter((p) => p.installed).length;
  const selected = activeGuide ?? visible[0] ?? null;

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      <div className="penta-subbar">
        <div className="penta-subbar-group">
          <span style={{ fontWeight: 600 }}>Just-in-time plugins</span>
          <span className="penta-tag">{installedCount} installed</span>
        </div>
        <div className="penta-subbar-group" style={{ width: "min(320px, 45%)" }}>
          <Search size={14} />
          <input
            aria-label="Filter plugins"
            className="penta-input"
            style={{ flex: 1 }}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search by tool or capability..."
          />
        </div>
      </div>

      <div className="penta-split-two">
        <div className="penta-pane penta-pane-bordered">
          <div style={{ flex: 1, overflow: "auto" }}>
            <table className="penta-table">
              <thead>
                <tr>
                  <th>Plugin</th>
                  <th>Tier</th>
                  <th>Risk</th>
                  <th>Summary</th>
                  <th>Action</th>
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
                        <div className="penta-mono" style={{ fontWeight: 600 }}>
                          {p.id}
                        </div>
                        <div style={{ fontSize: "var(--text-xs)", color: "var(--color-muted)" }}>
                          v{p.version}
                        </div>
                      </td>
                      <td className="num">Tier {p.tier}</td>
                      <td>
                        <span
                          className={
                            p.risk === "intrusive" ? "penta-tag penta-tag-accent" : "penta-tag"
                          }
                        >
                          {p.risk}
                        </span>
                      </td>
                      <td style={{ color: "var(--color-ink-2)" }}>{p.summary}</td>
                      <td>
                        <button
                          type="button"
                          className={
                            p.installed
                              ? "penta-btn penta-btn-sm"
                              : "penta-btn penta-btn-sm penta-btn-accent"
                          }
                          onClick={(e) => {
                            e.stopPropagation();
                            onToggleInstall(p);
                          }}
                        >
                          {p.installed ? (
                            <>
                              <Trash2 size={12} />
                              Remove
                            </>
                          ) : (
                            <>
                              <Plus size={12} />
                              Add
                            </>
                          )}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="penta-pane">
          <div className="penta-subbar">
            <span style={{ fontWeight: 600 }}>
              {selected ? `${selected.name} guide` : "Plugin guide"}
            </span>
            {selected?.installed && (
              <span className="penta-tag penta-tag-accent">
                <Check size={12} />
                Installed
              </span>
            )}
          </div>
          <div className="penta-pane-scroll">
            <MarkdownView
              markdown={
                selected
                  ? selected.guideMarkdown
                  : "# Plugin guides\n\nSelect any tool on the left to read its beginner guide without installing it."
              }
              onPasteCode={onPasteToTerminal}
            />
          </div>
        </div>
      </div>
    </div>
  );
}
