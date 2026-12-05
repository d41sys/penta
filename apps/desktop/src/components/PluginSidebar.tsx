import { useRef, useState } from "react";
import { MarkdownView } from "../lib/markdown";
import type { PluginItem } from "../lib/types";
import { useDirectionalSlide, useFlipIndicator } from "../lib/useFlipSlide";
import { CodeSquareIcon, MagnifierIcon } from "./PentaIcons";
import { RuneBadge } from "./RunePrimitives";
import { SlidingChips } from "./SlidingChips";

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
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const tableWrapRef = useRef<HTMLDivElement | null>(null);
  const rowSliderRef = useRef<HTMLSpanElement | null>(null);
  const rowHoverSliderRef = useRef<HTMLSpanElement | null>(null);
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());
  const guideBodyRef = useRef<HTMLDivElement | null>(null);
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

  useFlipIndicator(tableWrapRef, rowSliderRef, {
    activeKey: selected ? `${filter}:${query}:${selected.id}` : null,
    getTarget: (el) => el.querySelector<HTMLElement>("tbody tr.selected"),
    duration: 260,
  });

  useFlipIndicator(tableWrapRef, rowHoverSliderRef, {
    activeKey: hoveredId && hoveredId !== selected?.id ? `${filter}:${query}:${hoveredId}` : null,
    getTarget: () => (hoveredId ? (rowRefs.current.get(hoveredId) ?? null) : null),
    duration: 190,
  });

  useDirectionalSlide(
    guideBodyRef,
    selected?.id ?? "",
    visible.map((p) => p.id),
    22,
    220,
  );

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" style={{ flex: 1, minWidth: 200 }}>
          <MagnifierIcon size={14} style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
          <input
            aria-label="Filter plugins"
            className="wb-input"
            style={{ flex: 1, maxWidth: 280 }}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter tools or capabilities…"
          />
          <SlidingChips activeKey={filter}>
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
          </SlidingChips>
        </div>
        <RuneBadge variant="subtle" mono>
          {detectedCount}/{plugins.length} installed
        </RuneBadge>
      </div>

      <div className="wb-split-master">
        <div className="wb-pane wb-pane-right-border">
          <div ref={tableWrapRef} className="wb-scroll tern-table-wrap">
            <span ref={rowHoverSliderRef} aria-hidden="true" className="tern-row-hover-slider" />
            <span ref={rowSliderRef} aria-hidden="true" className="tern-row-slider" />
            <table className="wb-table" onMouseLeave={() => setHoveredId(null)}>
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
                      ref={(node) => {
                        if (node) {
                          rowRefs.current.set(p.id, node);
                        } else {
                          rowRefs.current.delete(p.id);
                        }
                      }}
                      className={isSelected ? "selected" : ""}
                      onMouseEnter={() => setHoveredId(p.id)}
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
                        <RuneBadge
                          variant={
                            p.risk === "intrusive"
                              ? "danger"
                              : p.risk === "active"
                                ? "warn"
                                : "subtle"
                          }
                        >
                          {p.risk}
                        </RuneBadge>
                      </td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <span
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "var(--space-xs)",
                          }}
                        >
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
                          <CodeSquareIcon size={13} />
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
                <RuneBadge variant="subtle" mono>
                  Tier {selected.tier}
                </RuneBadge>
                <RuneBadge variant="neutral" mono>
                  v{selected.version}
                </RuneBadge>
              </div>
            )}
          </div>
          <div
            ref={guideBodyRef}
            className="wb-scroll"
            style={{ padding: "var(--space-md) var(--space-lg)" }}
          >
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
