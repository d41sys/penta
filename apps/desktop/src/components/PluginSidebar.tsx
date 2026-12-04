import {
  Activity,
  BookOpen,
  Check,
  GitBranch,
  Plus,
  Search,
  Settings,
  ShieldCheck,
  Terminal,
  Trash2,
} from "lucide-react";
import { useState } from "react";
import type { CenterTab, PluginItem } from "../lib/types";

interface Props {
  activeTab: CenterTab;
  onSelectTab: (tab: CenterTab) => void;
  plugins: PluginItem[];
  findingsCount: number;
  trafficCount: number;
  interceptCount: number;
  onSelectGuide: (plugin: PluginItem) => void;
  onToggleInstall: (plugin: PluginItem) => void;
}

export function PluginSidebar({
  activeTab,
  onSelectTab,
  plugins,
  findingsCount,
  trafficCount,
  interceptCount,
  onSelectGuide,
  onToggleInstall,
}: Props) {
  const [pluginFilter, setPluginFilter] = useState("");
  const q = pluginFilter.trim().toLowerCase();
  const filtered = q
    ? plugins.filter(
        (p) =>
          p.id.toLowerCase().includes(q) ||
          p.summary.toLowerCase().includes(q) ||
          p.capabilities.some((c) => c.toLowerCase().includes(q)),
      )
    : plugins;
  const installed = filtered.filter((p) => p.installed);
  const suggested = filtered.filter((p) => !p.installed);

  return (
    <aside className="penta-sidebar">
      <nav className="penta-nav" aria-label="Workspace Views">
        <button
          type="button"
          className={`penta-nav-item ${activeTab === "split" ? "active" : ""}`}
          onClick={() => onSelectTab("split")}
        >
          <span className="penta-nav-label">
            <Terminal size={15} strokeWidth={1.75} />
            Terminal + Docs
          </span>
        </button>

        <button
          type="button"
          className={`penta-nav-item ${activeTab === "graph" ? "active" : ""}`}
          onClick={() => onSelectTab("graph")}
        >
          <span className="penta-nav-label">
            <GitBranch size={15} strokeWidth={1.75} />
            Dual Graph
          </span>
        </button>

        <button
          type="button"
          className={`penta-nav-item ${activeTab === "traffic" ? "active" : ""}`}
          onClick={() => onSelectTab("traffic")}
        >
          <span className="penta-nav-label">
            <Activity size={15} strokeWidth={1.75} />
            MITM Proxy
          </span>
          <span className="penta-nav-count">
            {interceptCount > 0 ? `${interceptCount} held` : trafficCount}
          </span>
        </button>

        <button
          type="button"
          className={`penta-nav-item ${activeTab === "findings" ? "active" : ""}`}
          onClick={() => onSelectTab("findings")}
        >
          <span className="penta-nav-label">
            <ShieldCheck size={15} strokeWidth={1.75} />
            Findings
          </span>
          <span className="penta-nav-count">{findingsCount}</span>
        </button>

        <button
          type="button"
          className={`penta-nav-item ${activeTab === "settings" ? "active" : ""}`}
          onClick={() => onSelectTab("settings")}
        >
          <span className="penta-nav-label">
            <Settings size={15} strokeWidth={1.75} />
            Scope & Vault
          </span>
        </button>
      </nav>

      <div
        style={{
          padding: "0.6rem 0.65rem 0.4rem",
          borderBottom: "1px solid var(--penta-rule)",
          display: "flex",
          alignItems: "center",
          gap: "0.4rem",
        }}
      >
        <Search size={13} color="var(--penta-soft)" />
        <input
          aria-label="Filter JIT plugins"
          value={pluginFilter}
          onChange={(e) => setPluginFilter(e.target.value)}
          placeholder="Filter JIT plugins..."
          className="penta-input"
          style={{ flex: 1, height: "25px", fontSize: "11.5px" }}
        />
      </div>

      <div
        style={{
          flex: 1,
          overflow: "auto",
          padding: "0.65rem",
          display: "flex",
          flexDirection: "column",
          gap: "0.85rem",
        }}
      >
        <div>
          <div className="penta-section-heading" style={{ marginBottom: "0.4rem" }}>
            Installed ({installed.length})
          </div>
          {installed.length === 0 ? (
            <p style={{ fontSize: "11.5px", color: "var(--penta-soft)", lineHeight: 1.45 }}>
              0 installed — zero bloat by default. Tier-0 HTTP prober and MITM proxy are built in.
            </p>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "0.35rem" }}>
              {installed.map((p) => (
                <div
                  key={p.id}
                  style={{
                    padding: "0.45rem 0.55rem",
                    borderRadius: "5px",
                    border: "1px solid var(--penta-accent-border)",
                    background: "var(--penta-accent-tint)",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: "0.35rem",
                  }}
                >
                  <span
                    className="penta-mono"
                    style={{
                      fontSize: "11.5px",
                      fontWeight: 600,
                      color: "var(--penta-accent)",
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "0.3rem",
                    }}
                  >
                    <Check size={12} />
                    {p.id}
                  </span>
                  <div style={{ display: "flex", gap: "0.25rem" }}>
                    <button
                      type="button"
                      className="penta-btn penta-btn-sm penta-btn-ghost"
                      title="Read Guide"
                      onClick={() => onSelectGuide(p)}
                    >
                      <BookOpen size={12} />
                    </button>
                    <button
                      type="button"
                      className="penta-btn penta-btn-sm penta-btn-ghost"
                      title="Remove Plugin"
                      onClick={() => onToggleInstall(p)}
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div style={{ borderTop: "1px solid var(--penta-rule)", paddingTop: "0.7rem" }}>
          <div className="penta-section-heading" style={{ marginBottom: "0.45rem" }}>
            JIT Catalog ({suggested.length})
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: "0.45rem" }}>
            {suggested.map((p) => (
              <div
                key={p.id}
                style={{
                  padding: "0.55rem",
                  borderRadius: "6px",
                  border: "1px solid var(--penta-rule)",
                  background: "var(--penta-paper)",
                  display: "flex",
                  flexDirection: "column",
                  gap: "0.35rem",
                }}
              >
                <div
                  style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}
                >
                  <strong className="penta-mono" style={{ fontSize: "11.5px" }}>
                    {p.id}
                  </strong>
                  <span
                    className={
                      p.risk === "intrusive" ? "penta-pill penta-pill-accent" : "penta-pill"
                    }
                  >
                    T{p.tier} · {p.risk}
                  </span>
                </div>
                <p style={{ fontSize: "11px", color: "var(--penta-muted)", lineHeight: 1.4 }}>
                  {p.summary}
                </p>
                <div style={{ display: "flex", gap: "0.35rem", marginTop: "0.1rem" }}>
                  <button
                    type="button"
                    className="penta-btn penta-btn-sm"
                    style={{ flex: 1 }}
                    onClick={() => onSelectGuide(p)}
                  >
                    <BookOpen size={12} />
                    Guide
                  </button>
                  <button
                    type="button"
                    className="penta-btn penta-btn-sm penta-btn-accent-ghost"
                    style={{ flex: 1 }}
                    onClick={() => onToggleInstall(p)}
                  >
                    <Plus size={12} />
                    Add
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </aside>
  );
}
