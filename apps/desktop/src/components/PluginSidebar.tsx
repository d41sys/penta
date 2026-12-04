import type { CenterTab, PluginItem } from "../lib/types";

interface Props {
  activeTab: CenterTab;
  onSelectTab: (tab: CenterTab) => void;
  plugins: PluginItem[];
  findingsCount: number;
  trafficCount: number;
  onSelectGuide: (plugin: PluginItem) => void;
  onToggleInstall: (plugin: PluginItem) => void;
}

export function PluginSidebar({
  activeTab,
  onSelectTab,
  plugins,
  findingsCount,
  trafficCount,
  onSelectGuide,
  onToggleInstall,
}: Props) {
  const installed = plugins.filter((p) => p.installed);
  const suggested = plugins.filter((p) => !p.installed);

  return (
    <aside
      style={{
        display: "flex",
        flexDirection: "column",
        gap: "0.85rem",
        height: "100%",
        overflow: "auto",
        background: "#ffffff",
        border: "1px solid var(--penta-rule)",
        borderRadius: "6px",
        padding: "0.85rem",
      }}
    >
      <nav style={{ display: "flex", flexDirection: "column", gap: "0.35rem" }}>
        <button
          type="button"
          className={`penta-btn ${activeTab === "split" ? "penta-btn-accent-ghost" : ""}`}
          onClick={() => onSelectTab("split")}
        >
          Terminal + Docs
        </button>
        <button
          type="button"
          className={`penta-btn ${activeTab === "graph" ? "penta-btn-accent-ghost" : ""}`}
          onClick={() => onSelectTab("graph")}
        >
          Dual Graph
        </button>
        <button
          type="button"
          className={`penta-btn ${activeTab === "traffic" ? "penta-btn-accent-ghost" : ""}`}
          onClick={() => onSelectTab("traffic")}
        >
          MITM Traffic ({trafficCount})
        </button>
        <button
          type="button"
          className={`penta-btn ${activeTab === "findings" ? "penta-btn-accent-ghost" : ""}`}
          onClick={() => onSelectTab("findings")}
        >
          Verified Findings ({findingsCount})
        </button>
      </nav>

      <div style={{ borderTop: "1px solid var(--penta-rule)", paddingTop: "0.75rem" }}>
        <div
          style={{
            fontSize: "11px",
            fontWeight: 600,
            color: "var(--penta-soft)",
            marginBottom: "0.4rem",
          }}
        >
          INSTALLED PLUGINS ({installed.length})
        </div>
        {installed.length === 0 ? (
          <p style={{ fontSize: "11.5px", color: "var(--penta-muted)" }}>
            0 installed — zero bloat by default. Tier-0 HTTP/Proxy is active.
          </p>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.4rem" }}>
            {installed.map((p) => (
              <div
                key={p.id}
                style={{
                  padding: "0.45rem",
                  borderRadius: "5px",
                  border: "1px solid var(--penta-rule)",
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                }}
              >
                <span style={{ fontFamily: "var(--penta-mono)", fontSize: "11px" }}>{p.id}</span>
                <div style={{ display: "flex", gap: "0.25rem" }}>
                  <button type="button" className="penta-btn" onClick={() => onSelectGuide(p)}>
                    Guide
                  </button>
                  <button type="button" className="penta-btn" onClick={() => onToggleInstall(p)}>
                    Remove
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div style={{ borderTop: "1px solid var(--penta-rule)", paddingTop: "0.75rem" }}>
        <div
          style={{
            fontSize: "11px",
            fontWeight: 600,
            color: "var(--penta-soft)",
            marginBottom: "0.4rem",
          }}
        >
          JIT SUGGESTED ({suggested.length})
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem" }}>
          {suggested.map((p) => (
            <div
              key={p.id}
              style={{
                padding: "0.5rem",
                borderRadius: "5px",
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
                <strong style={{ fontFamily: "var(--penta-mono)", fontSize: "11.5px" }}>
                  {p.id}
                </strong>
                <span className="penta-pill">
                  T{p.tier} · {p.risk}
                </span>
              </div>
              <p style={{ fontSize: "11px", color: "var(--penta-muted)" }}>{p.summary}</p>
              <div style={{ display: "flex", gap: "0.35rem" }}>
                <button type="button" className="penta-btn" onClick={() => onSelectGuide(p)}>
                  Read Guide
                </button>
                <button
                  type="button"
                  className="penta-btn penta-btn-accent-ghost"
                  onClick={() => onToggleInstall(p)}
                >
                  + Add
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </aside>
  );
}
