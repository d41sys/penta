import { PaneErrorBoundary } from "./PaneErrorBoundary";

export function formatScopeBadge(hosts: readonly string[]): string {
  if (hosts.length === 0) {
    return "Scope: Locked (fail-closed)";
  }
  return `Scope: ${hosts.join(", ")}`;
}

export function App() {
  const scope = formatScopeBadge(["127.0.0.1:3000"]);

  return (
    <main
      style={{
        minHeight: "100vh",
        background: "#f8fafc",
        color: "#1e293b",
        fontFamily: "system-ui, sans-serif",
        padding: "1.5rem",
      }}
    >
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          borderBottom: "1px solid rgba(30,41,59,0.12)",
          paddingBottom: "0.75rem",
          marginBottom: "1.25rem",
        }}
      >
        <strong style={{ color: "#1d4ed8", letterSpacing: "0.04em" }}>PENTA v0.1</strong>
        <span style={{ fontSize: "0.85rem", color: "#475569" }}>{scope}</span>
      </header>

      <section
        style={{
          display: "grid",
          gridTemplateColumns: "240px 1fr 300px",
          gap: "1rem",
        }}
      >
        <PaneErrorBoundary paneName="Plugins">
          <aside
            style={{
              background: "#ffffff",
              border: "1px solid rgba(30,41,59,0.12)",
              borderRadius: "6px",
              padding: "1rem",
            }}
          >
            <h2 style={{ fontSize: "0.9rem", marginBottom: "0.5rem" }}>Installed Plugins (0)</h2>
            <p style={{ fontSize: "0.8rem", color: "#475569" }}>
              Zero bloat by default. Tier-0 HTTP/Proxy is ready; install plugins only when your
              target calls for them.
            </p>
          </aside>
        </PaneErrorBoundary>

        <PaneErrorBoundary paneName="Workspace">
          <div
            style={{
              background: "#ffffff",
              border: "1px solid rgba(30,41,59,0.12)",
              borderRadius: "6px",
              padding: "1rem",
            }}
          >
            <h2 style={{ fontSize: "0.9rem", marginBottom: "0.5rem" }}>
              Terminal · Traffic · Dual Graph · Notes
            </h2>
            <p style={{ fontSize: "0.8rem", color: "#475569" }}>
              Split-pane workspace shell backed by pure-Rust penta-core via Tauri v2 native IPC.
            </p>
          </div>
        </PaneErrorBoundary>

        <PaneErrorBoundary paneName="Mentor Lens">
          <aside
            style={{
              background: "#ffffff",
              border: "1px solid rgba(29,78,216,0.28)",
              borderRadius: "6px",
              padding: "1rem",
            }}
          >
            <h2 style={{ fontSize: "0.9rem", color: "#1d4ed8", marginBottom: "0.5rem" }}>
              Mentor Lens
            </h2>
            <p style={{ fontSize: "0.8rem", color: "#475569" }}>
              Inline explanations and annotated commands ready to send to your terminal.
            </p>
          </aside>
        </PaneErrorBoundary>
      </section>
    </main>
  );
}
