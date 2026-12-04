import { useState } from "react";
import { ApprovalModal } from "./components/ApprovalModal";
import { DocsNotesPane } from "./components/DocsNotesPane";
import { DualGraphPane } from "./components/DualGraphPane";
import { MentorPane } from "./components/MentorPane";
import { PluginSidebar } from "./components/PluginSidebar";
import { TerminalPane } from "./components/TerminalPane";
import { TrafficPane } from "./components/TrafficPane";
import {
  INITIAL_ASSET_EDGES,
  INITIAL_ASSET_NODES,
  INITIAL_EXPLORATION_EDGES,
  INITIAL_EXPLORATION_NODES,
  invokeNative,
  LAB_SAMPLE_FINDINGS,
  LAB_SAMPLE_MENTOR,
  LAB_SAMPLE_TRAFFIC,
  STARTER_PLUGINS,
} from "./lib/ipc";
import type {
  AcpProvider,
  CenterTab,
  FindingItem,
  OperatingMode,
  PendingApproval,
  PluginItem,
} from "./lib/types";
import { formatScopeBadge, requiresApprovalForPlugin } from "./lib/workspace";
import { PaneErrorBoundary } from "./PaneErrorBoundary";

export function App() {
  const [scopeHosts, setScopeHosts] = useState<string[]>(["127.0.0.1:3000"]);
  const [mode, setMode] = useState<OperatingMode>("guided_learn");
  const [acpProvider, setAcpProvider] = useState<AcpProvider>("claude_code");
  const [activeTab, setActiveTab] = useState<CenterTab>("split");
  const [plugins, setPlugins] = useState<PluginItem[]>(STARTER_PLUGINS);
  const [activeGuide, setActiveGuide] = useState<PluginItem | null>(STARTER_PLUGINS[0] ?? null);
  const [notes, setNotes] = useState(
    "# lab-01 — Engagement Notes\n\n- Target: http://127.0.0.1:3000 (bundled local Practice Lab)\n- Observe `/api/invoices/101` vs `/api/invoices/102` for IDOR.\n",
  );
  const [pastedCommand, setPastedCommand] = useState<string | null>(null);
  const [findings] = useState<FindingItem[]>(LAB_SAMPLE_FINDINGS);
  const [approval, setApproval] = useState<PendingApproval | null>(null);
  const [labBanner, setLabBanner] = useState<string>("Local Practice Lab ready (zero Docker)");

  const handleToggleInstall = (plugin: PluginItem) => {
    if (!plugin.installed && requiresApprovalForPlugin(plugin)) {
      setApproval({
        pluginId: plugin.id,
        actionSummary: `Install & enable intrusive Tier-${plugin.tier} plugin '${plugin.name}'`,
        commandPreview: `penta plugin add ${plugin.id} --verify-sha256`,
        risk: plugin.risk,
        reason: "Intrusive offensive plugins always require explicit operator confirmation.",
      });
      return;
    }
    setPlugins((prev) =>
      prev.map((item) => (item.id === plugin.id ? { ...item, installed: !item.installed } : item)),
    );
  };

  const handleStartPracticeLab = async () => {
    const res = await invokeNative<{ base_url: string; scope_host: string }>("start_lab_session");
    if (res) {
      setScopeHosts([res.scope_host]);
      setLabBanner(`Practice Lab live at ${res.base_url}`);
    } else {
      setScopeHosts(["127.0.0.1:3000"]);
      setLabBanner("Practice Lab preview active at http://127.0.0.1:3000");
    }
  };

  return (
    <main
      style={{
        height: "100vh",
        display: "flex",
        flexDirection: "column",
        padding: "0.75rem",
        gap: "0.75rem",
      }}
    >
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          padding: "0.5rem 0.85rem",
          background: "#ffffff",
          border: "1px solid var(--penta-rule)",
          borderRadius: "6px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
          <strong style={{ color: "var(--penta-accent)", letterSpacing: "0.06em" }}>
            PENTA v0.1
          </strong>
          <span className="penta-pill">{formatScopeBadge(scopeHosts)}</span>
          <span style={{ fontSize: "11.5px", color: "var(--penta-muted)" }}>{labBanner}</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <select
            aria-label="Operating Mode"
            value={mode}
            onChange={(e) => setMode(e.target.value as OperatingMode)}
            style={{
              padding: "0.3rem 0.5rem",
              borderRadius: "5px",
              border: "1px solid var(--penta-rule-solid)",
              background: "#ffffff",
              fontSize: "12px",
            }}
          >
            <option value="manual_copilot">Manual + Copilot</option>
            <option value="guided_learn">Guided Learn</option>
            <option value="autonomous">Autonomous</option>
            <option value="acp_agent">ACP Agent Block</option>
          </select>
          <button
            type="button"
            className="penta-btn penta-btn-primary"
            onClick={() => void handleStartPracticeLab()}
          >
            1-Click Practice Lab
          </button>
        </div>
      </header>

      <section
        style={{
          flex: 1,
          minHeight: 0,
          display: "grid",
          gridTemplateColumns: "248px 1fr 300px",
          gap: "0.75rem",
        }}
      >
        <PaneErrorBoundary paneName="Plugin Sidebar">
          <PluginSidebar
            activeTab={activeTab}
            onSelectTab={setActiveTab}
            plugins={plugins}
            findingsCount={findings.length}
            trafficCount={LAB_SAMPLE_TRAFFIC.length}
            onSelectGuide={(p) => {
              setActiveGuide(p);
              setActiveTab("split");
            }}
            onToggleInstall={handleToggleInstall}
          />
        </PaneErrorBoundary>

        <PaneErrorBoundary paneName="Workspace Center">
          {activeTab === "split" && (
            <div
              style={{
                display: "grid",
                gridTemplateRows: "1fr 1fr",
                gap: "0.75rem",
                height: "100%",
              }}
            >
              <TerminalPane
                pastedCommand={pastedCommand}
                onConsumePaste={() => setPastedCommand(null)}
                onExecuteCommand={(cmd) => {
                  void invokeNative("evaluate_terminal_command", { command: cmd });
                }}
              />
              <DocsNotesPane
                notes={notes}
                onChangeNotes={setNotes}
                activeGuidePlugin={activeGuide}
              />
            </div>
          )}

          {activeTab === "graph" && (
            <DualGraphPane
              assetNodes={INITIAL_ASSET_NODES}
              assetEdges={INITIAL_ASSET_EDGES}
              explorationNodes={INITIAL_EXPLORATION_NODES}
              explorationEdges={INITIAL_EXPLORATION_EDGES}
            />
          )}

          {activeTab === "traffic" && <TrafficPane exchanges={LAB_SAMPLE_TRAFFIC} />}

          {activeTab === "findings" && (
            <div
              style={{
                height: "100%",
                overflow: "auto",
                display: "flex",
                flexDirection: "column",
                gap: "0.75rem",
              }}
            >
              {findings.map((f) => (
                <article
                  key={f.id}
                  style={{
                    background: "#ffffff",
                    border: "1px solid var(--penta-rule)",
                    borderRadius: "6px",
                    padding: "1rem",
                    display: "flex",
                    flexDirection: "column",
                    gap: "0.45rem",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                    }}
                  >
                    <strong>
                      {f.id} — {f.title}
                    </strong>
                    <span className="penta-pill penta-pill-accent">
                      {f.severity} · {f.status}
                    </span>
                  </div>
                  <div
                    style={{
                      fontSize: "11px",
                      color: "var(--penta-soft)",
                      fontFamily: "var(--penta-mono)",
                    }}
                  >
                    {f.vulnClass} · {f.assetId}
                  </div>
                  <p style={{ fontSize: "12px", color: "var(--penta-muted)" }}>{f.summary}</p>
                  <pre
                    style={{
                      padding: "0.5rem",
                      background: "var(--penta-paper-2)",
                      borderRadius: "4px",
                      fontFamily: "var(--penta-mono)",
                      fontSize: "11px",
                      overflowX: "auto",
                    }}
                  >
                    {f.pocCurl}
                  </pre>
                  <div>
                    <button
                      type="button"
                      className="penta-btn penta-btn-accent-ghost"
                      onClick={() => {
                        setPastedCommand(f.pocCurl);
                        setActiveTab("split");
                      }}
                    >
                      Send PoC to Terminal
                    </button>
                  </div>
                </article>
              ))}
            </div>
          )}
        </PaneErrorBoundary>

        <PaneErrorBoundary paneName="Mentor Lens">
          <MentorPane
            mode={mode}
            acpProvider={acpProvider}
            onChangeAcpProvider={setAcpProvider}
            cards={LAB_SAMPLE_MENTOR}
            onSendToTerminal={(cmd) => {
              setPastedCommand(cmd);
              setActiveTab("split");
            }}
          />
        </PaneErrorBoundary>
      </section>

      <ApprovalModal
        approval={approval}
        onDeny={() => setApproval(null)}
        onApprove={() => {
          if (approval) {
            const targetId = approval.pluginId;
            setPlugins((prev) =>
              prev.map((item) => (item.id === targetId ? { ...item, installed: true } : item)),
            );
          }
          setApproval(null);
        }}
      />
    </main>
  );
}
