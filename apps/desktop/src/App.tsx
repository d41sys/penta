import { useCallback, useEffect, useState } from "react";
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
  listenNative,
  STARTER_PLUGINS,
} from "./lib/ipc";
import type {
  AcpProvider,
  CenterTab,
  FindingItem,
  OperatingMode,
  PendingApproval,
  PendingInterceptItem,
  PluginItem,
  TrafficExchangeItem,
} from "./lib/types";
import { formatScopeBadge, requiresApprovalForPlugin } from "./lib/workspace";
import { PaneErrorBoundary } from "./PaneErrorBoundary";

interface NativeTrafficDetail {
  record: {
    id: number;
    method: string;
    host: string;
    path: string;
    status_code: number;
    request_headers_json: string;
    response_headers_json: string;
  };
  request_body: string;
  response_body: string;
}

interface NativeFinding {
  id: string;
  title: string;
  severity: string;
  vuln_class: string;
  status: string;
  asset_id?: string | null;
  summary: string;
  poc_script?: string | null;
}

export function App() {
  const [scopeHosts, setScopeHosts] = useState<string[]>(["127.0.0.1:3000"]);
  const [labBaseUrl, setLabBaseUrl] = useState<string>("http://127.0.0.1:3000");
  const [mode, setMode] = useState<OperatingMode>("guided_learn");
  const [acpProvider, setAcpProvider] = useState<AcpProvider>("claude_code");
  const [activeTab, setActiveTab] = useState<CenterTab>("split");
  const [plugins, setPlugins] = useState<PluginItem[]>(STARTER_PLUGINS);
  const [activeGuide, setActiveGuide] = useState<PluginItem | null>(STARTER_PLUGINS[0] ?? null);
  const [notes, setNotes] = useState(
    "# lab-01 — Engagement Notes\n\n- Target: http://127.0.0.1:3000 (bundled local Practice Lab)\n- Observe `/api/invoices/101` vs `/api/invoices/102` for IDOR.\n",
  );
  const [pastedCommand, setPastedCommand] = useState<string | null>(null);
  const [exchanges, setExchanges] = useState<TrafficExchangeItem[]>(LAB_SAMPLE_TRAFFIC);
  const [findings, setFindings] = useState<FindingItem[]>(LAB_SAMPLE_FINDINGS);
  const [pendingIntercepts, setPendingIntercepts] = useState<PendingInterceptItem[]>([]);
  const [interceptEnabled, setInterceptEnabled] = useState(false);
  const [proxyAddr, setProxyAddr] = useState<string | null>(null);
  const [approval, setApproval] = useState<PendingApproval | null>(null);
  const [labBanner, setLabBanner] = useState<string>("Local Practice Lab ready (zero Docker)");

  const refreshLiveWorkspace = useCallback(async () => {
    const [rawTraffic, rawFindings, rawIntercepts] = await Promise.all([
      invokeNative<NativeTrafficDetail[]>("list_traffic", { limit: 200 }),
      invokeNative<NativeFinding[]>("list_findings"),
      invokeNative<PendingInterceptItem[]>("list_pending_intercepts"),
    ]);
    if (rawTraffic && rawTraffic.length > 0) {
      setExchanges(
        rawTraffic.map((item) => ({
          id: item.record.id,
          method: item.record.method,
          host: item.record.host,
          path: item.record.path,
          statusCode: item.record.status_code,
          requestRaw: `${item.record.method} ${item.record.path}\n${item.record.request_headers_json}\n\n${item.request_body}`,
          responseRaw: `HTTP ${item.record.status_code}\n${item.record.response_headers_json}\n\n${item.response_body}`,
        })),
      );
    }
    if (rawFindings && rawFindings.length > 0) {
      setFindings(
        rawFindings.map((f) => ({
          id: f.id,
          title: f.title,
          severity:
            f.severity === "critical" ||
            f.severity === "high" ||
            f.severity === "medium" ||
            f.severity === "low"
              ? f.severity
              : "medium",
          vulnClass: f.vuln_class,
          status: f.status === "verified" ? "verified" : "candidate",
          assetId: f.asset_id ?? "unassigned",
          summary: f.summary,
          pocCurl: f.poc_script ?? "",
        })),
      );
    }
    if (rawIntercepts) {
      setPendingIntercepts(rawIntercepts);
    }
  }, []);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;
    void (async () => {
      unlisten = await listenNative("penta://event", () => {
        if (active) {
          void refreshLiveWorkspace();
        }
      });
    })();
    return () => {
      active = false;
      unlisten?.();
    };
  }, [refreshLiveWorkspace]);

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
      setLabBaseUrl(res.base_url);
      setLabBanner(`Practice Lab live at ${res.base_url}`);
    } else {
      setScopeHosts(["127.0.0.1:3000"]);
      setLabBaseUrl("http://127.0.0.1:3000");
      setLabBanner("Practice Lab preview active at http://127.0.0.1:3000");
    }
  };

  const handleStartProxy = async () => {
    const res = await invokeNative<{ listen_addr: string }>("start_proxy_session", {
      listenAddr: "127.0.0.1:8788",
    });
    if (res) {
      setProxyAddr(res.listen_addr);
      setLabBanner(`MITM Proxy listening on http://${res.listen_addr}`);
    } else {
      setProxyAddr("127.0.0.1:8788");
      setLabBanner("MITM Proxy preview mode (127.0.0.1:8788)");
    }
  };

  const handleRunAssessment = async () => {
    const scopeHost = scopeHosts[0] ?? "127.0.0.1:3000";
    const res = await invokeNative<{ verified_findings: NativeFinding[] }>("run_lab_assessment", {
      baseUrl: labBaseUrl,
      scopeHost,
    });
    if (res) {
      setLabBanner(`Verified ${res.verified_findings.length} finding(s) via PoC Verifier Gate`);
      await refreshLiveWorkspace();
      setActiveTab("findings");
    } else {
      setLabBanner("Assessment preview: 2 verified lab findings ready");
      setActiveTab("findings");
    }
  };

  const handleToggleIntercept = async (enabled: boolean) => {
    setInterceptEnabled(enabled);
    await invokeNative("set_intercept_enabled", { enabled });
    await refreshLiveWorkspace();
  };

  const handleResolveIntercept = async (id: number, action: "forward" | "drop") => {
    const resolution =
      action === "forward"
        ? { action: "forward" }
        : { action: "drop", status_code: 499, reason: "Dropped from Penta Desktop" };
    await invokeNative("resolve_intercept", { id, resolution });
    await refreshLiveWorkspace();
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
            PENTA v0.2
          </strong>
          <span className="penta-pill">{formatScopeBadge(scopeHosts)}</span>
          {proxyAddr && <span className="penta-pill penta-pill-accent">PROXY {proxyAddr}</span>}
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
          <button type="button" className="penta-btn" onClick={() => void handleStartProxy()}>
            Start Proxy
          </button>
          <button type="button" className="penta-btn" onClick={() => void handleRunAssessment()}>
            Run Assessment
          </button>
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
            trafficCount={exchanges.length}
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

          {activeTab === "traffic" && (
            <TrafficPane
              exchanges={exchanges}
              pendingIntercepts={pendingIntercepts}
              interceptEnabled={interceptEnabled}
              onToggleIntercept={(enabled) => void handleToggleIntercept(enabled)}
              onResolveIntercept={(id, action) => void handleResolveIntercept(id, action)}
              onRefreshTraffic={() => void refreshLiveWorkspace()}
            />
          )}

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
