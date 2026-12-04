import { FlaskConical, PanelRightClose, PanelRightOpen, Play, Radio, Shield } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { ApprovalModal } from "./components/ApprovalModal";
import { DocsNotesPane } from "./components/DocsNotesPane";
import { DualGraphPane } from "./components/DualGraphPane";
import { FindingsPane } from "./components/FindingsPane";
import { MentorPane } from "./components/MentorPane";
import { PluginSidebar } from "./components/PluginSidebar";
import { SettingsPane } from "./components/SettingsPane";
import { TerminalPane } from "./components/TerminalPane";
import { TrafficPane } from "./components/TrafficPane";
import {
  INITIAL_ASSET_EDGES,
  INITIAL_ASSET_NODES,
  INITIAL_EXPLORATION_EDGES,
  INITIAL_EXPLORATION_NODES,
  invokeNative,
  isTauriRuntime,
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
  GraphEdgeData,
  GraphNodeData,
  LlmConfig,
  MentorCardItem,
  OperatingMode,
  PendingApproval,
  PendingInterceptItem,
  PluginItem,
  RewriteRuleItem,
  TrafficExchangeItem,
  VaultRoleItem,
  WsFrameItem,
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

interface NativeDualGraphs {
  assets: {
    nodes: Array<{ id: string; kind: string; label: string; metadata: unknown }>;
    edges: Array<{ id: string; source: string; target: string; relation: string }>;
  };
  exploration: {
    nodes: Array<{
      id: string;
      kind: string;
      title: string;
      status: string;
      asset_anchor?: string;
    }>;
    edges: Array<{ id: string; source: string; target: string; relation: string }>;
  };
}

interface NativeMentorCard {
  concept_key: string;
  title: string;
  asvs_ref: string;
  what: string;
  why_now: string;
  try_in_terminal?: string | null;
}

interface NativeRegistryPlugin {
  id: string;
  name: string;
  version: string;
  summary: string;
  tier: number;
  risk: string;
  capabilities: string[];
  ephemeral_supported: boolean;
  guide_markdown: string;
}

export function App() {
  const native = isTauriRuntime();
  const [scopeHosts, setScopeHosts] = useState<string[]>(["127.0.0.1:3000"]);
  const [denyHosts, setDenyHosts] = useState<string[]>([]);
  const [allowLoopbackLab, setAllowLoopbackLab] = useState(true);
  const [labBaseUrl, setLabBaseUrl] = useState<string>("http://127.0.0.1:3000");
  const [mode, setMode] = useState<OperatingMode>("guided_learn");
  const [acpProvider, setAcpProvider] = useState<AcpProvider>("claude_code");
  const [activeTab, setActiveTab] = useState<CenterTab>("split");
  const [mentorOpen, setMentorOpen] = useState(true);

  const [plugins, setPlugins] = useState<PluginItem[]>(STARTER_PLUGINS);
  const [activeGuide, setActiveGuide] = useState<PluginItem | null>(STARTER_PLUGINS[0] ?? null);
  const [notes, setNotes] = useState(
    "# lab-01 — Engagement Notes\n\n- Target: `http://127.0.0.1:3000` (bundled local Practice Lab)\n- Test `/api/invoices/101` vs `/api/invoices/102` with Alice's token to verify **IDOR (CWE-639)**.\n",
  );
  const [notesSavedLabel, setNotesSavedLabel] = useState("Saved");
  const [pastedCommand, setPastedCommand] = useState<string | null>(null);

  const [exchanges, setExchanges] = useState<TrafficExchangeItem[]>(LAB_SAMPLE_TRAFFIC);
  const [findings, setFindings] = useState<FindingItem[]>(LAB_SAMPLE_FINDINGS);
  const [mentorCards, setMentorCards] = useState<MentorCardItem[]>(LAB_SAMPLE_MENTOR);
  const [assetNodes, setAssetNodes] = useState<GraphNodeData[]>(INITIAL_ASSET_NODES);
  const [assetEdges, setAssetEdges] = useState<GraphEdgeData[]>(INITIAL_ASSET_EDGES);
  const [explorationNodes, setExplorationNodes] =
    useState<GraphNodeData[]>(INITIAL_EXPLORATION_NODES);
  const [explorationEdges, setExplorationEdges] =
    useState<GraphEdgeData[]>(INITIAL_EXPLORATION_EDGES);

  const [pendingIntercepts, setPendingIntercepts] = useState<PendingInterceptItem[]>([]);
  const [rewriteRules, setRewriteRules] = useState<RewriteRuleItem[]>([]);
  const [wsFrames, setWsFrames] = useState<WsFrameItem[]>([]);
  const [vaultRoles, setVaultRoles] = useState<VaultRoleItem[]>([
    { id: "role-user_a", role: "user_a", header_name: "Authorization" },
    { id: "role-user_b", role: "user_b", header_name: "Authorization" },
  ]);
  const [llmConfig, setLlmConfig] = useState<LlmConfig>({
    provider: "ollama",
    baseUrl: "http://127.0.0.1:11434/v1/chat/completions",
    model: "llama3.1",
    apiKey: "",
  });

  const [interceptEnabled, setInterceptEnabled] = useState(false);
  const [proxyAddr, setProxyAddr] = useState<string | null>(null);
  const [assessmentBusy, setAssessmentBusy] = useState(false);
  const [approval, setApproval] = useState<PendingApproval | null>(null);
  const [statusNote, setStatusNote] = useState<string>(
    native
      ? "Native Rust runtime ready — click 1-Click Practice Lab to begin"
      : "Browser Preview mode — run npm run tauri:dev for full native Rust PTY & Proxy",
  );

  const refreshLiveWorkspace = useCallback(async () => {
    const [rawTraffic, rawFindings, rawIntercepts, rawGraphs, rawMentor, rawRules, rawWs] =
      await Promise.all([
        invokeNative<NativeTrafficDetail[]>("list_traffic", { limit: 200 }),
        invokeNative<NativeFinding[]>("list_findings"),
        invokeNative<PendingInterceptItem[]>("list_pending_intercepts"),
        invokeNative<NativeDualGraphs>("load_dual_graphs"),
        invokeNative<NativeMentorCard[]>("latest_mentor_cards"),
        invokeNative<RewriteRuleItem[]>("list_rewrite_rules"),
        invokeNative<WsFrameItem[]>("list_ws_frames", { limit: 200 }),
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
    if (rawGraphs) {
      if (rawGraphs.assets.nodes.length > 0) {
        setAssetNodes(
          rawGraphs.assets.nodes.map((n, idx) => ({
            id: n.id,
            label: n.label,
            kind: n.kind.toUpperCase(),
            focal: idx === 0 || n.kind.toLowerCase() === "origin",
            metadata: JSON.stringify(n.metadata, null, 2),
          })),
        );
        setAssetEdges(
          rawGraphs.assets.edges.map((e) => ({
            id: e.id,
            source: e.source,
            target: e.target,
            label: e.relation,
          })),
        );
      }
      if (rawGraphs.exploration.nodes.length > 0) {
        setExplorationNodes(
          rawGraphs.exploration.nodes.map((n) => ({
            id: n.id,
            label: n.title,
            kind: n.kind.toUpperCase(),
            focal: n.kind.toLowerCase() === "goal" || n.kind.toLowerCase() === "finding",
            metadata: `status: ${n.status}${n.asset_anchor ? `\nanchor: ${n.asset_anchor}` : ""}`,
          })),
        );
        setExplorationEdges(
          rawGraphs.exploration.edges.map((e) => ({
            id: e.id,
            source: e.source,
            target: e.target,
            label: e.relation,
          })),
        );
      }
    }
    if (rawMentor && rawMentor.length > 0) {
      setMentorCards(
        rawMentor.map((c) => ({
          conceptKey: c.concept_key,
          title: c.title,
          asvsRef: c.asvs_ref,
          what: c.what,
          whyNow: c.why_now,
          tryInTerminal: c.try_in_terminal ?? undefined,
        })),
      );
    }
    if (rawRules) {
      setRewriteRules(rawRules);
    }
    if (rawWs) {
      setWsFrames(rawWs);
    }
  }, []);

  // Bootstrap workspace state + registry plugins + live event subscription on mount
  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;

    void (async () => {
      if (isTauriRuntime()) {
        const [loadedNotes, regPlugins] = await Promise.all([
          invokeNative<string>("load_notes"),
          invokeNative<NativeRegistryPlugin[]>("list_registry_plugins"),
        ]);
        if (active && loadedNotes) {
          setNotes(loadedNotes);
        }
        if (active && regPlugins && regPlugins.length > 0) {
          const mapped: PluginItem[] = regPlugins.map((p) => ({
            id: p.id,
            name: p.name,
            version: p.version,
            summary: p.summary,
            tier: p.tier === 2 ? 2 : 1,
            risk:
              p.risk === "intrusive" || p.risk === "active" || p.risk === "passive"
                ? p.risk
                : "passive",
            capabilities: p.capabilities,
            guideMarkdown: p.guide_markdown,
            installed: false,
            ephemeralSupported: p.ephemeral_supported,
          }));
          setPlugins(mapped);
          setActiveGuide(mapped[0] ?? null);
        }
        await refreshLiveWorkspace();
      }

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
        actionSummary: `Enable intrusive Tier-${plugin.tier} plugin '${plugin.name}'`,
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
      setAllowLoopbackLab(true);
      setLabBaseUrl(res.base_url);
      setStatusNote(`Practice Lab live at ${res.base_url} (loopback only, Alice & Bob vaulted)`);
      const roles = await invokeNative<VaultRoleItem[]>("list_vault_roles");
      if (roles) {
        setVaultRoles(roles);
      }
      await refreshLiveWorkspace();
    } else {
      setScopeHosts(["127.0.0.1:3000"]);
      setLabBaseUrl("http://127.0.0.1:3000");
      setStatusNote("Practice Lab active in Browser Preview at http://127.0.0.1:3000");
    }
  };

  const handleToggleProxy = async () => {
    if (proxyAddr) {
      await invokeNative("stop_proxy_session");
      setProxyAddr(null);
      setInterceptEnabled(false);
      setStatusNote("MITM Proxy stopped");
      return;
    }
    try {
      const res = await invokeNative<{ listen_addr: string }>("start_proxy_session", {
        listenAddr: "127.0.0.1:8788",
      });
      if (res) {
        setProxyAddr(res.listen_addr);
        setStatusNote(`MITM Proxy listening on http://${res.listen_addr}`);
      } else {
        setProxyAddr("127.0.0.1:8788");
        setStatusNote("MITM Proxy preview active on 127.0.0.1:8788");
      }
    } catch (err) {
      setStatusNote(`Proxy start error: ${String(err)}`);
    }
  };

  const handleRunAssessment = async () => {
    setAssessmentBusy(true);
    try {
      const scopeHost = scopeHosts[0] ?? "127.0.0.1:3000";
      const res = await invokeNative<{ verified_findings: NativeFinding[] }>("run_lab_assessment", {
        baseUrl: labBaseUrl,
        scopeHost,
      });
      if (res) {
        setStatusNote(
          `2-phase assessment complete: ${res.verified_findings.length} verified finding(s) passed PoC Verifier Gate`,
        );
        await refreshLiveWorkspace();
        setActiveTab("findings");
      } else {
        setStatusNote("Preview assessment complete: 2 verified lab findings ready");
        setActiveTab("findings");
      }
    } catch (err) {
      setStatusNote(`Assessment error: ${String(err)}`);
    } finally {
      setAssessmentBusy(false);
    }
  };

  const handleSaveNotes = async () => {
    await invokeNative("save_notes", { content: notes });
    setNotesSavedLabel("Saved");
  };

  const handleSaveScope = async (allow: string[], deny: string[], allowLoopback: boolean) => {
    setScopeHosts(allow);
    setDenyHosts(deny);
    setAllowLoopbackLab(allowLoopback);
    await invokeNative("update_scope_config", {
      allowHosts: allow,
      denyHosts: deny,
      allowLoopbackLab: allowLoopback,
    });
  };

  const handleStoreVaultRole = async (role: string, headerName: string, secretValue: string) => {
    const updated = await invokeNative<VaultRoleItem[]>("store_vault_role_secret", {
      role,
      headerName,
      secretValue,
    });
    if (updated) {
      setVaultRoles(updated);
    } else {
      setVaultRoles((prev) => [
        ...prev.filter((r) => r.role !== role),
        { id: `role-${role}`, role, header_name: headerName },
      ]);
    }
  };

  const handleToggleIntercept = async (enabled: boolean) => {
    try {
      await invokeNative("set_intercept_enabled", { enabled });
      setInterceptEnabled(enabled);
      await refreshLiveWorkspace();
    } catch (err) {
      setStatusNote(String(err));
    }
  };

  const handleResolveIntercept = async (
    id: number,
    resolution:
      | { action: "forward" }
      | { action: "drop"; status_code: number; reason: string }
      | { action: "modify"; path?: string; headers: Record<string, string>; body_utf8: string },
  ) => {
    await invokeNative("resolve_intercept", { id, resolution });
    await refreshLiveWorkspace();
  };

  const handleUpsertRewriteRule = async (rule: RewriteRuleItem) => {
    await invokeNative("upsert_rewrite_rule", { rule });
    setRewriteRules((prev) => [...prev.filter((r) => r.id !== rule.id), rule]);
  };

  const handleDeleteRewriteRule = async (id: string) => {
    await invokeNative("delete_rewrite_rule", { id });
    setRewriteRules((prev) => prev.filter((r) => r.id !== id));
  };

  return (
    <div className="penta-shell">
      <header className="penta-topbar">
        <div className="penta-topbar-left">
          <span className="penta-brand">
            <span className="penta-brand-mark">P</span>
            PENTA
          </span>
          <span className="penta-divider-v" />
          <span className="penta-pill">
            <Shield size={11} />
            {formatScopeBadge(scopeHosts)}
          </span>
          {proxyAddr && (
            <span className="penta-pill penta-pill-accent">
              <Radio size={11} />
              {proxyAddr}
            </span>
          )}
        </div>

        <div className="penta-topbar-right">
          <select
            aria-label="Operating Mode"
            className="penta-select"
            value={mode}
            onChange={(e) => setMode(e.target.value as OperatingMode)}
          >
            <option value="manual_copilot">Manual + Copilot</option>
            <option value="guided_learn">Guided Learn</option>
            <option value="autonomous">Autonomous Agent</option>
            <option value="acp_agent">ACP Agent Block</option>
          </select>

          <button
            type="button"
            className={`penta-btn ${proxyAddr ? "penta-btn-accent-ghost" : ""}`}
            onClick={() => void handleToggleProxy()}
          >
            <Radio size={13} />
            {proxyAddr ? "Stop Proxy" : "Start Proxy"}
          </button>

          <button
            type="button"
            className="penta-btn"
            disabled={assessmentBusy}
            onClick={() => void handleRunAssessment()}
          >
            <Play size={13} />
            {assessmentBusy ? "Assessing..." : "Run Assessment"}
          </button>

          <button
            type="button"
            className="penta-btn penta-btn-primary"
            onClick={() => void handleStartPracticeLab()}
          >
            <FlaskConical size={13} />
            1-Click Practice Lab
          </button>

          <button
            type="button"
            className="penta-btn penta-btn-ghost"
            title={mentorOpen ? "Hide Mentor / Agent rail" : "Show Mentor / Agent rail"}
            onClick={() => setMentorOpen((v) => !v)}
          >
            {mentorOpen ? <PanelRightClose size={15} /> : <PanelRightOpen size={15} />}
          </button>
        </div>
      </header>

      <div className={`penta-workspace ${mentorOpen ? "" : "mentor-collapsed"}`}>
        <PaneErrorBoundary paneName="Plugin Sidebar">
          <PluginSidebar
            activeTab={activeTab}
            onSelectTab={setActiveTab}
            plugins={plugins}
            findingsCount={findings.length}
            trafficCount={exchanges.length}
            interceptCount={pendingIntercepts.length}
            onSelectGuide={(p) => {
              setActiveGuide(p);
              setActiveTab("split");
            }}
            onToggleInstall={handleToggleInstall}
          />
        </PaneErrorBoundary>

        <main className="penta-center">
          <PaneErrorBoundary paneName="Workspace Center">
            {activeTab === "split" && (
              <div
                style={{
                  display: "grid",
                  gridTemplateRows: "minmax(260px, 1fr) minmax(220px, 1fr)",
                  gridTemplateColumns: "minmax(0, 1fr)",
                  height: "100%",
                  width: "100%",
                  minWidth: 0,
                  minHeight: 0,
                  overflow: "hidden",
                }}
              >
                <TerminalPane
                  pastedCommand={pastedCommand}
                  proxyAddr={proxyAddr}
                  labBaseUrl={labBaseUrl}
                  onConsumePaste={() => setPastedCommand(null)}
                  onCommandEvaluated={(cmd, decision) => {
                    if (decision?.decision === "require_approval") {
                      setApproval({
                        pluginId: "terminal",
                        actionSummary: "Approve intrusive terminal command",
                        commandPreview: cmd,
                        risk: "intrusive",
                        reason: decision.reason ?? "Intrusive tool detected by Bash AST guard.",
                      });
                    }
                  }}
                />
                <DocsNotesPane
                  notes={notes}
                  onChangeNotes={(next) => {
                    setNotes(next);
                    setNotesSavedLabel("Unsaved");
                  }}
                  onSaveNotes={() => void handleSaveNotes()}
                  notesSavedLabel={notesSavedLabel}
                  activeGuidePlugin={activeGuide}
                  onPasteToTerminal={(cmd) => {
                    setPastedCommand(cmd);
                  }}
                />
              </div>
            )}

            {activeTab === "graph" && (
              <DualGraphPane
                assetNodes={assetNodes}
                assetEdges={assetEdges}
                explorationNodes={explorationNodes}
                explorationEdges={explorationEdges}
                onRefreshGraphs={() => void refreshLiveWorkspace()}
              />
            )}

            {activeTab === "traffic" && (
              <TrafficPane
                exchanges={exchanges}
                pendingIntercepts={pendingIntercepts}
                rewriteRules={rewriteRules}
                wsFrames={wsFrames}
                interceptEnabled={interceptEnabled}
                labBaseUrl={labBaseUrl}
                onToggleIntercept={(enabled) => void handleToggleIntercept(enabled)}
                onResolveIntercept={(id, res) => void handleResolveIntercept(id, res)}
                onUpsertRewriteRule={(r) => void handleUpsertRewriteRule(r)}
                onDeleteRewriteRule={(id) => void handleDeleteRewriteRule(id)}
                onRefreshTraffic={() => void refreshLiveWorkspace()}
              />
            )}

            {activeTab === "findings" && (
              <FindingsPane
                findings={findings}
                onSendToTerminal={(cmd) => {
                  setPastedCommand(cmd);
                  setActiveTab("split");
                }}
              />
            )}

            {activeTab === "settings" && (
              <SettingsPane
                scopeHosts={scopeHosts}
                denyHosts={denyHosts}
                allowLoopbackLab={allowLoopbackLab}
                vaultRoles={vaultRoles}
                llmConfig={llmConfig}
                labBaseUrl={labBaseUrl}
                onSaveScope={(a, d, l) => void handleSaveScope(a, d, l)}
                onStoreVaultRole={(r, h, s) => void handleStoreVaultRole(r, h, s)}
                onChangeLlmConfig={setLlmConfig}
                onRefreshWorkspace={() => void refreshLiveWorkspace()}
              />
            )}
          </PaneErrorBoundary>
        </main>

        {mentorOpen && (
          <PaneErrorBoundary paneName="Mentor & Agent">
            <MentorPane
              mode={mode}
              acpProvider={acpProvider}
              llmConfig={llmConfig}
              cards={mentorCards}
              onChangeAcpProvider={setAcpProvider}
              onSendToTerminal={(cmd) => {
                setPastedCommand(cmd);
                setActiveTab("split");
              }}
              onRefreshWorkspace={() => void refreshLiveWorkspace()}
            />
          </PaneErrorBoundary>
        )}
      </div>

      <footer className="penta-statusbar">
        <div className="penta-statusbar-group">
          <span style={{ display: "inline-flex", alignItems: "center", gap: "0.4rem" }}>
            <span className={`penta-status-dot ${native ? "live" : ""}`} />
            {native ? "Tauri v2 Native IPC" : "Browser Preview"}
          </span>
          <span>Target: {labBaseUrl}</span>
          <span>Proxy: {proxyAddr ?? "off"}</span>
          <span>Intercept: {interceptEnabled ? "ON" : "off"}</span>
        </div>
        <div
          className="penta-statusbar-group"
          style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
        >
          <span>{statusNote}</span>
        </div>
      </footer>

      <ApprovalModal
        approval={approval}
        onDeny={() => setApproval(null)}
        onApprove={() => {
          if (approval) {
            if (approval.pluginId === "terminal") {
              void invokeNative("pty_write", { data: `${approval.commandPreview}\r` });
            } else {
              const targetId = approval.pluginId;
              setPlugins((prev) =>
                prev.map((item) => (item.id === targetId ? { ...item, installed: true } : item)),
              );
            }
          }
          setApproval(null);
        }}
      />
    </div>
  );
}
