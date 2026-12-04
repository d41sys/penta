import {
  Activity,
  Bot,
  FileText,
  GitBranch,
  PauseCircle,
  Play,
  Repeat,
  Settings,
  ShieldCheck,
  Terminal,
  Wrench,
} from "lucide-react";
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
import { invokeNative, isTauriRuntime, listenNative, STARTER_PLUGINS } from "./lib/ipc";
import type {
  AcpProvider,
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
  WorkbenchView,
  WorkspaceInfoPayload,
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
  installed_on_path: boolean;
  guide_markdown: string;
}

export function App() {
  const native = isTauriRuntime();
  const [workspaceDir, setWorkspaceDir] = useState<string>("~/.penta/workspace");
  const [scopeHosts, setScopeHosts] = useState<string[]>([]);
  const [denyHosts, setDenyHosts] = useState<string[]>([]);
  const [allowLoopbackLab, setAllowLoopbackLab] = useState(false);
  const [labBaseUrl, setLabBaseUrl] = useState<string | null>(null);

  const [activeView, setActiveView] = useState<WorkbenchView>("terminal");
  const [mode, setMode] = useState<OperatingMode>("guided_learn");
  const [acpProvider, setAcpProvider] = useState<AcpProvider>("claude_code");

  const [plugins, setPlugins] = useState<PluginItem[]>(STARTER_PLUGINS);
  const [activeGuide, setActiveGuide] = useState<PluginItem | null>(STARTER_PLUGINS[0] ?? null);
  const [notes, setNotes] = useState(
    "# Engagement notes\n\nRecord target scope, observations, and reproducible commands here.\n",
  );
  const [notesSavedLabel, setNotesSavedLabel] = useState("Saved");
  const [pastedCommand, setPastedCommand] = useState<string | null>(null);

  const [repeaterSeed, setRepeaterSeed] = useState<{ method: string; url: string } | null>(null);

  // Real workspace data (never pre-seeded with fake findings in native mode)
  const [exchanges, setExchanges] = useState<TrafficExchangeItem[]>([]);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [mentorCards, setMentorCards] = useState<MentorCardItem[]>([]);
  const [assetNodes, setAssetNodes] = useState<GraphNodeData[]>([]);
  const [assetEdges, setAssetEdges] = useState<GraphEdgeData[]>([]);
  const [explorationNodes, setExplorationNodes] = useState<GraphNodeData[]>([]);
  const [explorationEdges, setExplorationEdges] = useState<GraphEdgeData[]>([]);

  const [pendingIntercepts, setPendingIntercepts] = useState<PendingInterceptItem[]>([]);
  const [rewriteRules, setRewriteRules] = useState<RewriteRuleItem[]>([]);
  const [wsFrames, setWsFrames] = useState<WsFrameItem[]>([]);
  const [vaultRoles, setVaultRoles] = useState<VaultRoleItem[]>([]);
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
    native ? "Workspace ready" : "Browser preview",
  );

  const refreshLiveWorkspace = useCallback(async () => {
    const [info, rawTraffic, rawFindings, rawIntercepts, rawGraphs, rawMentor, rawRules, rawWs] =
      await Promise.all([
        invokeNative<WorkspaceInfoPayload>("get_workspace_info"),
        invokeNative<NativeTrafficDetail[]>("list_traffic", { limit: 250 }),
        invokeNative<NativeFinding[]>("list_findings"),
        invokeNative<PendingInterceptItem[]>("list_pending_intercepts"),
        invokeNative<NativeDualGraphs>("load_dual_graphs"),
        invokeNative<NativeMentorCard[]>("latest_mentor_cards"),
        invokeNative<RewriteRuleItem[]>("list_rewrite_rules"),
        invokeNative<WsFrameItem[]>("list_ws_frames", { limit: 200 }),
      ]);

    if (info) {
      setWorkspaceDir(info.workspace_dir);
      setScopeHosts(info.allow_hosts);
      setDenyHosts(info.deny_hosts);
      setAllowLoopbackLab(info.allow_loopback_lab);
      setProxyAddr(info.proxy_addr);
      setLabBaseUrl(info.lab_base_url);
      setInterceptEnabled(info.intercept_enabled);
      setVaultRoles(info.vault_roles);
    }

    if (rawTraffic) {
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

    if (rawFindings) {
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

    if (rawMentor) {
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
            installed: p.installed_on_path,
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

  // Native desktop keyboard shortcuts (Cmd/Ctrl + 1..9, Cmd/Ctrl + ,)
  useEffect(() => {
    const map: Record<string, WorkbenchView> = {
      "1": "terminal",
      "2": "history",
      "3": "intercept",
      "4": "repeater",
      "5": "graph",
      "6": "findings",
      "7": "notes",
      "8": "tools",
      "9": "agent",
      ",": "settings",
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey) {
        const target = map[e.key];
        if (target) {
          e.preventDefault();
          setActiveView(target);
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const sendCommandToTerminal = useCallback((cmd: string) => {
    setPastedCommand(cmd);
    setActiveView("terminal");
  }, []);

  const handleToggleProxy = async () => {
    if (proxyAddr) {
      await invokeNative("stop_proxy_session");
      setProxyAddr(null);
      setInterceptEnabled(false);
      setStatusNote("Proxy stopped");
      return;
    }
    try {
      const res = await invokeNative<{ listen_addr: string }>("start_proxy_session", {
        listenAddr: "127.0.0.1:8788",
      });
      if (res) {
        setProxyAddr(res.listen_addr);
        setStatusNote(`Proxy listening on ${res.listen_addr}`);
      } else {
        setProxyAddr("127.0.0.1:8788");
        setStatusNote("Proxy preview on 127.0.0.1:8788");
      }
    } catch (err) {
      setStatusNote(`Proxy error: ${String(err)}`);
    }
  };

  const handleStartLab = async () => {
    try {
      const res = await invokeNative<{ base_url: string; scope_host: string }>("start_lab_session");
      if (res) {
        setLabBaseUrl(res.base_url);
        setScopeHosts([res.scope_host]);
        setAllowLoopbackLab(true);
        setStatusNote(`Local lab listening on ${res.base_url}`);
        await refreshLiveWorkspace();
      } else {
        setLabBaseUrl("http://127.0.0.1:3000");
        setScopeHosts(["127.0.0.1:3000"]);
        setAllowLoopbackLab(true);
        setStatusNote("Local lab preview ready at http://127.0.0.1:3000");
      }
    } catch (err) {
      setStatusNote(`Lab error: ${String(err)}`);
    }
  };

  const handleRunAssessment = async () => {
    if (!labBaseUrl) {
      return;
    }
    setAssessmentBusy(true);
    try {
      const scopeHost = scopeHosts[0] ?? new URL(labBaseUrl).host;
      const res = await invokeNative<{ verified_findings: NativeFinding[] }>("run_lab_assessment", {
        baseUrl: labBaseUrl,
        scopeHost,
      });
      if (res) {
        setStatusNote(`Scan complete: ${res.verified_findings.length} verified findings`);
        await refreshLiveWorkspace();
        setActiveView("findings");
      } else {
        setStatusNote("Run inside Penta.app to execute live HTTP assessment");
      }
    } catch (err) {
      setStatusNote(`Scan error: ${String(err)}`);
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
    setStatusNote(`Scope updated (${allow.length} allowed)`);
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

  const handleRequestInstallGuide = (plugin: PluginItem) => {
    if (requiresApprovalForPlugin(plugin)) {
      setApproval({
        pluginId: plugin.id,
        actionSummary: `Approve intrusive Tier ${plugin.tier} tool ${plugin.name}`,
        commandPreview: `penta plugin add ${plugin.id} --verify-sha256`,
        risk: plugin.risk,
        reason: "Intrusive tools require explicit operator approval before execution.",
      });
      return;
    }
    sendCommandToTerminal(`penta plugin add ${plugin.id}`);
  };

  const defaultTargetUrl =
    labBaseUrl ?? (scopeHosts[0] ? `http://${scopeHosts[0]}` : "http://127.0.0.1:3000");

  return (
    <div className="wb-shell">
      <div className="wb-body">
        <aside className="wb-sidebar" aria-label="Workspace navigation">
          <div className="wb-brand-row">
            <span className="wb-brand">
              <span className="wb-brand-glyph">P</span>
              Penta
            </span>
            <span
              className={`wb-dot ${scopeHosts.length > 0 ? "ok" : ""}`}
              title={formatScopeBadge(scopeHosts)}
            />
          </div>

          <nav className="wb-nav-scroll">
            <div className="wb-nav-group">
              <div className="wb-nav-heading">Operate</div>
              <button
                type="button"
                className={`wb-nav-item ${activeView === "terminal" ? "active" : ""}`}
                onClick={() => setActiveView("terminal")}
              >
                <span className="wb-nav-item-label">
                  <Terminal size={14} />
                  Terminal
                </span>
                <span className="wb-nav-meta">⌘1</span>
              </button>
              <button
                type="button"
                className={`wb-nav-item ${activeView === "history" ? "active" : ""}`}
                onClick={() => setActiveView("history")}
              >
                <span className="wb-nav-item-label">
                  <Activity size={14} />
                  HTTP History
                </span>
                <span className="wb-nav-meta">
                  {exchanges.length > 0 ? exchanges.length : "⌘2"}
                </span>
              </button>
              <button
                type="button"
                className={`wb-nav-item ${activeView === "intercept" ? "active" : ""}`}
                onClick={() => setActiveView("intercept")}
              >
                <span className="wb-nav-item-label">
                  <PauseCircle size={14} />
                  Intercept
                </span>
                <span className="wb-nav-meta">
                  {interceptEnabled && <span className="wb-dot accent" />}
                  {pendingIntercepts.length > 0 ? pendingIntercepts.length : "⌘3"}
                </span>
              </button>
              <button
                type="button"
                className={`wb-nav-item ${activeView === "repeater" ? "active" : ""}`}
                onClick={() => setActiveView("repeater")}
              >
                <span className="wb-nav-item-label">
                  <Repeat size={14} />
                  Repeater
                </span>
                <span className="wb-nav-meta">⌘4</span>
              </button>
            </div>

            <div className="wb-nav-group">
              <div className="wb-nav-heading">Analyze</div>
              <button
                type="button"
                className={`wb-nav-item ${activeView === "graph" ? "active" : ""}`}
                onClick={() => setActiveView("graph")}
              >
                <span className="wb-nav-item-label">
                  <GitBranch size={14} />
                  Attack Graph
                </span>
                <span className="wb-nav-meta">⌘5</span>
              </button>
              <button
                type="button"
                className={`wb-nav-item ${activeView === "findings" ? "active" : ""}`}
                onClick={() => setActiveView("findings")}
              >
                <span className="wb-nav-item-label">
                  <ShieldCheck size={14} />
                  Findings
                </span>
                <span className="wb-nav-meta">{findings.length > 0 ? findings.length : "⌘6"}</span>
              </button>
              <button
                type="button"
                className={`wb-nav-item ${activeView === "notes" ? "active" : ""}`}
                onClick={() => setActiveView("notes")}
              >
                <span className="wb-nav-item-label">
                  <FileText size={14} />
                  Notes
                </span>
                <span className="wb-nav-meta">⌘7</span>
              </button>
            </div>

            <div className="wb-nav-group">
              <div className="wb-nav-heading">Workspace</div>
              <button
                type="button"
                className={`wb-nav-item ${activeView === "tools" ? "active" : ""}`}
                onClick={() => setActiveView("tools")}
              >
                <span className="wb-nav-item-label">
                  <Wrench size={14} />
                  Tools & Guides
                </span>
                <span className="wb-nav-meta">⌘8</span>
              </button>
              <button
                type="button"
                className={`wb-nav-item ${activeView === "agent" ? "active" : ""}`}
                onClick={() => setActiveView("agent")}
              >
                <span className="wb-nav-item-label">
                  <Bot size={14} />
                  Agent
                </span>
                <span className="wb-nav-meta">⌘9</span>
              </button>
              <button
                type="button"
                className={`wb-nav-item ${activeView === "settings" ? "active" : ""}`}
                onClick={() => setActiveView("settings")}
              >
                <span className="wb-nav-item-label">
                  <Settings size={14} />
                  Settings
                </span>
                <span className="wb-nav-meta">⌘,</span>
              </button>
            </div>
          </nav>

          <div className="wb-sidebar-footer">
            <div className="wb-util-row">
              <span className="wb-util-label">
                <span className={`wb-dot ${proxyAddr ? "ok" : ""}`} />
                <span>
                  {proxyAddr ? `Proxy :${proxyAddr.split(":")[1] ?? proxyAddr}` : "MITM Proxy"}
                </span>
              </span>
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                onClick={() => void handleToggleProxy()}
              >
                {proxyAddr ? "Stop" : "Start"}
              </button>
            </div>

            <div className="wb-util-row">
              <span className="wb-util-label">
                <span className={`wb-dot ${labBaseUrl ? "ok" : ""}`} />
                <span>{labBaseUrl ? `Lab :${new URL(labBaseUrl).port}` : "Practice Lab"}</span>
              </span>
              {labBaseUrl ? (
                <button
                  type="button"
                  className="wb-btn wb-btn-xs wb-btn-primary"
                  disabled={assessmentBusy}
                  onClick={() => void handleRunAssessment()}
                >
                  <Play size={10} />
                  {assessmentBusy ? "Scanning" : "Assess"}
                </button>
              ) : (
                <button
                  type="button"
                  className="wb-btn wb-btn-xs"
                  onClick={() => void handleStartLab()}
                >
                  Start
                </button>
              )}
            </div>
          </div>
        </aside>

        <main className="wb-stage">
          <PaneErrorBoundary paneName="Workspace">
            {/* Terminal stays mounted across all tab switches so PTY sessions NEVER reset */}
            <div className={activeView === "terminal" ? "wb-view" : "wb-view wb-view-hidden"}>
              <TerminalPane
                visible={activeView === "terminal"}
                pastedCommand={pastedCommand}
                proxyAddr={proxyAddr}
                labBaseUrl={labBaseUrl}
                onConsumePaste={() => setPastedCommand(null)}
              />
            </div>

            {(activeView === "history" ||
              activeView === "intercept" ||
              activeView === "repeater") && (
              <div className="wb-view">
                <TrafficPane
                  section={activeView}
                  exchanges={exchanges}
                  pendingIntercepts={pendingIntercepts}
                  rewriteRules={rewriteRules}
                  wsFrames={wsFrames}
                  interceptEnabled={interceptEnabled}
                  defaultTargetUrl={defaultTargetUrl}
                  repeaterSeed={repeaterSeed}
                  onConsumeRepeaterSeed={() => setRepeaterSeed(null)}
                  onOpenInRepeater={(method, url) => {
                    setRepeaterSeed({ method, url });
                    setActiveView("repeater");
                  }}
                  onToggleIntercept={(enabled) => void handleToggleIntercept(enabled)}
                  onResolveIntercept={(id, res) => void handleResolveIntercept(id, res)}
                  onUpsertRewriteRule={(r) => void handleUpsertRewriteRule(r)}
                  onDeleteRewriteRule={(id) => void handleDeleteRewriteRule(id)}
                  onRefreshTraffic={() => void refreshLiveWorkspace()}
                />
              </div>
            )}

            {activeView === "graph" && (
              <div className="wb-view">
                <DualGraphPane
                  assetNodes={assetNodes}
                  assetEdges={assetEdges}
                  explorationNodes={explorationNodes}
                  explorationEdges={explorationEdges}
                  onRefreshGraphs={() => void refreshLiveWorkspace()}
                />
              </div>
            )}

            {activeView === "findings" && (
              <div className="wb-view">
                <FindingsPane
                  findings={findings}
                  onSendToTerminal={sendCommandToTerminal}
                  onStartLab={() => void handleStartLab()}
                />
              </div>
            )}

            {activeView === "notes" && (
              <div className="wb-view">
                <DocsNotesPane
                  notes={notes}
                  onChangeNotes={(next) => {
                    setNotes(next);
                    setNotesSavedLabel("Unsaved");
                  }}
                  onSaveNotes={() => void handleSaveNotes()}
                  notesSavedLabel={notesSavedLabel}
                  onPasteToTerminal={sendCommandToTerminal}
                />
              </div>
            )}

            {activeView === "tools" && (
              <div className="wb-view">
                <PluginSidebar
                  plugins={plugins}
                  activeGuide={activeGuide}
                  onSelectGuide={setActiveGuide}
                  onRequestInstall={handleRequestInstallGuide}
                  onPasteToTerminal={sendCommandToTerminal}
                />
              </div>
            )}

            {activeView === "agent" && (
              <div className="wb-view">
                <MentorPane
                  mode={mode}
                  acpProvider={acpProvider}
                  llmConfig={llmConfig}
                  cards={mentorCards}
                  onChangeMode={setMode}
                  onChangeAcpProvider={setAcpProvider}
                  onSendToTerminal={sendCommandToTerminal}
                  onRefreshWorkspace={() => void refreshLiveWorkspace()}
                />
              </div>
            )}

            {activeView === "settings" && (
              <div className="wb-view">
                <SettingsPane
                  scopeHosts={scopeHosts}
                  denyHosts={denyHosts}
                  allowLoopbackLab={allowLoopbackLab}
                  vaultRoles={vaultRoles}
                  llmConfig={llmConfig}
                  workspaceDir={workspaceDir}
                  onSaveScope={(a, d, l) => void handleSaveScope(a, d, l)}
                  onStoreVaultRole={(r, h, s) => void handleStoreVaultRole(r, h, s)}
                  onChangeLlmConfig={setLlmConfig}
                />
              </div>
            )}
          </PaneErrorBoundary>
        </main>
      </div>

      <footer className="wb-statusbar">
        <div className="wb-statusbar-group">
          <span>{native ? "Native Rust" : "Web preview"}</span>
          <span className="mono">{formatScopeBadge(scopeHosts)}</span>
          <span className="mono">{workspaceDir}</span>
        </div>
        <div className="wb-statusbar-group">
          <span>{statusNote}</span>
        </div>
      </footer>

      <ApprovalModal
        approval={approval}
        onDeny={() => setApproval(null)}
        onApprove={() => {
          if (approval) {
            sendCommandToTerminal(approval.commandPreview);
          }
          setApproval(null);
        }}
      />
    </div>
  );
}
