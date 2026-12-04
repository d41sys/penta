import {
  Activity,
  Bot,
  FileText,
  GitBranch,
  Moon,
  PanelLeft,
  PauseCircle,
  Play,
  Radio,
  Repeat,
  Search,
  Settings,
  ShieldCheck,
  Sun,
  Terminal,
  Wrench,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApprovalModal } from "./components/ApprovalModal";
import { CommandPalette, type PaletteAction } from "./components/CommandPalette";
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
  TerminalDockState,
  ThemeMode,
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

function readInitialTheme(): ThemeMode {
  if (typeof window !== "undefined") {
    const saved = window.localStorage.getItem("penta-theme");
    if (saved === "light" || saved === "dark") {
      return saved;
    }
  }
  return "dark";
}

export function App() {
  const native = isTauriRuntime();
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  // Persistent resizable bottom terminal drawer (open by default, never unmounts)
  const [termDock, setTermDock] = useState<TerminalDockState>("open");
  const [termHeight, setTermHeight] = useState<number>(260);
  const [draggingResize, setDraggingResize] = useState(false);
  const mainColRef = useRef<HTMLDivElement | null>(null);

  const [workspaceDir, setWorkspaceDir] = useState<string>("~/.penta/workspace");
  const [scopeHosts, setScopeHosts] = useState<string[]>([]);
  const [denyHosts, setDenyHosts] = useState<string[]>([]);
  const [allowLoopbackLab, setAllowLoopbackLab] = useState(false);
  const [labBaseUrl, setLabBaseUrl] = useState<string | null>(null);

  const [activeView, setActiveView] = useState<WorkbenchView>("history");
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

  // Sync unified data-theme attribute
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      window.localStorage.setItem("penta-theme", theme);
    } catch {
      // Ignore storage errors
    }
  }, [theme]);

  // Drag-resize handler for persistent bottom Terminal drawer
  useEffect(() => {
    if (!draggingResize) {
      return;
    }
    const onMove = (e: MouseEvent) => {
      const rect = mainColRef.current?.getBoundingClientRect();
      if (!rect) {
        return;
      }
      const next = Math.round(rect.bottom - e.clientY);
      const maxH = Math.max(200, Math.round(rect.height * 0.8));
      setTermHeight(Math.max(140, Math.min(maxH, next)));
    };
    const onUp = () => setDraggingResize(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [draggingResize]);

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

  const sendCommandToTerminal = useCallback((cmd: string) => {
    setTermDock((prev) => (prev === "collapsed" ? "open" : prev));
    setPastedCommand(cmd);
  }, []);

  const handleToggleProxy = useCallback(async () => {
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
        setStatusNote(`Proxy recording on ${res.listen_addr}`);
      } else {
        setProxyAddr("127.0.0.1:8788");
        setStatusNote("Proxy preview active on 127.0.0.1:8788");
      }
    } catch (err) {
      setStatusNote(`Proxy error: ${String(err)}`);
    }
  }, [proxyAddr]);

  const handleStartLab = useCallback(async () => {
    try {
      const res = await invokeNative<{ base_url: string; scope_host: string }>("start_lab_session");
      if (res) {
        setLabBaseUrl(res.base_url);
        setScopeHosts([res.scope_host]);
        setAllowLoopbackLab(true);
        setStatusNote(`Practice lab running at ${res.base_url}`);
        await refreshLiveWorkspace();
      } else {
        setLabBaseUrl("http://127.0.0.1:3000");
        setScopeHosts(["127.0.0.1:3000"]);
        setAllowLoopbackLab(true);
        setStatusNote("Practice lab preview ready at http://127.0.0.1:3000");
      }
    } catch (err) {
      setStatusNote(`Lab error: ${String(err)}`);
    }
  }, [refreshLiveWorkspace]);

  const handleRunAssessment = useCallback(async () => {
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
        setStatusNote(`Assessment complete: ${res.verified_findings.length} verified findings`);
        await refreshLiveWorkspace();
        setActiveView("findings");
      } else {
        setStatusNote("Run inside Penta.app to execute live HTTP assessment");
      }
    } catch (err) {
      setStatusNote(`Assessment error: ${String(err)}`);
    } finally {
      setAssessmentBusy(false);
    }
  }, [labBaseUrl, scopeHosts, refreshLiveWorkspace]);

  // Global workbench keyboard shortcuts (Cmd+K, Cmd+J, Cmd+B, Cmd+1..8, Cmd+,)
  useEffect(() => {
    const viewMap: Record<string, WorkbenchView> = {
      "1": "history",
      "2": "intercept",
      "3": "repeater",
      "4": "findings",
      "5": "graph",
      "6": "agent",
      "7": "tools",
      "8": "notes",
      ",": "settings",
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.shiftKey || e.altKey) {
        return;
      }
      const key = e.key.toLowerCase();
      if (key === "k") {
        e.preventDefault();
        setPaletteOpen((open) => !open);
        return;
      }
      if (key === "j" || e.key === "`") {
        e.preventDefault();
        setTermDock((prev) => (prev === "collapsed" ? "open" : "collapsed"));
        return;
      }
      if (key === "b") {
        e.preventDefault();
        setSidebarCollapsed((c) => !c);
        return;
      }
      const target = viewMap[e.key];
      if (target) {
        e.preventDefault();
        setActiveView(target);
        setTermDock((prev) => (prev === "maximized" ? "open" : prev));
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const paletteActions = useMemo<PaletteAction[]>(
    () => [
      {
        id: "nav-history",
        group: "Navigate",
        label: "HTTP History",
        shortcut: "⌘1",
        run: () => setActiveView("history"),
      },
      {
        id: "nav-intercept",
        group: "Navigate",
        label: "Intercept & Rewrite",
        shortcut: "⌘2",
        run: () => setActiveView("intercept"),
      },
      {
        id: "nav-repeater",
        group: "Navigate",
        label: "Repeater & Probe",
        shortcut: "⌘3",
        run: () => setActiveView("repeater"),
      },
      {
        id: "nav-findings",
        group: "Navigate",
        label: "Findings",
        shortcut: "⌘4",
        run: () => setActiveView("findings"),
      },
      {
        id: "nav-graph",
        group: "Navigate",
        label: "Attack Graph",
        shortcut: "⌘5",
        run: () => setActiveView("graph"),
      },
      {
        id: "nav-agent",
        group: "Navigate",
        label: "Agent & Mentor",
        shortcut: "⌘6",
        run: () => setActiveView("agent"),
      },
      {
        id: "nav-tools",
        group: "Navigate",
        label: "Tools & Guides",
        shortcut: "⌘7",
        run: () => setActiveView("tools"),
      },
      {
        id: "nav-notes",
        group: "Navigate",
        label: "Notes",
        shortcut: "⌘8",
        run: () => setActiveView("notes"),
      },
      {
        id: "nav-settings",
        group: "Navigate",
        label: "Settings & Scope",
        shortcut: "⌘,",
        run: () => setActiveView("settings"),
      },
      {
        id: "act-term-toggle",
        group: "Terminal",
        label: termDock === "collapsed" ? "Show Terminal Drawer" : "Hide Terminal Drawer",
        shortcut: "⌘J",
        run: () => setTermDock((p) => (p === "collapsed" ? "open" : "collapsed")),
      },
      {
        id: "act-term-max",
        group: "Terminal",
        label: termDock === "maximized" ? "Restore Terminal Height" : "Maximize Terminal",
        run: () => setTermDock((p) => (p === "maximized" ? "open" : "maximized")),
      },
      {
        id: "act-proxy",
        group: "Proxy",
        label: proxyAddr ? "Stop MITM Proxy" : "Start MITM Proxy (:8788)",
        run: () => void handleToggleProxy(),
      },
      {
        id: "act-lab",
        group: "Lab",
        label: labBaseUrl ? "Run Assessment on Practice Lab" : "Start Local Practice Lab",
        run: () => void (labBaseUrl ? handleRunAssessment() : handleStartLab()),
      },
      {
        id: "act-theme",
        group: "Appearance",
        label: theme === "dark" ? "Switch to Light Theme" : "Switch to Dark Theme",
        run: () => setTheme((t) => (t === "dark" ? "light" : "dark")),
      },
      {
        id: "act-sidebar",
        group: "Layout",
        label: sidebarCollapsed ? "Expand Sidebar" : "Collapse Sidebar",
        shortcut: "⌘B",
        run: () => setSidebarCollapsed((c) => !c),
      },
    ],
    [
      termDock,
      proxyAddr,
      labBaseUrl,
      theme,
      sidebarCollapsed,
      handleToggleProxy,
      handleStartLab,
      handleRunAssessment,
    ],
  );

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

  const selectView = (view: WorkbenchView) => {
    setActiveView(view);
    if (termDock === "maximized") {
      setTermDock("open");
    }
  };

  return (
    <div className="wb-shell">
      <header className="wb-topbar">
        <div className="wb-topbar-left">
          <button
            type="button"
            className="wb-icon-btn"
            aria-label="Toggle sidebar"
            title="Toggle sidebar (⌘B)"
            onClick={() => setSidebarCollapsed((c) => !c)}
          >
            <PanelLeft size={15} />
          </button>
          <span className="wb-brand">
            <span className="wb-brand-glyph">P</span>
            Penta
          </span>
          <button
            type="button"
            className="wb-status-pill"
            title="Configure allowed target scope"
            onClick={() => selectView("settings")}
          >
            <span className={`wb-dot ${scopeHosts.length > 0 ? "ok" : ""}`} />
            <span className="mono">{scopeHosts[0] ?? "No scope"}</span>
          </button>
        </div>

        <button
          type="button"
          className="wb-cmd-trigger"
          aria-label="Open command palette"
          onClick={() => setPaletteOpen(true)}
        >
          <span className="wb-toolbar-group">
            <Search size={13} />
            <span>Search views, tools, commands...</span>
          </span>
          <span className="wb-kbd">⌘K</span>
        </button>

        <div className="wb-topbar-right">
          <button
            type="button"
            className={`wb-status-pill ${proxyAddr ? "live" : ""}`}
            onClick={() => void handleToggleProxy()}
          >
            <Radio size={12} />
            <span>
              {proxyAddr ? `Recording :${proxyAddr.split(":")[1] ?? proxyAddr}` : "Proxy off"}
            </span>
          </button>

          <button
            type="button"
            className={`wb-status-pill ${termDock !== "collapsed" ? "active" : ""}`}
            title="Toggle bottom terminal drawer (⌘J)"
            onClick={() => setTermDock((p) => (p === "collapsed" ? "open" : "collapsed"))}
          >
            <Terminal size={12} />
            <span>Terminal</span>
            <span className="wb-kbd">⌘J</span>
          </button>

          <button
            type="button"
            className="wb-icon-btn"
            aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          >
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
          </button>
        </div>
      </header>

      <div className={`wb-body ${sidebarCollapsed ? "collapsed" : ""}`}>
        <aside className="wb-sidebar" aria-label="Workspace navigation">
          <nav className="wb-nav-scroll">
            <div className="wb-nav-group">
              <div className="wb-nav-heading">Proxy & Testing</div>
              <button
                type="button"
                title="HTTP History (⌘1)"
                className={`wb-nav-item ${activeView === "history" ? "active" : ""}`}
                onClick={() => selectView("history")}
              >
                <span className="wb-nav-item-label">
                  <Activity size={14} />
                  <span className="wb-nav-text">HTTP History</span>
                </span>
                <span className="wb-nav-meta">
                  {exchanges.length > 0 ? exchanges.length : "⌘1"}
                </span>
              </button>
              <button
                type="button"
                title="Intercept & Rewrite (⌘2)"
                className={`wb-nav-item ${activeView === "intercept" ? "active" : ""}`}
                onClick={() => selectView("intercept")}
              >
                <span className="wb-nav-item-label">
                  <PauseCircle size={14} />
                  <span className="wb-nav-text">Intercept</span>
                </span>
                <span className="wb-nav-meta">
                  {interceptEnabled && <span className="wb-dot accent" />}
                  {pendingIntercepts.length > 0 ? pendingIntercepts.length : "⌘2"}
                </span>
              </button>
              <button
                type="button"
                title="Repeater & Probe (⌘3)"
                className={`wb-nav-item ${activeView === "repeater" ? "active" : ""}`}
                onClick={() => selectView("repeater")}
              >
                <span className="wb-nav-item-label">
                  <Repeat size={14} />
                  <span className="wb-nav-text">Repeater</span>
                </span>
                <span className="wb-nav-meta">⌘3</span>
              </button>
            </div>

            <div className="wb-nav-group">
              <div className="wb-nav-heading">Intelligence</div>
              <button
                type="button"
                title="Findings (⌘4)"
                className={`wb-nav-item ${activeView === "findings" ? "active" : ""}`}
                onClick={() => selectView("findings")}
              >
                <span className="wb-nav-item-label">
                  <ShieldCheck size={14} />
                  <span className="wb-nav-text">Findings</span>
                </span>
                <span className="wb-nav-meta">{findings.length > 0 ? findings.length : "⌘4"}</span>
              </button>
              <button
                type="button"
                title="Attack Graph (⌘5)"
                className={`wb-nav-item ${activeView === "graph" ? "active" : ""}`}
                onClick={() => selectView("graph")}
              >
                <span className="wb-nav-item-label">
                  <GitBranch size={14} />
                  <span className="wb-nav-text">Attack Graph</span>
                </span>
                <span className="wb-nav-meta">⌘5</span>
              </button>
              <button
                type="button"
                title="Agent & Mentor (⌘6)"
                className={`wb-nav-item ${activeView === "agent" ? "active" : ""}`}
                onClick={() => selectView("agent")}
              >
                <span className="wb-nav-item-label">
                  <Bot size={14} />
                  <span className="wb-nav-text">Agent</span>
                </span>
                <span className="wb-nav-meta">⌘6</span>
              </button>
            </div>

            <div className="wb-nav-group">
              <div className="wb-nav-heading">Workspace</div>
              <button
                type="button"
                title="Tools & Guides (⌘7)"
                className={`wb-nav-item ${activeView === "tools" ? "active" : ""}`}
                onClick={() => selectView("tools")}
              >
                <span className="wb-nav-item-label">
                  <Wrench size={14} />
                  <span className="wb-nav-text">Tools & Guides</span>
                </span>
                <span className="wb-nav-meta">⌘7</span>
              </button>
              <button
                type="button"
                title="Notes (⌘8)"
                className={`wb-nav-item ${activeView === "notes" ? "active" : ""}`}
                onClick={() => selectView("notes")}
              >
                <span className="wb-nav-item-label">
                  <FileText size={14} />
                  <span className="wb-nav-text">Notes</span>
                </span>
                <span className="wb-nav-meta">⌘8</span>
              </button>
              <button
                type="button"
                title="Settings (⌘,)"
                className={`wb-nav-item ${activeView === "settings" ? "active" : ""}`}
                onClick={() => selectView("settings")}
              >
                <span className="wb-nav-item-label">
                  <Settings size={14} />
                  <span className="wb-nav-text">Settings</span>
                </span>
                <span className="wb-nav-meta">⌘,</span>
              </button>
            </div>
          </nav>

          <div className="wb-sidebar-footer">
            <div className="wb-lab-card">
              <span className="wb-toolbar-group" style={{ overflow: "hidden" }}>
                <span className={`wb-dot ${labBaseUrl ? "ok" : ""}`} />
                <span
                  className="mono"
                  style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                >
                  {labBaseUrl ? `Lab :${new URL(labBaseUrl).port}` : "Practice Lab"}
                </span>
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

        <div ref={mainColRef} className="wb-main-col">
          <main className={`wb-workspace-pane ${termDock === "maximized" ? "hidden" : ""}`}>
            <PaneErrorBoundary paneName="Workspace">
              {(activeView === "history" ||
                activeView === "intercept" ||
                activeView === "repeater") && (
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
                    selectView("repeater");
                  }}
                  onToggleIntercept={(enabled) => void handleToggleIntercept(enabled)}
                  onResolveIntercept={(id, res) => void handleResolveIntercept(id, res)}
                  onUpsertRewriteRule={(r) => void handleUpsertRewriteRule(r)}
                  onDeleteRewriteRule={(id) => void handleDeleteRewriteRule(id)}
                  onRefreshTraffic={() => void refreshLiveWorkspace()}
                />
              )}

              {activeView === "findings" && (
                <FindingsPane
                  findings={findings}
                  onSendToTerminal={sendCommandToTerminal}
                  onStartLab={() => void handleStartLab()}
                />
              )}

              {activeView === "graph" && (
                <DualGraphPane
                  assetNodes={assetNodes}
                  assetEdges={assetEdges}
                  explorationNodes={explorationNodes}
                  explorationEdges={explorationEdges}
                  onRefreshGraphs={() => void refreshLiveWorkspace()}
                />
              )}

              {activeView === "agent" && (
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
              )}

              {activeView === "tools" && (
                <PluginSidebar
                  plugins={plugins}
                  activeGuide={activeGuide}
                  onSelectGuide={setActiveGuide}
                  onRequestInstall={handleRequestInstallGuide}
                  onPasteToTerminal={sendCommandToTerminal}
                />
              )}

              {activeView === "notes" && (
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
              )}

              {activeView === "settings" && (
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
              )}
            </PaneErrorBoundary>
          </main>

          {termDock === "open" && (
            <hr
              aria-label="Resize terminal drawer"
              aria-valuenow={termHeight}
              aria-valuemin={140}
              aria-valuemax={600}
              tabIndex={0}
              className={`wb-resize-handle ${draggingResize ? "dragging" : ""}`}
              onMouseDown={() => setDraggingResize(true)}
              onKeyDown={(e) => {
                if (e.key === "ArrowUp") {
                  setTermHeight((h) => Math.min(600, h + 24));
                } else if (e.key === "ArrowDown") {
                  setTermHeight((h) => Math.max(140, h - 24));
                }
              }}
            />
          )}

          {/* Persistent Terminal Drawer: NEVER unmounts when switching views or hiding */}
          <TerminalPane
            dockState={termDock}
            heightPx={termHeight}
            theme={theme}
            pastedCommand={pastedCommand}
            proxyAddr={proxyAddr}
            labBaseUrl={labBaseUrl}
            onConsumePaste={() => setPastedCommand(null)}
            onToggleMaximize={() => setTermDock((p) => (p === "maximized" ? "open" : "maximized"))}
            onCollapse={() => setTermDock("collapsed")}
          />
        </div>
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

      <CommandPalette
        open={paletteOpen}
        actions={paletteActions}
        onClose={() => setPaletteOpen(false)}
      />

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
