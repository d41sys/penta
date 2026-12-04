import {
  Activity,
  Bot,
  Columns2,
  FileText,
  GitBranch,
  Maximize2,
  Moon,
  PanelLeft,
  PauseCircle,
  Play,
  Plus,
  Radio,
  Repeat,
  Rows2,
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
  FocusedTile,
  GraphEdgeData,
  GraphNodeData,
  LlmConfig,
  MentorCardItem,
  OperatingMode,
  PendingApproval,
  PendingInterceptItem,
  PluginItem,
  RewriteRuleItem,
  ShellTab,
  TernLayoutMode,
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

  // Tern Studio tiled layout: Split (side-by-side) | Stack (bottom) | Focus (full terminal)
  const [layoutMode, setLayoutMode] = useState<TernLayoutMode>("split");
  const [terminalVisible, setTerminalVisible] = useState(true);
  const [focusedTile, setFocusedTile] = useState<FocusedTile>("terminal");
  const [splitPct, setSplitPct] = useState<number>(48);
  const [stackPx, setStackPx] = useState<number>(260);
  const [draggingGutter, setDraggingGutter] = useState(false);
  const studioRef = useRef<HTMLDivElement | null>(null);

  // Lifted persistent multi-tab shell sessions (synced between rail & terminal tile)
  const [shellTabs, setShellTabs] = useState<ShellTab[]>([{ id: "shell-1", title: "zsh 1" }]);
  const [activeShellId, setActiveShellId] = useState<string>("shell-1");
  const nextShellNumRef = useRef(2);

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
  const [statusNote, setStatusNote] = useState<string>(native ? "daemon ready" : "browser preview");

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      window.localStorage.setItem("penta-theme", theme);
    } catch {
      // Ignore storage errors
    }
  }, [theme]);

  // Drag-resize handler for both Split (horizontal) and Stack (vertical) tile gutters
  useEffect(() => {
    if (!draggingGutter) {
      return;
    }
    const onMove = (e: MouseEvent) => {
      const rect = studioRef.current?.getBoundingClientRect();
      if (!rect) {
        return;
      }
      if (layoutMode === "split") {
        const pct = ((e.clientX - rect.left) / rect.width) * 100;
        setSplitPct(Math.max(24, Math.min(76, Math.round(pct))));
      } else if (layoutMode === "stack") {
        const next = Math.round(rect.bottom - e.clientY);
        const maxH = Math.max(200, Math.round(rect.height * 0.78));
        setStackPx(Math.max(140, Math.min(maxH, next)));
      }
    };
    const onUp = () => setDraggingGutter(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [draggingGutter, layoutMode]);

  const handleAddShell = useCallback(() => {
    const n = nextShellNumRef.current++;
    const id = `shell-${n}`;
    setShellTabs((prev) => [...prev, { id, title: `zsh ${n}` }]);
    setActiveShellId(id);
    setTerminalVisible(true);
    setFocusedTile("terminal");
  }, []);

  const handleCloseShell = useCallback(
    (id: string) => {
      if (shellTabs.length <= 1) {
        return;
      }
      if (isTauriRuntime()) {
        void invokeNative("pty_close", { sessionId: id });
      }
      const next = shellTabs.filter((t) => t.id !== id);
      setShellTabs(next);
      if (activeShellId === id && next[0]) {
        setActiveShellId(next[0].id);
      }
    },
    [shellTabs, activeShellId],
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

  const sendCommandToTerminal = useCallback((cmd: string) => {
    setTerminalVisible(true);
    setFocusedTile("terminal");
    setPastedCommand(cmd);
  }, []);

  const handleToggleProxy = useCallback(async () => {
    if (proxyAddr) {
      await invokeNative("stop_proxy_session");
      setProxyAddr(null);
      setInterceptEnabled(false);
      setStatusNote("proxy stopped");
      return;
    }
    try {
      const res = await invokeNative<{ listen_addr: string }>("start_proxy_session", {
        listenAddr: "127.0.0.1:8788",
      });
      if (res) {
        setProxyAddr(res.listen_addr);
        setStatusNote(`proxy listening ${res.listen_addr}`);
      } else {
        setProxyAddr("127.0.0.1:8788");
        setStatusNote("proxy preview 127.0.0.1:8788");
      }
    } catch (err) {
      setStatusNote(`proxy error: ${String(err)}`);
    }
  }, [proxyAddr]);

  const handleStartLab = useCallback(async () => {
    try {
      const res = await invokeNative<{ base_url: string; scope_host: string }>("start_lab_session");
      if (res) {
        setLabBaseUrl(res.base_url);
        setScopeHosts([res.scope_host]);
        setAllowLoopbackLab(true);
        setStatusNote(`lab running ${res.base_url}`);
        await refreshLiveWorkspace();
      } else {
        setLabBaseUrl("http://127.0.0.1:3000");
        setScopeHosts(["127.0.0.1:3000"]);
        setAllowLoopbackLab(true);
        setStatusNote("lab preview http://127.0.0.1:3000");
      }
    } catch (err) {
      setStatusNote(`lab error: ${String(err)}`);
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
        setStatusNote(`assessment done · ${res.verified_findings.length} verified`);
        await refreshLiveWorkspace();
        setActiveView("findings");
        if (layoutMode === "focus") {
          setLayoutMode("split");
        }
      } else {
        setStatusNote("run inside Penta.app for live HTTP assessment");
      }
    } catch (err) {
      setStatusNote(`assessment error: ${String(err)}`);
    } finally {
      setAssessmentBusy(false);
    }
  }, [labBaseUrl, scopeHosts, refreshLiveWorkspace, layoutMode]);

  const selectView = useCallback((view: WorkbenchView) => {
    setActiveView(view);
    setFocusedTile("workspace");
    setLayoutMode((prev) => (prev === "focus" ? "split" : prev));
  }, []);

  // Tern keyboard shortcuts: Cmd+K, Cmd+J, Cmd+\, Cmd+B, Cmd+T (new shell), Cmd+1..8, Cmd+,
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
        setTerminalVisible((v) => !v);
        return;
      }
      if (e.key === "\\") {
        e.preventDefault();
        setTerminalVisible(true);
        setLayoutMode((m) => (m === "split" ? "stack" : m === "stack" ? "focus" : "split"));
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
        selectView(target);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectView]);

  const paletteActions = useMemo<PaletteAction[]>(
    () => [
      {
        id: "shell-new",
        group: "Session",
        label: "New shell session",
        run: handleAddShell,
      },
      {
        id: "layout-split",
        group: "Layout",
        label: "Tern Split (Terminal + Block side-by-side)",
        shortcut: "⌘\\",
        run: () => {
          setTerminalVisible(true);
          setLayoutMode("split");
        },
      },
      {
        id: "layout-stack",
        group: "Layout",
        label: "Stack (Block top + Terminal bottom)",
        run: () => {
          setTerminalVisible(true);
          setLayoutMode("stack");
        },
      },
      {
        id: "layout-focus",
        group: "Layout",
        label: "Focus Terminal (Full-screen shell)",
        run: () => {
          setTerminalVisible(true);
          setLayoutMode("focus");
        },
      },
      {
        id: "nav-history",
        group: "Block",
        label: "HTTP History",
        shortcut: "⌘1",
        run: () => selectView("history"),
      },
      {
        id: "nav-intercept",
        group: "Block",
        label: "Intercept & Rewrite",
        shortcut: "⌘2",
        run: () => selectView("intercept"),
      },
      {
        id: "nav-repeater",
        group: "Block",
        label: "Repeater & Probe",
        shortcut: "⌘3",
        run: () => selectView("repeater"),
      },
      {
        id: "nav-findings",
        group: "Block",
        label: "Findings",
        shortcut: "⌘4",
        run: () => selectView("findings"),
      },
      {
        id: "nav-graph",
        group: "Block",
        label: "Attack Graph",
        shortcut: "⌘5",
        run: () => selectView("graph"),
      },
      {
        id: "nav-agent",
        group: "Block",
        label: "Agent & Mentor",
        shortcut: "⌘6",
        run: () => selectView("agent"),
      },
      {
        id: "nav-tools",
        group: "Block",
        label: "Tools & Guides",
        shortcut: "⌘7",
        run: () => selectView("tools"),
      },
      {
        id: "nav-notes",
        group: "Block",
        label: "Notes",
        shortcut: "⌘8",
        run: () => selectView("notes"),
      },
      {
        id: "nav-settings",
        group: "Block",
        label: "Settings & Scope",
        shortcut: "⌘,",
        run: () => selectView("settings"),
      },
      {
        id: "act-proxy",
        group: "Daemon",
        label: proxyAddr ? "Stop MITM Proxy" : "Start MITM Proxy (:8788)",
        run: () => void handleToggleProxy(),
      },
      {
        id: "act-lab",
        group: "Daemon",
        label: labBaseUrl ? "Assess Practice Lab" : "Start Practice Lab",
        run: () => void (labBaseUrl ? handleRunAssessment() : handleStartLab()),
      },
      {
        id: "act-theme",
        group: "Theme",
        label:
          theme === "dark" ? "Switch to Kami Light (warm paper)" : "Switch to Tokyo Night (dark)",
        run: () => setTheme((t) => (t === "dark" ? "light" : "dark")),
      },
    ],
    [
      handleAddShell,
      selectView,
      proxyAddr,
      labBaseUrl,
      theme,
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
    setStatusNote(`scope updated (${allow.length} allowed)`);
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

  const workspaceVisible = !(terminalVisible && layoutMode === "focus");
  const showGutter = terminalVisible && workspaceVisible;
  const termSizeStyle: React.CSSProperties | undefined =
    layoutMode === "split"
      ? { width: `${splitPct}%` }
      : layoutMode === "stack"
        ? { height: `${stackPx}px` }
        : undefined;

  return (
    <div className="wb-shell">
      <header className="wb-topbar">
        <div className="wb-topbar-left">
          <button
            type="button"
            className="wb-icon-btn"
            aria-label="Toggle rail"
            title="Toggle session rail (⌘B)"
            onClick={() => setSidebarCollapsed((c) => !c)}
          >
            <PanelLeft size={14} />
          </button>
          <span className="wb-brand">
            <span className="wb-brand-glyph">p</span>
            penta
          </span>
          <button
            type="button"
            className="wb-status-pill"
            title="Configure allowed scope"
            onClick={() => selectView("settings")}
          >
            <span className={`wb-dot ${scopeHosts.length > 0 ? "ok" : ""}`} />
            <span>{scopeHosts[0] ?? "scope: closed"}</span>
          </button>

          <div className="wb-seg">
            <button
              type="button"
              className={`wb-seg-btn ${layoutMode === "split" && terminalVisible ? "active" : ""}`}
              title="Tern Split: Terminal + Block side-by-side (⌘\)"
              onClick={() => {
                setTerminalVisible(true);
                setLayoutMode("split");
              }}
            >
              <Columns2 size={11} />
              split
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${layoutMode === "stack" && terminalVisible ? "active" : ""}`}
              title="Stack: Block above Terminal"
              onClick={() => {
                setTerminalVisible(true);
                setLayoutMode("stack");
              }}
            >
              <Rows2 size={11} />
              stack
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${layoutMode === "focus" && terminalVisible ? "active" : ""}`}
              title="Focus: Full-screen Terminal"
              onClick={() => {
                setTerminalVisible(true);
                setLayoutMode("focus");
                setFocusedTile("terminal");
              }}
            >
              <Maximize2 size={10} />
              focus
            </button>
          </div>
        </div>

        <button
          type="button"
          className="wb-cmd-trigger"
          aria-label="Open command palette"
          onClick={() => setPaletteOpen(true)}
        >
          <span className="wb-toolbar-group">
            <Search size={12} />
            <span>jump to block, shell, action...</span>
          </span>
          <span className="wb-kbd">⌘K</span>
        </button>

        <div className="wb-topbar-right">
          <button
            type="button"
            className={`wb-status-pill ${proxyAddr ? "live" : ""}`}
            onClick={() => void handleToggleProxy()}
          >
            <Radio size={11} />
            <span>
              {proxyAddr ? `proxy :${proxyAddr.split(":")[1] ?? proxyAddr}` : "proxy off"}
            </span>
          </button>

          <button
            type="button"
            className={`wb-status-pill ${terminalVisible ? "active" : ""}`}
            title="Toggle terminal tile (⌘J)"
            onClick={() => setTerminalVisible((v) => !v)}
          >
            <Terminal size={11} />
            <span>shell</span>
            <span className="wb-kbd">⌘J</span>
          </button>

          <button
            type="button"
            className="wb-status-pill"
            aria-label={
              theme === "dark" ? "Switch to Kami light theme" : "Switch to Tokyo Night dark theme"
            }
            title={theme === "dark" ? "Switch to Kami paper theme" : "Switch to Tokyo Night theme"}
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          >
            {theme === "dark" ? <Sun size={12} /> : <Moon size={12} />}
            <span>{theme === "dark" ? "tokyo" : "kami"}</span>
          </button>
        </div>
      </header>

      <div className={`wb-body ${sidebarCollapsed ? "collapsed" : ""}`}>
        <aside className="wb-sidebar" aria-label="Session and block rail">
          <nav className="wb-nav-scroll">
            {/* Tern-style Live Shells Rail */}
            <div className="wb-nav-group">
              <div className="wb-nav-heading-row">
                <span className="wb-nav-heading">Sessions</span>
                <button
                  type="button"
                  className="wb-term-icon-btn"
                  style={{ width: 18, height: 18 }}
                  aria-label="Add shell session"
                  title="New shell session"
                  onClick={handleAddShell}
                >
                  <Plus size={12} />
                </button>
              </div>
              {shellTabs.map((tab) => {
                const isSelected =
                  terminalVisible && focusedTile === "terminal" && activeShellId === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    title={tab.title}
                    className={`wb-nav-item ${isSelected ? "active" : ""}`}
                    onClick={() => {
                      setActiveShellId(tab.id);
                      setTerminalVisible(true);
                      setFocusedTile("terminal");
                    }}
                  >
                    <span className="wb-nav-item-label mono">
                      <span className="wb-dot ok" />
                      <span className="wb-nav-text">{tab.title}</span>
                    </span>
                    <span className="wb-nav-meta">live</span>
                  </button>
                );
              })}
            </div>

            {/* Companion Surface Blocks */}
            <div className="wb-nav-group">
              <div className="wb-nav-heading-row">
                <span className="wb-nav-heading">Proxy & Test</span>
              </div>
              <button
                type="button"
                title="HTTP History (⌘1)"
                className={`wb-nav-item ${activeView === "history" && workspaceVisible ? "active" : ""}`}
                onClick={() => selectView("history")}
              >
                <span className="wb-nav-item-label">
                  <Activity size={13} />
                  <span className="wb-nav-text">HTTP History</span>
                </span>
                <span className="wb-nav-meta">
                  {exchanges.length > 0 ? exchanges.length : "⌘1"}
                </span>
              </button>
              <button
                type="button"
                title="Intercept & Rewrite (⌘2)"
                className={`wb-nav-item ${activeView === "intercept" && workspaceVisible ? "active" : ""}`}
                onClick={() => selectView("intercept")}
              >
                <span className="wb-nav-item-label">
                  <PauseCircle size={13} />
                  <span className="wb-nav-text">Intercept</span>
                </span>
                <span className="wb-nav-meta">
                  {interceptEnabled && <span className="wb-dot warn" />}
                  {pendingIntercepts.length > 0 ? pendingIntercepts.length : "⌘2"}
                </span>
              </button>
              <button
                type="button"
                title="Repeater & Probe (⌘3)"
                className={`wb-nav-item ${activeView === "repeater" && workspaceVisible ? "active" : ""}`}
                onClick={() => selectView("repeater")}
              >
                <span className="wb-nav-item-label">
                  <Repeat size={13} />
                  <span className="wb-nav-text">Repeater</span>
                </span>
                <span className="wb-nav-meta">⌘3</span>
              </button>
            </div>

            <div className="wb-nav-group">
              <div className="wb-nav-heading-row">
                <span className="wb-nav-heading">Intel & Surface</span>
              </div>
              <button
                type="button"
                title="Findings (⌘4)"
                className={`wb-nav-item ${activeView === "findings" && workspaceVisible ? "active" : ""}`}
                onClick={() => selectView("findings")}
              >
                <span className="wb-nav-item-label">
                  <ShieldCheck size={13} />
                  <span className="wb-nav-text">Findings</span>
                </span>
                <span className="wb-nav-meta">{findings.length > 0 ? findings.length : "⌘4"}</span>
              </button>
              <button
                type="button"
                title="Attack Graph (⌘5)"
                className={`wb-nav-item ${activeView === "graph" && workspaceVisible ? "active" : ""}`}
                onClick={() => selectView("graph")}
              >
                <span className="wb-nav-item-label">
                  <GitBranch size={13} />
                  <span className="wb-nav-text">Attack Graph</span>
                </span>
                <span className="wb-nav-meta">⌘5</span>
              </button>
              <button
                type="button"
                title="Agent & Mentor (⌘6)"
                className={`wb-nav-item ${activeView === "agent" && workspaceVisible ? "active" : ""}`}
                onClick={() => selectView("agent")}
              >
                <span className="wb-nav-item-label">
                  <Bot size={13} />
                  <span className="wb-nav-text">Agent</span>
                </span>
                <span className="wb-nav-meta">⌘6</span>
              </button>
              <button
                type="button"
                title="Tools & Guides (⌘7)"
                className={`wb-nav-item ${activeView === "tools" && workspaceVisible ? "active" : ""}`}
                onClick={() => selectView("tools")}
              >
                <span className="wb-nav-item-label">
                  <Wrench size={13} />
                  <span className="wb-nav-text">Tools & Guides</span>
                </span>
                <span className="wb-nav-meta">⌘7</span>
              </button>
              <button
                type="button"
                title="Notes (⌘8)"
                className={`wb-nav-item ${activeView === "notes" && workspaceVisible ? "active" : ""}`}
                onClick={() => selectView("notes")}
              >
                <span className="wb-nav-item-label">
                  <FileText size={13} />
                  <span className="wb-nav-text">Notes</span>
                </span>
                <span className="wb-nav-meta">⌘8</span>
              </button>
              <button
                type="button"
                title="Settings (⌘,)"
                className={`wb-nav-item ${activeView === "settings" && workspaceVisible ? "active" : ""}`}
                onClick={() => selectView("settings")}
              >
                <span className="wb-nav-item-label">
                  <Settings size={13} />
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
                  style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                >
                  {labBaseUrl ? `lab :${new URL(labBaseUrl).port}` : "practice lab"}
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
                  {assessmentBusy ? "scan" : "assess"}
                </button>
              ) : (
                <button
                  type="button"
                  className="wb-btn wb-btn-xs"
                  onClick={() => void handleStartLab()}
                >
                  start
                </button>
              )}
            </div>
          </div>
        </aside>

        {/* Tern Floating Tiled Studio: Terminal Tile + Draggable Gutter + Companion Block Tile */}
        <div ref={studioRef} className={`wb-studio ${layoutMode === "stack" ? "stack" : ""}`}>
          <TerminalPane
            tabs={shellTabs}
            activeId={activeShellId}
            visible={terminalVisible}
            focused={focusedTile === "terminal"}
            layoutMode={layoutMode}
            splitSizeStyle={termSizeStyle}
            theme={theme}
            pastedCommand={pastedCommand}
            proxyAddr={proxyAddr}
            labBaseUrl={labBaseUrl}
            onFocusTile={() => setFocusedTile("terminal")}
            onSelectTab={(id) => {
              setActiveShellId(id);
              setFocusedTile("terminal");
            }}
            onAddTab={handleAddShell}
            onCloseTab={handleCloseShell}
            onConsumePaste={() => setPastedCommand(null)}
            onToggleMaximize={() => setLayoutMode((m) => (m === "focus" ? "split" : "focus"))}
            onHideTerminal={() => setTerminalVisible(false)}
          />

          {showGutter && (
            <hr
              aria-label="Resize studio tiles"
              aria-valuenow={layoutMode === "split" ? splitPct : stackPx}
              aria-valuemin={layoutMode === "split" ? 24 : 140}
              aria-valuemax={layoutMode === "split" ? 76 : 600}
              tabIndex={0}
              className={`wb-gutter ${layoutMode === "split" ? "col" : "row"} ${draggingGutter ? "dragging" : ""}`}
              onMouseDown={() => setDraggingGutter(true)}
              onDoubleClick={() => {
                if (layoutMode === "split") {
                  setSplitPct(50);
                } else {
                  setStackPx(260);
                }
              }}
              onKeyDown={(e) => {
                if (layoutMode === "split") {
                  if (e.key === "ArrowLeft") {
                    setSplitPct((p) => Math.max(24, p - 4));
                  } else if (e.key === "ArrowRight") {
                    setSplitPct((p) => Math.min(76, p + 4));
                  }
                } else if (e.key === "ArrowUp") {
                  setStackPx((h) => Math.min(600, h + 24));
                } else if (e.key === "ArrowDown") {
                  setStackPx((h) => Math.max(140, h - 24));
                }
              }}
            />
          )}

          <main
            className={`wb-tile wb-tile-workspace ${focusedTile === "workspace" ? "focused" : ""} ${!workspaceVisible ? "hidden" : ""}`}
            onMouseDown={() => setFocusedTile("workspace")}
          >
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
        </div>
      </div>

      <footer className="wb-statusbar">
        <div className="wb-statusbar-group">
          <span>{native ? "native pty" : "preview"}</span>
          <span>{formatScopeBadge(scopeHosts)}</span>
          <span>{workspaceDir}</span>
        </div>
        <div className="wb-statusbar-group">
          <span>{theme === "dark" ? "tokyo-night" : "kami"}</span>
          <span>{layoutMode}</span>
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
