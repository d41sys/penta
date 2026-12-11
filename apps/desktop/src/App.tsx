import {
  register as registerGlobalShortcut,
  unregister as unregisterGlobalShortcut,
} from "@tauri-apps/plugin-global-shortcut";
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { ApprovalModal } from "./components/ApprovalModal";
import { AuthzPane } from "./components/AuthzPane";
import { CollaboratorPane } from "./components/CollaboratorPane";
import { CommandPalette, type PaletteAction } from "./components/CommandPalette";
import { ComparerPane } from "./components/ComparerPane";
import {
  ContextMenu,
  type ContextMenuEntry,
  type ContextMenuState,
} from "./components/ContextMenu";
import { DashboardPane } from "./components/DashboardPane";
import { DecoderPane } from "./components/DecoderPane";
import { DiscoverGuide, shouldShowDiscoverOnLaunch } from "./components/DiscoverGuide";
import { DocsNotesPane } from "./components/DocsNotesPane";
import { DualGraphPane } from "./components/DualGraphPane";
import { ExtensionsPane } from "./components/ExtensionsPane";
import { FindingsPane } from "./components/FindingsPane";
import { SessionRulesPane } from "./components/findings/SessionRulesPane";
import { IntruderPane } from "./components/IntruderPane";
import {
  buildKeyboardShortcuts,
  KeyboardShortcutsModal,
} from "./components/KeyboardShortcutsModal";
import { LoggerPane } from "./components/LoggerPane";
import { MentorPane } from "./components/MentorPane";
import { MessageActionsProvider } from "./components/MessageContextMenu";
import { type AppNotification, NotificationCenter } from "./components/NotificationCenter";
import { OrganizerPane } from "./components/OrganizerPane";
import {
  AddIcon,
  BellIcon,
  CloseIcon,
  CodeSquareIcon,
  Columns2Icon,
  CopyIcon,
  DiplomaVerifiedIcon,
  FlaskIcon,
  Folder2Icon,
  GlobalIcon,
  Home2Icon,
  MagnifierIcon,
  MenuDotsIcon,
  MoonIcon,
  PANE_ICONS,
  PlayIcon,
  RadioMinimalisticIcon,
  Rows2Icon,
  SettingsIcon,
  ShieldWarningIcon,
  Sun2Icon,
  TrashBinMinimalisticIcon,
} from "./components/PentaIcons";
import { PentaSpinner } from "./components/PentaSpinner";
import { PluginSidebar } from "./components/PluginSidebar";
import { PocPane } from "./components/PocPane";
import { ProtectionPane } from "./components/ProtectionPane";
import { RuneKeybind, RuneToast } from "./components/RunePrimitives";
import { ScanTasksPane } from "./components/ScanTasksPane";
import { SequencerPane } from "./components/SequencerPane";
import { SettingsPane } from "./components/SettingsPane";
import { SideQuestionDrawer } from "./components/SideQuestionDrawer";
import { OutOfScopeCapturePrompt, SiteMapPane } from "./components/SiteMapPane";
import { PaneDropPreview, SplitTree, usePaneDrag } from "./components/SplitTree";
import { TerminalPane } from "./components/TerminalPane";
import { CurlImportDialog } from "./components/traffic/CurlImportDialog";
import { HistoryPane } from "./components/traffic/HistoryPane";
import { type InterceptActions, InterceptPane } from "./components/traffic/InterceptPane";
import { RepeaterPane } from "./components/traffic/RepeaterPane";
import { WebSocketsPane } from "./components/traffic/WebSocketsPane";
import { IconButton, Pressable } from "./components/ui";
import { WidgetBar } from "./components/WidgetBar";
import { WorkflowPane } from "./components/WorkflowPane";
import { WorkspacePathDialog } from "./components/WorkspacePathDialog";
import { useLlmConfig } from "./lib/agentSettings";
import { registerAgentMessageAction } from "./lib/agentTasks";
import {
  type AppearanceConfig,
  applyAppearanceToDocument,
  loadAppearance,
  resolveTheme,
  type SplitPlacement,
  saveAppearance,
  subscribeSystemTheme,
  systemPrefersDark,
  zoomTermFontSize,
} from "./lib/appearance";
import { askInApp } from "./lib/ask";
import { registerAuthzMessageAction } from "./lib/authz";
import { playCloseAnimation } from "./lib/closeAnimation";
import { OPEN_COLLABORATOR_EVENT, registerCollaboratorMessageAction } from "./lib/collaborator";
import { registerRunScriptAction } from "./lib/extensions";
import { defaultHistoryFilter, type TrafficQueryResult, toNativeQuery } from "./lib/historyFilter";
import { useInterceptQueue } from "./lib/interceptQueue";
import { type InterceptState, interceptSummary } from "./lib/interceptRules";
import {
  findTraffic,
  invokeNative,
  isTauriRuntime,
  listenNative,
  listTraffic,
  STARTER_PLUGINS,
} from "./lib/ipc";
import { registerJwtAttackMessageAction } from "./lib/jwt";
import {
  type CommandId,
  commandForKey,
  eventChord,
  formatChord,
  normalizeChord,
  type ResolvedKeymap,
  resolveKeymap,
  toAccelerator,
} from "./lib/keymap";
import {
  ALL_LIVE_TARGETS,
  exchangeIdsToLoad,
  type LiveTarget,
  liveTargetsForEvent,
  mergeExchanges,
} from "./lib/liveRefresh";
import {
  messageShortcutAction,
  registerWorkbenchMessageActions,
  resolveMessage,
} from "./lib/messageActions";
import { onNotify } from "./lib/notify";
import { registerOrganizerMessageAction } from "./lib/organizer";
import {
  focusTarget,
  type PaneDirection,
  type SplitDirection,
  splitDirection,
} from "./lib/paneNav";
import { registerPocMessageActions } from "./lib/poc";
import { guessScheme, parseHttpUrl } from "./lib/rawHttp";
import {
  registerApiScanMessageAction,
  registerDesyncScanMessageAction,
  registerParamDiscoveryMessageAction,
  registerScanMessageAction,
} from "./lib/scanTasks";
import {
  OPEN_SETTINGS_EVENT,
  openSettingsEntry,
  SETTINGS_REGISTRY,
  type SettingsEntry,
} from "./lib/settingsRegistry";
import { promptOutOfScopeCaptureIfNeeded } from "./lib/siteMap";
import {
  applyDrop,
  closeLeaf,
  countLeaves,
  type DragSource,
  type DropTarget,
  findFirstTerminalId,
  findLeafByKind,
  listLeaves,
  PANE_CATALOG,
  splitLeaf,
  tabDisplayTitle,
  updateRatio,
} from "./lib/splitTree";
import { applyUiLook } from "./lib/terminal/look";
import { newTerminalCwd, rememberSpawnCwd } from "./lib/terminal/spawnCwd";
import {
  clearTerminal,
  disposeTerminal,
  getTerminalSelection,
  pasteToTerminal,
  sendLineToTerminal,
  setTerminalPoolAppearance,
  setTerminalPoolMeta,
  terminalLiveState,
} from "./lib/terminalPool";
import type {
  ApprovalRecord,
  FindingItem,
  GraphEdgeData,
  GraphNodeData,
  InterceptResolution,
  LeafPane,
  MentorCardItem,
  OperatingMode,
  PaneKind,
  PendingApproval,
  PluginItem,
  RepeaterRequest,
  RewriteRuleItem,
  TrafficExchangeItem,
  VaultRoleItem,
  WorkspaceCatalog,
  WorkspaceInfoPayload,
  WorkspaceTab,
  WsFrameItem,
} from "./lib/types";
import { animateSlideEnter, useFlipIndicator } from "./lib/useFlipSlide";
import { feedWheel, IDLE_WHEEL_GATE, wheelTravel } from "./lib/wheelTabs";
import { toggleWidgetBar, widgetBarShown } from "./lib/widgets";
import { openWorkspace, requiresApprovalForPlugin } from "./lib/workspace";
import { PaneErrorBoundary } from "./PaneErrorBoundary";
import { setTspViewSettings } from "./tsp/settings";

/** Recent exchanges (with bodies) kept in memory for Repeater, Comparer and message lookups. */
const TRAFFIC_CACHE_SIZE = 250;
/** The width the workspace badge, a tab and `+` need before the header folds its tools away. */
const HEADER_TABS_ROOM_PX = 320;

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

/** The tile of `paneId` inside a tab's canvas. */
function findPane(canvas: HTMLElement | undefined, paneId: string): HTMLElement | null {
  return canvas?.querySelector<HTMLElement>(`[data-pane-id="${CSS.escape(paneId)}"]`) ?? null;
}

/**
 * Focuses a block's tile once its tab shows, unless focus is already inside it, so keys (⌘R,
 * arrows) reach the block a shortcut just opened instead of the page.
 */
function focusTileSoon(canvases: Map<string, HTMLElement>, tabId: string, paneId: string): void {
  requestAnimationFrame(() => {
    const tile = findPane(canvases.get(tabId), paneId);
    if (tile && !tile.contains(document.activeElement)) {
      tile.focus({ preventScroll: true });
    }
  });
}

/** A tooltip with its shortcut, when it has one. */
function withShortcut(text: string, keys: string | undefined): string {
  return keys ? `${text} (${keys})` : text;
}

/** The shortcut that splits `direction` under Split placement; none while it depends on room. */
function splitShortcut(
  keymap: ResolvedKeymap,
  placement: SplitPlacement,
  direction: SplitDirection,
): string | undefined {
  if (placement === "room") {
    return undefined;
  }
  const along: SplitDirection = placement === "right" ? "horizontal" : "vertical";
  return keymap.label(direction === along ? "split.right" : "split.down");
}

export function App() {
  const [appearance, setAppearance] = useState<AppearanceConfig>(loadAppearance);
  const systemDark = useSyncExternalStore(subscribeSystemTheme, systemPrefersDark);
  const theme = resolveTheme(appearance.theme, systemDark);
  const setTheme = useCallback((updater: (prev: "dark" | "light") => "dark" | "light") => {
    setAppearance((prev) => ({
      ...prev,
      theme: updater(resolveTheme(prev.theme, systemPrefersDark())),
    }));
  }, []);
  const [paletteOpen, setPaletteOpen] = useState(false);
  /** The palette's `/btw` drawer, with the question typed after `/btw` (if any). */
  const [btw, setBtw] = useState<{ question?: string } | null>(null);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [discoverOpen, setDiscoverOpen] = useState(shouldShowDiscoverOnLaunch);
  const [curlImportOpen, setCurlImportOpen] = useState(false);
  const [addMenuOpen, setAddMenuOpen] = useState(false);
  const [addMenuLeft, setAddMenuLeft] = useState<number>(12);
  const addBtnRef = useRef<HTMLButtonElement | null>(null);
  const headerRef = useRef<HTMLElement | null>(null);

  // Default launch: single full-bleed Terminal tile (Terminal 1), zero sidebar
  const [tabs, setTabs] = useState<WorkspaceTab[]>([
    {
      id: "tab-1",
      root: { type: "leaf", pane: { id: "shell-1", kind: "terminal", title: "Terminal 1" } },
      focusedPaneId: "shell-1",
    },
  ]);
  const [activeTabId, setActiveTabId] = useState<string>("tab-1");
  const nextShellRef = useRef(2);
  const nextPaneRef = useRef(2);
  const nextTabRef = useRef(2);

  const [workspaceDir, setWorkspaceDir] = useState<string>("~/.penta/workspace");
  const [workspaceName, setWorkspaceName] = useState("Default");
  const [workspaceCatalog, setWorkspaceCatalog] = useState<WorkspaceCatalog | null>(null);
  const [workspaceDialog, setWorkspaceDialog] = useState<"create" | "open" | null>(null);
  const [scopeHosts, setScopeHosts] = useState<string[]>([]);
  const [denyHosts, setDenyHosts] = useState<string[]>([]);
  const [allowLoopbackLab, setAllowLoopbackLab] = useState(false);
  const [labBaseUrl, setLabBaseUrl] = useState<string | null>(null);

  const [mode, setMode] = useState<OperatingMode>("guided_learn");
  const [plugins, setPlugins] = useState<PluginItem[]>(STARTER_PLUGINS);
  const [activeGuide, setActiveGuide] = useState<PluginItem | null>(STARTER_PLUGINS[0] ?? null);
  const [notes, setNotes] = useState(
    "# Engagement notes\n\nRecord target scope, observations, and reproducible commands here.\n",
  );
  const [notesSavedLabel, setNotesSavedLabel] = useState("Saved");
  const [repeaterSeed, setRepeaterSeed] = useState<RepeaterRequest | null>(null);
  const [decoderSeed, setDecoderSeed] = useState<string | null>(null);
  const [comparerSeed, setComparerSeed] = useState<{ left?: string; right?: string } | null>(null);
  const [historyQuerySeed, setHistoryQuerySeed] = useState<string | null>(null);
  const [intruderSeed, setIntruderSeed] = useState<RepeaterRequest | null>(null);
  const [sequencerSeed, setSequencerSeed] = useState<RepeaterRequest | null>(null);

  const [exchanges, setExchanges] = useState<TrafficExchangeItem[]>([]);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [mentorCards, setMentorCards] = useState<MentorCardItem[]>([]);
  const [assetNodes, setAssetNodes] = useState<GraphNodeData[]>([]);
  const [assetEdges, setAssetEdges] = useState<GraphEdgeData[]>([]);
  const [explorationNodes, setExplorationNodes] = useState<GraphNodeData[]>([]);
  const [explorationEdges, setExplorationEdges] = useState<GraphEdgeData[]>([]);

  /** Forward / drop for the message the Intercept pane is showing; the shortcuts call these. */
  const interceptActions = useRef<InterceptActions | null>(null);
  const [rewriteRules, setRewriteRules] = useState<RewriteRuleItem[]>([]);
  const [wsFrames, setWsFrames] = useState<WsFrameItem[]>([]);
  const [vaultRoles, setVaultRoles] = useState<VaultRoleItem[]>([]);
  const llmConfig = useLlmConfig();

  const [interceptEnabled, setInterceptEnabled] = useState(false);
  const {
    items: pendingIntercepts,
    refresh: refreshInterceptQueue,
    settle: settleIntercept,
  } = useInterceptQueue(interceptEnabled);
  const [proxyAddr, setProxyAddr] = useState<string | null>(null);
  const [openingBrowser, setOpeningBrowser] = useState(false);
  const [assessmentBusy, setAssessmentBusy] = useState(false);
  const [approval, setApproval] = useState<PendingApproval | null>(null);
  const [approvalRecords, setApprovalRecords] = useState<ApprovalRecord[]>(() => {
    if (typeof window === "undefined") {
      return [];
    }
    try {
      const raw = window.localStorage.getItem("penta-approvals-v1");
      return raw ? (JSON.parse(raw) as ApprovalRecord[]) : [];
    } catch {
      return [];
    }
  });
  const [notifications, setNotifications] = useState<AppNotification[]>([]);
  const [notifOpen, setNotifOpen] = useState(false);
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null);
  // One strip per tab position: a new container lets the gliding pills measure afresh.
  const topStripRef = useRef<HTMLDivElement | null>(null);
  const sideStripRef = useRef<HTMLDivElement | null>(null);
  const sideTabs = appearance.tabsPosition === "side";
  const tabStripRef = sideTabs ? sideStripRef : topStripRef;
  const tabIndicatorRef = useRef<HTMLDivElement | null>(null);
  const tabHoverRef = useRef<HTMLDivElement | null>(null);
  const tabElsRef = useRef<Map<string, HTMLDivElement>>(new Map());
  const [hoveredTabId, setHoveredTabId] = useState<string | null>(null);
  const tabCanvasRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const prevActiveTabRef = useRef<{ id: string; index: number }>({ id: "tab-1", index: 0 });
  const addPopoverRef = useRef<HTMLDivElement | null>(null);
  const addSliderRef = useRef<HTMLSpanElement | null>(null);
  const addRowRefs = useRef<Map<PaneKind, HTMLDivElement>>(new Map());
  const [hoveredAddKind, setHoveredAddKind] = useState<PaneKind | null>(null);
  const [toast, setToast] = useState<{ text: string; tone: "info" | "error" } | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const pushNotification = useCallback(
    (title: string, tone: AppNotification["tone"] = "info", detail?: string) => {
      setNotifications((prev) =>
        [
          {
            id: `n-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            title,
            detail,
            tone,
            timestamp: Date.now(),
            read: false,
          },
          ...prev,
        ].slice(0, 40),
      );
    },
    [],
  );

  const showToast = useCallback(
    (text: string, tone: "info" | "error" = "info") => {
      setToast({ text, tone });
      pushNotification(text, tone === "error" ? "error" : "ok");
      if (toastTimerRef.current) {
        window.clearTimeout(toastTimerRef.current);
      }
      toastTimerRef.current = window.setTimeout(() => setToast(null), 3600);
    },
    [pushNotification],
  );

  // Messages from terminals and their programs.
  useEffect(() => onNotify(showToast), [showToast]);

  useEffect(() => {
    let active = true;
    void invokeNative<WorkspaceCatalog>("get_workspace_catalog")
      .then((catalog) => {
        if (active) setWorkspaceCatalog(catalog);
      })
      .catch((err) => {
        if (active) showToast(`Could not load recent workspaces: ${String(err)}`, "error");
      });
    return () => {
      active = false;
    };
  }, [showToast]);

  const switchToTab = useCallback(
    (nextTabId: string) => {
      if (nextTabId === activeTabId) {
        return;
      }
      setActiveTabId(nextTabId);
    },
    [activeTabId],
  );

  const recordApprovalDecision = useCallback(
    (item: PendingApproval, decision: "approved" | "denied") => {
      const entry: ApprovalRecord = {
        id: `apr-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: Date.now(),
        pluginId: item.pluginId,
        actionSummary: item.actionSummary,
        commandPreview: item.commandPreview,
        risk: item.risk,
        decision,
        reason: item.reason,
      };
      setApprovalRecords((prev) => {
        const next = [entry, ...prev].slice(0, 100);
        try {
          window.localStorage.setItem("penta-approvals-v1", JSON.stringify(next));
        } catch {
          // Ignore storage write errors
        }
        return next;
      });
      pushNotification(
        `${decision === "approved" ? "Approved" : "Denied"}: ${item.actionSummary}`,
        decision === "approved" ? "ok" : "warn",
        item.commandPreview,
      );
    },
    [pushNotification],
  );

  const activeTab = tabs.find((t) => t.id === activeTabId) ?? tabs[0];
  // The widget bar follows the focused pane while it is a terminal.
  const focusedTerminalId =
    activeTab &&
    listLeaves(activeTab.root).some(
      (leaf) => leaf.id === activeTab.focusedPaneId && leaf.kind === "terminal",
    )
      ? activeTab.focusedPaneId
      : null;

  useEffect(() => {
    applyAppearanceToDocument(appearance, theme);
    applyUiLook(appearance);
    saveAppearance(appearance);
    setTerminalPoolAppearance(appearance, theme);
    setTspViewSettings(appearance.programs);
  }, [appearance, theme]);

  useEffect(() => {
    setTerminalPoolMeta(proxyAddr, labBaseUrl);
  }, [proxyAddr, labBaseUrl]);

  // Close `+` popover on outside click / Escape
  useEffect(() => {
    if (!addMenuOpen) {
      setHoveredAddKind(null);
      return;
    }
    const onDown = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (!target?.closest(".tern-popover") && !target?.closest(".tern-add-wrap")) {
        setAddMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setAddMenuOpen(false);
      }
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [addMenuOpen]);

  const focusedPaneId = activeTab?.focusedPaneId ?? "";
  const { newTerminalFolder, startFolder } = appearance;
  const makeLeaf = useCallback(
    (kind: PaneKind): LeafPane => {
      if (kind === "terminal") {
        const n = nextShellRef.current++;
        const id = `shell-${n}`;
        // Its shell starts where New terminals says; null leaves it to the workspace folder.
        const focusedCwd = terminalLiveState(focusedPaneId)?.cwd ?? null;
        rememberSpawnCwd(id, newTerminalCwd(focusedCwd, null, newTerminalFolder, startFolder));
        return { id, kind: "terminal", title: `Terminal ${n}` };
      }
      const n = nextPaneRef.current++;
      const meta = PANE_CATALOG.find((p) => p.kind === kind);
      return { id: `${kind}-${n}`, kind, title: meta?.title ?? kind };
    },
    [focusedPaneId, newTerminalFolder, startFolder],
  );

  const openBlockInNewTab = useCallback(
    (kind: PaneKind) => {
      setAddMenuOpen(false);
      // Non-terminal panels are strictly singleton: focus existing instance instead of duplicating
      if (kind !== "terminal") {
        for (const tab of tabs) {
          const existing = findLeafByKind(tab.root, kind);
          if (existing) {
            setActiveTabId(tab.id);
            setTabs((prev) =>
              prev.map((t) => (t.id === tab.id ? { ...t, focusedPaneId: existing.id } : t)),
            );
            focusTileSoon(tabCanvasRefs.current, tab.id, existing.id);
            return;
          }
        }
      }
      const leaf = makeLeaf(kind);
      const tabId = `tab-${nextTabRef.current++}`;
      setTabs((prev) => [
        ...prev,
        { id: tabId, root: { type: "leaf", pane: leaf }, focusedPaneId: leaf.id },
      ]);
      setActiveTabId(tabId);
      if (kind !== "terminal") {
        focusTileSoon(tabCanvasRefs.current, tabId, leaf.id);
      }
    },
    [tabs, makeLeaf],
  );

  const splitFocusedWith = useCallback(
    (kind: PaneKind, direction: "horizontal" | "vertical", explicitPaneId?: string) => {
      setAddMenuOpen(false);
      // Non-terminal panels never duplicate inside a tab or across tabs
      if (kind !== "terminal") {
        const current = tabs.find((t) => t.id === activeTabId) ?? tabs[0];
        if (current) {
          const inCurrent = findLeafByKind(current.root, kind);
          if (inCurrent) {
            setTabs((prev) =>
              prev.map((t) => (t.id === current.id ? { ...t, focusedPaneId: inCurrent.id } : t)),
            );
            return;
          }
        }
        // If already open in another tab, move that singleton panel into this split
        let movedLeaf: LeafPane | null = null;
        let sourceTabId: string | null = null;
        for (const tab of tabs) {
          if (tab.id === activeTabId) {
            continue;
          }
          const found = findLeafByKind(tab.root, kind);
          if (found) {
            movedLeaf = found;
            sourceTabId = tab.id;
            break;
          }
        }
        const leafToInsert = movedLeaf ?? makeLeaf(kind);
        setTabs((prev) => {
          const updated: WorkspaceTab[] = [];
          for (const tab of prev) {
            if (tab.id === sourceTabId && movedLeaf) {
              const shrunk = closeLeaf(tab.root, movedLeaf.id);
              if (shrunk) {
                const rem = listLeaves(shrunk);
                updated.push({
                  ...tab,
                  root: shrunk,
                  focusedPaneId:
                    tab.focusedPaneId === movedLeaf.id ? (rem[0]?.id ?? "") : tab.focusedPaneId,
                });
              }
              continue;
            }
            if (tab.id === activeTabId) {
              const targetId = explicitPaneId ?? tab.focusedPaneId;
              updated.push({
                ...tab,
                root: splitLeaf(tab.root, targetId, direction, leafToInsert),
                focusedPaneId: leafToInsert.id,
              });
              continue;
            }
            updated.push(tab);
          }
          return updated;
        });
        return;
      }

      const newPane = makeLeaf("terminal");
      setTabs((prev) =>
        prev.map((tab) => {
          if (tab.id !== activeTabId) {
            return tab;
          }
          const targetId = explicitPaneId ?? tab.focusedPaneId;
          return {
            ...tab,
            root: splitLeaf(tab.root, targetId, direction, newPane),
            focusedPaneId: newPane.id,
          };
        }),
      );
    },
    [tabs, activeTabId, makeLeaf],
  );

  // The tabs as last changed, for closes that land after their exit animation.
  const tabsRef = useRef(tabs);
  tabsRef.current = tabs;

  /** Removes a tab and ends its terminals; false when it can't go (gone, or the last tab). */
  const removeTab = useCallback((tabId: string): boolean => {
    const current = tabsRef.current;
    const target = current.find((t) => t.id === tabId);
    if (!target || current.length <= 1) {
      return false;
    }
    for (const leaf of listLeaves(target.root)) {
      if (leaf.kind === "terminal") {
        disposeTerminal(leaf.id);
      }
    }
    const next = current.filter((t) => t.id !== tabId);
    tabsRef.current = next;
    setTabs((prev) => prev.filter((t) => t.id !== tabId));
    setActiveTabId((active) => (active === tabId ? (next[0]?.id ?? active) : active));
    return true;
  }, []);

  /** Removes a pane that has siblings and ends its terminal; false when it can't go. */
  const removePane = useCallback((tabId: string, paneId: string): boolean => {
    const target = tabsRef.current.find((t) => t.id === tabId);
    const leaf = target ? listLeaves(target.root).find((l) => l.id === paneId) : undefined;
    const nextRoot = target ? closeLeaf(target.root, paneId) : null;
    if (!leaf || !nextRoot) {
      return false;
    }
    if (leaf.kind === "terminal") {
      disposeTerminal(leaf.id);
    }
    const fallback = listLeaves(nextRoot)[0]?.id ?? "";
    const update = (t: WorkspaceTab): WorkspaceTab =>
      t.id === tabId
        ? {
            ...t,
            root: closeLeaf(t.root, paneId) ?? t.root,
            focusedPaneId: t.focusedPaneId === paneId ? fallback : t.focusedPaneId,
          }
        : t;
    tabsRef.current = tabsRef.current.map(update);
    setTabs((prev) => prev.map(update));
    return true;
  }, []);

  // Tabs and panes playing their exit, by `tab:<id>` / `pane:<id>`: a second close waits it out.
  const closingRef = useRef(new Set<string>());
  const closeAnimation = appearance.closeAnimation;
  /** Plays the exit (Settings → Close animation) on `el`, then runs `remove` once. */
  const closeAnimated = useCallback(
    async (key: string, el: HTMLElement | null, remove: () => boolean) => {
      if (closingRef.current.has(key)) {
        return;
      }
      closingRef.current.add(key);
      try {
        const { undo } = await playCloseAnimation(el, closeAnimation);
        if (!remove()) {
          undo();
        }
      } finally {
        closingRef.current.delete(key);
      }
    },
    [closeAnimation],
  );

  const closeTabNow = useCallback(
    (tabId: string) => {
      if (tabsRef.current.length <= 1) {
        return;
      }
      // The open tab's canvas plays the exit; a tab in the background, its chip.
      const el =
        tabId === activeTabId ? tabCanvasRefs.current.get(tabId) : tabElsRef.current.get(tabId);
      void closeAnimated(`tab:${tabId}`, el ?? null, () => removeTab(tabId));
    },
    [activeTabId, closeAnimated, removeTab],
  );

  const closePaneNow = useCallback(
    (tabId: string, paneId: string) => {
      const target = tabsRef.current.find((t) => t.id === tabId);
      if (!target) {
        return;
      }
      if (countLeaves(target.root) <= 1) {
        closeTabNow(tabId);
        return;
      }
      const el = findPane(tabCanvasRefs.current.get(tabId), paneId);
      void closeAnimated(`pane:${paneId}`, el, () => removePane(tabId, paneId));
    },
    [closeTabNow, closeAnimated, removePane],
  );

  // A confirmed close runs after the ask resolves: by then `tabs` may have changed.
  const closeNowRef = useRef({ tab: closeTabNow, pane: closePaneNow });
  closeNowRef.current = { tab: closeTabNow, pane: closePaneNow };

  const confirmClose = appearance.confirmClose;
  /** Whether closing these panes may go ahead, asking first as `confirmClose` says. */
  const askBeforeClosing = useCallback(
    async (leaves: readonly LeafPane[], name: string): Promise<boolean> => {
      const terminals = leaves.filter((leaf) => leaf.kind === "terminal");
      if (confirmClose === "never" || terminals.length === 0) {
        return true;
      }
      let running = 0;
      if (confirmClose === "running") {
        // false: a job other than the shell holds the pty. null (no session yet) or a failed
        // query count as an idle shell, so a close never hangs on the backend.
        const shellInFront = await Promise.all(
          terminals.map((leaf) =>
            invokeNative<boolean | null>("pty_shell_in_foreground", { sessionId: leaf.id }).catch(
              () => null,
            ),
          ),
        );
        running = shellInFront.filter((idle) => idle === false).length;
        if (running === 0) {
          return true;
        }
      }
      return askInApp(document.body, {
        message: `Close ${name}?`,
        detail:
          running === 0
            ? "Its terminal session ends."
            : running === 1
              ? "A program is still running in it; closing ends it."
              : `${running} programs are still running in it; closing ends them.`,
        confirmLabel: "Close",
      });
    },
    [confirmClose],
  );

  const handleCloseTab = useCallback(
    (tabId: string) => {
      const target = tabs.find((t) => t.id === tabId);
      if (!target || tabs.length <= 1 || closingRef.current.has(`tab:${tabId}`)) {
        return;
      }
      void askBeforeClosing(listLeaves(target.root), `tab “${tabDisplayTitle(target.root)}”`).then(
        (ok) => ok && closeNowRef.current.tab(tabId),
      );
    },
    [tabs, askBeforeClosing],
  );

  // Drag a pane by its header (or a tab by its tab) onto another pane or the tab bar.
  const handlePaneDrop = useCallback(
    (source: DragSource, target: DropTarget) => {
      const result = applyDrop(tabs, source, target, `tab-${nextTabRef.current}`);
      if (!result) {
        return;
      }
      if (target.kind === "new-tab") {
        nextTabRef.current++;
      }
      setTabs(result.tabs);
      setActiveTabId(result.activeTabId);
    },
    [tabs],
  );
  const paneDrag = usePaneDrag({
    tabs,
    activeTabId,
    onShowTab: setActiveTabId,
    onDrop: handlePaneDrop,
  });

  const handleClosePane = useCallback(
    (tabId: string, paneId: string) => {
      const target = tabs.find((t) => t.id === tabId);
      const leaf = target ? listLeaves(target.root).find((l) => l.id === paneId) : undefined;
      // The only pane of the only tab stays open, and one already closing needs no second ask.
      if (
        !target ||
        !leaf ||
        (tabs.length <= 1 && countLeaves(target.root) <= 1) ||
        closingRef.current.has(`pane:${paneId}`) ||
        closingRef.current.has(`tab:${tabId}`)
      ) {
        return;
      }
      void askBeforeClosing([leaf], leaf.title).then(
        (ok) => ok && closeNowRef.current.pane(tabId, paneId),
      );
    },
    [tabs, askBeforeClosing],
  );

  const sendCommandToTerminal = useCallback(
    (cmd: string) => {
      if (!activeTab) {
        return;
      }
      // 1. Prefer an existing terminal inside the active tab
      const existingInTab = findFirstTerminalId(activeTab.root);
      if (existingInTab) {
        setTabs((prev) =>
          prev.map((t) => (t.id === activeTab.id ? { ...t, focusedPaneId: existingInTab } : t)),
        );
        requestAnimationFrame(() => pasteToTerminal(existingInTab, cmd));
        return;
      }
      // 2. Reuse an existing terminal in another tab instead of spawning endless shells
      for (const tab of tabs) {
        const termId = findFirstTerminalId(tab.root);
        if (termId) {
          setActiveTabId(tab.id);
          setTabs((prev) =>
            prev.map((t) => (t.id === tab.id ? { ...t, focusedPaneId: termId } : t)),
          );
          requestAnimationFrame(() => pasteToTerminal(termId, cmd));
          return;
        }
      }
      // 3. Only create a new terminal if none exists anywhere
      const termLeaf = makeLeaf("terminal");
      setTabs((prev) =>
        prev.map((t) =>
          t.id === activeTab.id
            ? {
                ...t,
                root: splitLeaf(t.root, t.focusedPaneId, "horizontal", termLeaf),
                focusedPaneId: termLeaf.id,
              }
            : t,
        ),
      );
      requestAnimationFrame(() => pasteToTerminal(termLeaf.id, cmd));
    },
    [activeTab, tabs, makeLeaf],
  );

  const exchangesRef = useRef(exchanges);
  exchangesRef.current = exchanges;

  /** Replace the exchange cache with the newest exchanges (start-up, and after a purge). */
  const reloadTraffic = useCallback(async () => {
    const rows = await listTraffic(TRAFFIC_CACHE_SIZE);
    if (rows) setExchanges(rows);
  }, []);

  /** Load the exchanges captured after the newest cached one, and re-read cached pending ones. */
  const syncTraffic = useCallback(async () => {
    let newest = 0;
    for (const e of exchangesRef.current) newest = Math.max(newest, e.id);
    if (newest === 0) {
      await reloadTraffic();
      return;
    }
    const res = await invokeNative<TrafficQueryResult>("query_traffic_cmd", {
      filter: { ...toNativeQuery(defaultHistoryFilter()).filter, after_id: newest },
      inScopeOnly: false,
      sort: { column: "id", descending: true },
      page: { offset: 0, limit: TRAFFIC_CACHE_SIZE },
    });
    const ids = exchangeIdsToLoad(exchangesRef.current, res?.rows.map((r) => r.record.id) ?? []);
    if (ids.length === 0) return;
    const details = await Promise.all(ids.map((id) => findTraffic(id)));
    const fresh = details.filter((d): d is TrafficExchangeItem => d !== null);
    setExchanges((prev) => mergeExchanges(prev, fresh, TRAFFIC_CACHE_SIZE));
  }, [reloadTraffic]);

  const loadLive = useCallback(
    async (targets: ReadonlySet<LiveTarget>) => {
      const want = (t: LiveTarget) => targets.has(t);
      const [info, rawFindings, rawGraphs, rawMentor, rawRules, rawWs] = await Promise.all([
        want("info") ? invokeNative<WorkspaceInfoPayload>("get_workspace_info") : null,
        want("findings") ? invokeNative<NativeFinding[]>("list_findings") : null,
        want("graphs") ? invokeNative<NativeDualGraphs>("load_dual_graphs") : null,
        want("mentor") ? invokeNative<NativeMentorCard[]>("latest_mentor_cards") : null,
        want("rules") ? invokeNative<RewriteRuleItem[]>("list_rewrite_rules") : null,
        want("ws") ? invokeNative<WsFrameItem[]>("list_ws_frames", { limit: 200 }) : null,
        want("traffic") ? syncTraffic() : null,
      ]);

      if (info) {
        setWorkspaceDir(info.workspace_dir);
        setWorkspaceName(info.workspace_name);
        setScopeHosts(info.allow_hosts);
        setDenyHosts(info.deny_hosts);
        setAllowLoopbackLab(info.allow_loopback_lab);
        setProxyAddr(info.proxy_addr);
        setLabBaseUrl(info.lab_base_url);
        setInterceptEnabled(info.intercept_enabled);
        setVaultRoles(info.vault_roles);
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
            status: f.status === "verified" || f.status === "fixed" ? f.status : "candidate",
            assetId: f.asset_id ?? "unassigned",
            summary: f.summary,
            pocCurl: f.poc_script ?? "",
          })),
        );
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
    },
    [syncTraffic],
  );

  const refreshLiveWorkspace = useCallback(() => loadLive(ALL_LIVE_TARGETS), [loadLive]);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;
    let refreshTimer: number | undefined;
    let pendingTargets = new Set<LiveTarget>();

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

      unlisten = await listenNative<{ kind?: string; message?: string; payload?: unknown }>(
        "penta://event",
        (ev) => {
          if (!active) {
            return;
          }
          // A proxied browser emits dozens of events per page: gather what they changed and
          // refresh only that, once per burst.
          for (const target of liveTargetsForEvent(ev?.kind)) pendingTargets.add(target);
          if (pendingTargets.size === 0) return;
          refreshTimer ??= window.setTimeout(() => {
            refreshTimer = undefined;
            const targets = pendingTargets;
            pendingTargets = new Set();
            void loadLive(targets);
          }, 250);
        },
      );
    })();

    return () => {
      active = false;
      window.clearTimeout(refreshTimer);
      unlisten?.();
    };
  }, [refreshLiveWorkspace, loadLive]);

  const handleToggleProxy = useCallback(async () => {
    try {
      if (proxyAddr) {
        await invokeNative("stop_proxy_session");
        setProxyAddr(null);
        setInterceptEnabled(false);
        refreshInterceptQueue();
        showToast("MITM proxy stopped");
        return;
      }
      const res = await invokeNative<{ listen_addr: string; warnings: string[] }>(
        "start_proxy_session",
      );
      const addr = res ? res.listen_addr : "127.0.0.1:8788";
      setProxyAddr(addr);
      refreshInterceptQueue();
      showToast(`MITM proxy listening on ${addr}`);
      for (const warning of res?.warnings ?? []) {
        showToast(warning, "error");
      }
    } catch (err) {
      showToast(`Proxy error: ${String(err)}`, "error");
    }
  }, [proxyAddr, showToast, refreshInterceptQueue]);

  const scopeHost = scopeHosts[0];
  const defaultTargetUrl =
    labBaseUrl ??
    (scopeHost ? `${guessScheme(scopeHost)}://${scopeHost}` : "http://127.0.0.1:3000");

  const handleOpenBrowser = useCallback(async () => {
    if (openingBrowser) {
      return;
    }
    setOpeningBrowser(true);
    try {
      const result = await invokeNative<{
        browser: string;
        proxy_addr: string;
        profile_dir: string;
      }>("open_testing_browser", {
        startUrl: parseHttpUrl(defaultTargetUrl) ? defaultTargetUrl : null,
      });
      if (!result) {
        showToast("Opening a testing browser runs inside Penta.app.");
        return;
      }
      setProxyAddr(result.proxy_addr);
      showToast(`Opened ${result.browser} through ${result.proxy_addr}`);
      await refreshLiveWorkspace();
    } catch (err) {
      showToast(String(err), "error");
    } finally {
      setOpeningBrowser(false);
    }
  }, [defaultTargetUrl, openingBrowser, refreshLiveWorkspace, showToast]);

  const handleStartLab = useCallback(async () => {
    try {
      const res = await invokeNative<{ base_url: string; scope_host: string }>("start_lab_session");
      if (res) {
        await refreshLiveWorkspace();
        showToast(`Practice lab running at ${res.base_url}`);
      } else {
        const previewHost = "127.0.0.1:3000";
        setLabBaseUrl(`http://${previewHost}`);
        setScopeHosts((hosts) => (hosts.includes(previewHost) ? hosts : [...hosts, previewHost]));
        setAllowLoopbackLab(true);
        showToast(`Practice lab preview ready at http://${previewHost}`);
      }
    } catch (err) {
      showToast(`Lab error: ${String(err)}`, "error");
    }
  }, [refreshLiveWorkspace, showToast]);

  const handleRunAssessment = useCallback(async () => {
    if (!labBaseUrl) {
      return;
    }
    setAssessmentBusy(true);
    try {
      const res = await invokeNative<{ verified_findings: NativeFinding[] }>("run_lab_assessment", {
        baseUrl: labBaseUrl,
        scopeHost: new URL(labBaseUrl).host,
      });
      if (res) {
        await refreshLiveWorkspace();
        showToast(`Assessment finished: ${res.verified_findings.length} verified findings`);
        openBlockInNewTab("findings");
      } else {
        showToast("Live HTTP assessment runs inside Penta.app");
      }
    } catch (err) {
      showToast(`Assessment error: ${String(err)}`, "error");
    } finally {
      setAssessmentBusy(false);
    }
  }, [labBaseUrl, refreshLiveWorkspace, openBlockInNewTab, showToast]);

  useEffect(() => {
    const onOpen = (event: Event) =>
      openBlockInNewTab((event as CustomEvent<SettingsEntry>).detail.pane);
    window.addEventListener(OPEN_SETTINGS_EVENT, onOpen);
    return () => window.removeEventListener(OPEN_SETTINGS_EVENT, onOpen);
  }, [openBlockInNewTab]);

  useEffect(() => {
    void invokeNative("resume_rest_api").catch((err) =>
      showToast(`REST API did not start: ${String(err)}`, "error"),
    );
  }, [showToast]);

  const workspaceActions = useMemo<PaletteAction[]>(() => {
    const group = "Workspaces";
    return [
      {
        id: "workspace-new",
        group,
        label: "New workspace…",
        icon: <AddIcon size={14} />,
        run: () => setWorkspaceDialog("create"),
      },
      {
        id: "workspace-open",
        group,
        label: "Open workspace…",
        icon: <Home2Icon size={14} />,
        run: () => setWorkspaceDialog("open"),
      },
      ...(workspaceCatalog?.recent ?? [])
        .filter((entry) => entry.path !== workspaceCatalog?.current)
        .map(({ path, name }) => ({
          id: `workspace-recent:${path}`,
          group,
          label: `Open recent: ${name}`,
          keywords: path,
          run: () => {
            void openWorkspace(path).catch((err) =>
              showToast(`Could not open ${name}: ${String(err)}`, "error"),
            );
          },
        })),
    ];
  }, [showToast, workspaceCatalog]);

  const handleToggleIntercept = useCallback(
    async (enabled: boolean) => {
      try {
        const on = (await invokeNative<boolean>("set_intercept_enabled", { enabled })) ?? enabled;
        setInterceptEnabled(on);
        refreshInterceptQueue();
        await refreshLiveWorkspace();
        const state = await invokeNative<InterceptState>("get_intercept_state");
        showToast(
          interceptSummary(on, {
            requests: state?.requests_enabled ?? false,
            responses: state?.responses_enabled ?? false,
          }),
        );
      } catch (err) {
        showToast(String(err), "error");
      }
    },
    [refreshLiveWorkspace, showToast, refreshInterceptQueue],
  );

  const keymap = useMemo(() => resolveKeymap(appearance.keybindings), [appearance.keybindings]);
  const titleWithKeys = (text: string, id: CommandId) => withShortcut(text, keymap.label(id));

  const { splitPlacement, paneFocusEdge, newTabOpens } = appearance;
  /** ⌘D's split (⌘⇧D: `otherWay`), as Split placement says for the focused pane's size. */
  const splitPlaced = useCallback(
    (otherWay: boolean) => {
      const rect = activeTab
        ? findPane(
            tabCanvasRefs.current.get(activeTab.id),
            activeTab.focusedPaneId,
          )?.getBoundingClientRect()
        : undefined;
      const size = rect ? { width: rect.width, height: rect.height } : null;
      splitFocusedWith("terminal", splitDirection(splitPlacement, size, otherWay));
    },
    [activeTab, splitPlacement, splitFocusedWith],
  );

  /** Moves focus to the pane `dir` of the focused one, past the tab's edge as the setting says. */
  const moveFocus = useCallback(
    (dir: PaneDirection) => {
      const index = tabs.findIndex((t) => t.id === activeTabId);
      const target = focusTarget(tabs, index, dir, paneFocusEdge, appearance.tabsPosition);
      const tab = target ? tabs[target.tabIndex] : undefined;
      if (!target || !tab) {
        return;
      }
      setActiveTabId(tab.id);
      setTabs((prev) =>
        prev.map((t) => (t.id === tab.id ? { ...t, focusedPaneId: target.paneId } : t)),
      );
      // A terminal pane focuses its xterm once it is the focused pane (TerminalPane); other
      // blocks take the keyboard on their tile.
      const leaf = listLeaves(tab.root).find((l) => l.id === target.paneId);
      if (leaf && leaf.kind !== "terminal") {
        requestAnimationFrame(() =>
          findPane(tabCanvasRefs.current.get(tab.id), target.paneId)?.focus({
            preventScroll: true,
          }),
        );
      }
    },
    [tabs, activeTabId, paneFocusEdge, appearance.tabsPosition],
  );

  /** Puts the `+` chooser under its button. */
  const placeAddMenu = useCallback(() => {
    const rect = addBtnRef.current?.getBoundingClientRect();
    if (rect) {
      setAddMenuLeft(Math.min(rect.left, window.innerWidth - 300));
    }
  }, []);

  const runCommand = useCallback(
    (id: CommandId) => {
      const zoom = (step: -1 | 0 | 1) =>
        setAppearance((prev) => ({
          ...prev,
          termFontSize: zoomTermFontSize(prev.termFontSize, step),
        }));
      switch (id) {
        case "palette.toggle":
          setPaletteOpen((o) => !o);
          return;
        case "shortcuts.toggle":
          setPaletteOpen(false);
          setShortcutsOpen((o) => !o);
          return;
        case "pane.close":
          if (activeTab) {
            handleClosePane(activeTab.id, activeTab.focusedPaneId);
          }
          return;
        case "split.right":
          splitPlaced(false);
          return;
        case "split.down":
          splitPlaced(true);
          return;
        case "pane.focus.left":
          moveFocus("left");
          return;
        case "pane.focus.right":
          moveFocus("right");
          return;
        case "pane.focus.up":
          moveFocus("up");
          return;
        case "pane.focus.down":
          moveFocus("down");
          return;
        case "font.bigger":
          zoom(1);
          return;
        case "font.smaller":
          zoom(-1);
          return;
        case "font.reset":
          zoom(0);
          return;
        case "theme.toggle":
          setTheme((t) => (t === "dark" ? "light" : "dark"));
          return;
        case "notifications.toggle":
          setNotifOpen((o) => !o);
          return;
        case "proxy.toggle":
          void handleToggleProxy();
          return;
        case "intercept.toggle":
          void handleToggleIntercept(!interceptEnabled);
          return;
        case "intercept.forward":
        case "intercept.drop": {
          const actions = interceptActions.current;
          if (!actions) {
            showToast("Open the Intercept queue to forward or drop the selected message.");
          } else if (id === "intercept.forward") {
            void actions.forward();
          } else {
            void actions.drop();
          }
          return;
        }
        case "curl.import":
          setCurlImportOpen(true);
          return;
        default: {
          const pane = PANE_CATALOG.find((item) => `open.${item.kind}` === id);
          if (pane?.kind === "terminal" && newTabOpens === "chooser") {
            // New tabs open the `+` chooser (Settings → New tab opens), its first row focused.
            placeAddMenu();
            setAddMenuOpen(true);
            requestAnimationFrame(() =>
              addPopoverRef.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus(),
            );
          } else if (pane) {
            openBlockInNewTab(pane.kind);
          }
        }
      }
    },
    [
      activeTab,
      handleClosePane,
      splitPlaced,
      moveFocus,
      setTheme,
      handleToggleProxy,
      handleToggleIntercept,
      interceptEnabled,
      showToast,
      newTabOpens,
      placeAddMenu,
      openBlockInNewTab,
    ],
  );

  // Keyboard shortcuts from the keymap (Settings → Keyboard), with Tern's defaults. The window
  // hears them in the capture phase, before xterm, editors or pane handlers can swallow them.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (workspaceDialog || e.isComposing) {
        return;
      }
      const target = e.target instanceof HTMLElement ? e.target : null;
      const id = commandForKey(e, keymap, {
        typing:
          target instanceof HTMLInputElement ||
          target instanceof HTMLTextAreaElement ||
          target?.isContentEditable === true ||
          target?.closest(".xterm") != null,
        recording: target?.closest(".kb-recording") != null,
      });
      if (!id) {
        return;
      }
      e.preventDefault();
      e.stopPropagation();
      runCommand(id);
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [keymap, runCommand, workspaceDialog]);

  // ⌘R / ⌘I with focus outside a message (a pane just opened, a queue row, the pane header):
  // hand the key to the focused pane's selected message, which runs the action itself.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      // A replayed key that nothing took stays unhandled, instead of replaying again.
      if (!e.isTrusted || e.defaultPrevented || workspaceDialog) {
        return;
      }
      const chord = eventChord(e);
      const sink = chord ? messageShortcutAction(chord) : undefined;
      if (!chord || !sink) {
        return;
      }
      e.preventDefault();
      const pane = activeTab
        ? findPane(tabCanvasRefs.current.get(activeTab.id), activeTab.focusedPaneId)
        : null;
      const message =
        pane?.querySelector<HTMLElement>('[data-message-actions][aria-selected="true"]') ??
        pane?.querySelector<HTMLElement>("[data-message-actions]");
      if (!message) {
        if (!pane?.classList.contains("tern-tile-term")) {
          showToast(`Select a request first, then press ${formatChord(chord)} again.`);
        }
        return;
      }
      message.dispatchEvent(
        new KeyboardEvent("keydown", {
          key: e.key,
          code: e.code,
          metaKey: e.metaKey,
          ctrlKey: e.ctrlKey,
          altKey: e.altKey,
          shiftKey: e.shiftKey,
          bubbles: true,
          cancelable: true,
        }),
      );
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [activeTab, showToast, workspaceDialog]);

  // The global hotkey: registered here, toggled by the Rust handler (`toggle_main_window`).
  const globalHotkey = appearance.globalHotkey;
  useEffect(() => {
    if (!globalHotkey || !isTauriRuntime()) {
      return;
    }
    const chord = normalizeChord(globalHotkey);
    const accelerator = chord ? toAccelerator(chord) : null;
    if (!chord || !accelerator) {
      showToast(
        `The global hotkey “${globalHotkey}” needs ⌘, Ctrl or Alt with a letter, digit or named key`,
        "error",
      );
      return;
    }
    let active = true;
    let registered = false;
    // The Rust plugin handler shows or hides the window on every press; nothing to do here.
    registerGlobalShortcut(accelerator, () => undefined).then(
      () => {
        registered = true;
        if (!active) {
          void unregisterGlobalShortcut(accelerator);
        }
      },
      (err: unknown) => {
        if (active) {
          showToast(
            `Could not register the global hotkey ${formatChord(chord)}; another app may use it (${String(err)})`,
            "error",
          );
        }
      },
    );
    return () => {
      active = false;
      if (registered) {
        void unregisterGlobalShortcut(accelerator);
      }
    };
  }, [globalHotkey, showToast]);

  const paletteActions = useMemo<PaletteAction[]>(() => {
    const openViews: PaletteAction[] = PANE_CATALOG.map((item) => {
      const Icon = PANE_ICONS[item.kind];
      return {
        id: `tab-${item.kind}`,
        group: "Open View",
        label: item.title,
        keywords: `${item.kind} tab open`,
        primary: true,
        icon: <Icon size={14} />,
        shortcut: keymap.label(`open.${item.kind}`),
        run: () => openBlockInNewTab(item.kind),
      };
    });
    const splitRight: PaletteAction[] = PANE_CATALOG.map((item) => ({
      id: `split-r-${item.kind}`,
      group: "Split Right",
      label: `Split ${item.title} right`,
      keywords: `split horizontal right ${item.kind}`,
      icon: <Columns2Icon size={14} />,
      shortcut:
        item.kind === "terminal" ? splitShortcut(keymap, splitPlacement, "horizontal") : undefined,
      run: () => splitFocusedWith(item.kind, "horizontal"),
    }));
    const splitDown: PaletteAction[] = [
      {
        id: "split-d-term",
        group: "Split Down",
        label: "Split Terminal down",
        keywords: "split vertical terminal shell",
        icon: <Rows2Icon size={14} />,
        shortcut: splitShortcut(keymap, splitPlacement, "vertical"),
        run: () => splitFocusedWith("terminal", "vertical"),
      },
    ];
    const controls: PaletteAction[] = [
      {
        id: "act-proxy",
        group: "Workspace & Daemons",
        label: proxyAddr ? "Stop MITM Proxy" : "Start MITM Proxy (:8788)",
        keywords: "proxy mitm intercept http",
        icon: <RadioMinimalisticIcon size={14} />,
        shortcut: keymap.label("proxy.toggle"),
        run: () => void handleToggleProxy(),
      },
      {
        id: "act-open-testing-browser",
        group: "Workspace & Daemons",
        label: "Open testing browser",
        keywords: "chrome chromium proxy intercept http",
        icon: <PlayIcon size={14} />,
        run: () => void handleOpenBrowser(),
      },
      {
        id: "act-intercept",
        group: "Workspace & Daemons",
        label: interceptEnabled ? "Turn intercept off" : "Turn intercept on",
        keywords: "intercept pause hold breakpoint proxy",
        icon: <RadioMinimalisticIcon size={14} />,
        shortcut: keymap.label("intercept.toggle"),
        run: () => void handleToggleIntercept(!interceptEnabled),
      },
      {
        id: "act-import-curl",
        group: "Workspace & Daemons",
        label: "Import cURL into Repeater",
        keywords: "curl paste copy as curl repeater import request",
        shortcut: keymap.label("curl.import"),
        run: () => setCurlImportOpen(true),
      },
      {
        id: "act-lab",
        group: "Workspace & Daemons",
        label: labBaseUrl ? "Assess Practice Lab" : "Start Practice Lab",
        keywords: "lab scan assess target",
        icon: <FlaskIcon size={14} />,
        run: () => void (labBaseUrl ? handleRunAssessment() : handleStartLab()),
      },
      {
        id: "act-notifs",
        group: "Workspace & Daemons",
        label: "Toggle Notifications",
        keywords: "alerts bell activity log",
        icon: <BellIcon size={14} />,
        shortcut: keymap.label("notifications.toggle"),
        run: () => setNotifOpen((o) => !o),
      },
      {
        id: "act-theme",
        group: "Workspace & Daemons",
        label: theme === "dark" ? "Switch to Kami Light" : "Switch to Dark Glass",
        keywords: "theme appearance dark light",
        icon: theme === "dark" ? <Sun2Icon size={14} /> : <MoonIcon size={14} />,
        shortcut: keymap.label("theme.toggle"),
        run: () => setTheme((t) => (t === "dark" ? "light" : "dark")),
      },
      {
        id: "act-toggle-widget-bar",
        group: "Workspace & Daemons",
        label: "Show/hide widget bar",
        keywords: "widgets status line bar footer directory branch toggle_widget_bar",
        run: () => {
          const hiding = widgetBarShown(appearance.widgets);
          setAppearance((prev) => ({ ...prev, widgets: toggleWidgetBar(prev.widgets) }));
          if (hiding) {
            showToast("Widget bar hidden · Show/hide widget bar in the palette brings it back");
          }
        },
      },
      ...(
        [
          { id: "act-font-bigger", label: "Increase Terminal Font Size", command: "font.bigger" },
          { id: "act-font-smaller", label: "Decrease Terminal Font Size", command: "font.smaller" },
          { id: "act-font-reset", label: "Reset Terminal Font Size", command: "font.reset" },
        ] as const
      ).map(
        (item): PaletteAction => ({
          id: item.id,
          group: "Workspace & Daemons",
          label: item.label,
          keywords: "terminal font size zoom text",
          shortcut: keymap.label(item.command),
          run: () => runCommand(item.command),
        }),
      ),
    ];
    const settingsLinks: PaletteAction[] = SETTINGS_REGISTRY.map((item) => ({
      id: `settings-${item.id}`,
      group: "Settings",
      label: `Settings: ${item.label}`,
      keywords: `${item.keywords.join(" ")} ${item.scope} preferences settings`,
      run: () => openSettingsEntry(item),
    }));
    const help: PaletteAction[] = [
      {
        id: "help-discover",
        group: "Help",
        label: "Discover Penta: getting-started guide",
        keywords: "welcome tour onboarding first run help start",
        run: () => setDiscoverOpen(true),
      },
    ];
    return [
      ...openViews,
      ...workspaceActions,
      ...splitRight,
      ...splitDown,
      ...controls,
      ...settingsLinks,
      ...help,
    ];
  }, [
    splitFocusedWith,
    openBlockInNewTab,
    proxyAddr,
    labBaseUrl,
    theme,
    handleToggleProxy,
    handleOpenBrowser,
    handleStartLab,
    handleRunAssessment,
    setTheme,
    workspaceActions,
    interceptEnabled,
    handleToggleIntercept,
    appearance.widgets,
    showToast,
    keymap,
    splitPlacement,
    runCommand,
  ]);

  const keyboardShortcuts = useMemo(() => buildKeyboardShortcuts(keymap), [keymap]);

  const handleSaveNotes = async () => {
    await invokeNative("save_notes", { content: notes });
    setNotesSavedLabel("Saved");
  };

  const handleSaveScope = useCallback(
    async (allow: string[], deny: string[], allowLoopback: boolean) => {
      if (!isTauriRuntime()) throw new Error("Open the desktop app to update the proxy scope.");
      await invokeNative("update_scope_config", {
        allowHosts: allow,
        denyHosts: deny,
        allowLoopbackLab: allowLoopback,
      });
      setScopeHosts(allow);
      setDenyHosts(deny);
      setAllowLoopbackLab(allowLoopback);
      if (allow.length > 0) {
        void promptOutOfScopeCaptureIfNeeded().catch(() => undefined);
      }
    },
    [],
  );

  useLayoutEffect(
    () =>
      registerWorkbenchMessageActions({
        openRepeater: (request, sourcePaneId) => {
          setRepeaterSeed(request);
          splitFocusedWith("repeater", "horizontal", sourcePaneId);
        },
        openComparer: (seed) => {
          setComparerSeed(seed);
          openBlockInNewTab("comparer");
        },
        openDecoder: (text) => {
          setDecoderSeed(text);
          openBlockInNewTab("decoder");
        },
        openIntruder: (request) => {
          setIntruderSeed(request);
          openBlockInNewTab("intruder");
        },
        openSequencer: (request) => {
          setSequencerSeed(request);
          openBlockInNewTab("sequencer");
        },
        changeScope: async (host, add) => {
          const matches = (entry: string) => entry.toLowerCase() === host.toLowerCase();
          const present = scopeHosts.some(matches);
          if (present !== add) {
            const allow = add
              ? [...scopeHosts, host]
              : scopeHosts.filter((entry) => !matches(entry));
            await handleSaveScope(allow, denyHosts, allowLoopbackLab);
          }
          showToast(add ? `${host} is in the allow list` : `${host} is not in the allow list`);
        },
        copyText: async (text, notice) => {
          if (!navigator.clipboard) throw new Error("The clipboard is unavailable.");
          await navigator.clipboard.writeText(text);
          showToast(notice);
        },
      }),
    [
      allowLoopbackLab,
      denyHosts,
      handleSaveScope,
      openBlockInNewTab,
      scopeHosts,
      showToast,
      splitFocusedWith,
    ],
  );

  useLayoutEffect(() => {
    const openScans = () => openBlockInNewTab("scans");
    const unregisterScan = registerScanMessageAction(openScans);
    const unregisterApi = registerApiScanMessageAction(openScans);
    const unregisterDesync = registerDesyncScanMessageAction(openScans);
    const unregisterParams = registerParamDiscoveryMessageAction(openScans);
    return () => {
      unregisterScan();
      unregisterApi();
      unregisterDesync();
      unregisterParams();
    };
  }, [openBlockInNewTab]);

  useLayoutEffect(
    () => registerJwtAttackMessageAction(() => openBlockInNewTab("decoder")),
    [openBlockInNewTab],
  );

  useLayoutEffect(
    () => registerAuthzMessageAction(() => openBlockInNewTab("authz"), showToast),
    [openBlockInNewTab, showToast],
  );

  const openAgent = useCallback(() => {
    setMode("autonomous");
    openBlockInNewTab("agent");
  }, [openBlockInNewTab]);

  useLayoutEffect(() => registerAgentMessageAction(openAgent), [openAgent]);

  useLayoutEffect(
    () => registerPocMessageActions(() => openBlockInNewTab("poc")),
    [openBlockInNewTab],
  );

  useLayoutEffect(() => registerOrganizerMessageAction(showToast), [showToast]);

  useLayoutEffect(
    () => registerRunScriptAction(() => openBlockInNewTab("extensions")),
    [openBlockInNewTab],
  );

  useLayoutEffect(() => {
    const unregister = registerCollaboratorMessageAction(showToast);
    const open = () => openBlockInNewTab("collaborator");
    window.addEventListener(OPEN_COLLABORATOR_EVENT, open);
    return () => {
      unregister();
      window.removeEventListener(OPEN_COLLABORATOR_EVENT, open);
    };
  }, [openBlockInNewTab, showToast]);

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

  const handleResolveIntercept = async (id: number, resolution: InterceptResolution) => {
    const resolved = await invokeNative<boolean>("resolve_intercept", { id, resolution });
    if (resolved === null) {
      throw new Error("Live interception runs inside Penta.app.");
    }
    if (resolved) {
      settleIntercept(id);
    } else {
      refreshInterceptQueue();
      showToast(`Intercept #${id} is no longer pending.`, "error");
    }
  };

  const handleUpsertRewriteRule = async (rule: RewriteRuleItem) => {
    await invokeNative("upsert_rewrite_rule", { rule });
    setRewriteRules((prev) => [...prev.filter((r) => r.id !== rule.id), rule]);
  };

  const handleDeleteRewriteRule = async (id: string) => {
    await invokeNative("delete_rewrite_rule", { id });
    setRewriteRules((prev) => prev.filter((r) => r.id !== id));
  };

  const handleRequestInstallGuide = async (plugin: PluginItem) => {
    const intrusive = requiresApprovalForPlugin(plugin);
    const command = intrusive
      ? `penta plugin add ${plugin.id} --verify-sha256`
      : `penta plugin add ${plugin.id}`;
    // The operator's saved approval rules decide first; this also records the command audit.
    const gate = await invokeNative<{
      decision: "allow" | "require_approval" | "deny";
      reason?: string;
    }>("evaluate_terminal_command", { command });
    if (gate?.decision === "deny") {
      showToast(`Blocked by your approval rules: ${gate.reason ?? command}`, "error");
      return;
    }
    if (intrusive || gate?.decision === "require_approval") {
      setApproval({
        pluginId: plugin.id,
        actionSummary: intrusive
          ? `Approve intrusive Tier ${plugin.tier} tool ${plugin.name}`
          : `Approve ${plugin.name}`,
        commandPreview: command,
        risk: plugin.risk,
        reason:
          gate?.decision === "require_approval" && gate.reason
            ? gate.reason
            : "Intrusive tools require explicit operator approval before execution.",
      });
      return;
    }
    sendCommandToTerminal(command);
  };

  const renderLeaf = (pane: LeafPane, isTabActive: boolean, focused: boolean) => {
    switch (pane.kind) {
      case "terminal":
        return <TerminalPane sessionId={pane.id} activeTab={isTabActive} focused={focused} />;
      case "history":
        return (
          <HistoryPane
            isTabActive={isTabActive}
            exchanges={exchanges}
            onRefreshTraffic={() => void reloadTraffic()}
            workspaceName={workspaceName}
            querySeed={historyQuerySeed}
            onConsumeQuerySeed={() => setHistoryQuerySeed(null)}
          />
        );
      case "intercept":
        return (
          <InterceptPane
            pendingIntercepts={pendingIntercepts}
            rewriteRules={rewriteRules}
            wsFrames={wsFrames}
            interceptEnabled={interceptEnabled}
            proxyAddr={proxyAddr}
            onToggleIntercept={(enabled) => void handleToggleIntercept(enabled)}
            onResolveIntercept={handleResolveIntercept}
            actionsRef={interceptActions}
            onUpsertRewriteRule={(r) => void handleUpsertRewriteRule(r)}
            onDeleteRewriteRule={(id) => void handleDeleteRewriteRule(id)}
          />
        );
      case "repeater":
        return (
          <RepeaterPane
            exchanges={exchanges}
            defaultTargetUrl={defaultTargetUrl}
            spinnerStyle={appearance.spinnerStyle}
            repeaterSeed={repeaterSeed}
            onConsumeRepeaterSeed={() => setRepeaterSeed(null)}
            onRefreshTraffic={() => void syncTraffic()}
          />
        );
      case "decoder":
        return <DecoderPane seedText={decoderSeed} onConsumeSeed={() => setDecoderSeed(null)} />;
      case "intruder":
        return (
          <IntruderPane
            defaultTargetUrl={defaultTargetUrl}
            seed={intruderSeed}
            onConsumeSeed={() => setIntruderSeed(null)}
            onRefreshTraffic={() => void syncTraffic()}
          />
        );
      case "logger":
        return <LoggerPane workspaceName={workspaceName} />;
      case "websockets":
        return <WebSocketsPane />;
      case "comparer":
        return (
          <ComparerPane
            exchanges={exchanges}
            seed={comparerSeed}
            onConsumeSeed={() => setComparerSeed(null)}
          />
        );
      case "sequencer":
        return <SequencerPane seed={sequencerSeed} onConsumeSeed={() => setSequencerSeed(null)} />;
      case "sitemap":
        return (
          <SiteMapPane
            isTabActive={isTabActive}
            trafficVersion={exchanges}
            onOpenMenu={setContextMenu}
            onOpenHistory={(query) => {
              setHistoryQuerySeed(query);
              openBlockInNewTab("history");
            }}
            onNotify={showToast}
          />
        );
      case "scans":
        return <ScanTasksPane defaultTargetUrl={defaultTargetUrl} />;
      case "authz":
        return <AuthzPane />;
      case "poc":
        return <PocPane onNotify={showToast} />;
      case "organizer":
        return <OrganizerPane onNotify={showToast} />;
      case "sessions":
        return <SessionRulesPane />;
      case "collaborator":
        return <CollaboratorPane isTabActive={isTabActive} />;
      case "dashboard":
        return <DashboardPane />;
      case "protect":
        return <ProtectionPane />;
      case "workflows":
        return (
          <WorkflowPane workspaceDir={workspaceDir} onSendToTerminal={sendCommandToTerminal} />
        );
      case "findings":
        return (
          <FindingsPane
            findings={findings}
            onSendToTerminal={sendCommandToTerminal}
            onStartLab={() => void handleStartLab()}
            onRefreshFindings={() => void refreshLiveWorkspace()}
            onOpenAgent={openAgent}
          />
        );
      case "graph":
        return (
          <DualGraphPane
            assetNodes={assetNodes}
            assetEdges={assetEdges}
            explorationNodes={explorationNodes}
            explorationEdges={explorationEdges}
            onRefreshGraphs={() => void refreshLiveWorkspace()}
          />
        );
      case "agent":
        return (
          <MentorPane
            mode={mode}
            llmConfig={llmConfig}
            spinnerStyle={appearance.spinnerStyle}
            cards={mentorCards}
            approvalRecords={approvalRecords}
            onChangeMode={setMode}
            onRecordApproval={recordApprovalDecision}
            onSendToTerminal={sendCommandToTerminal}
            onClearApprovals={() => {
              setApprovalRecords([]);
              try {
                window.localStorage.removeItem("penta-approvals-v1");
              } catch {
                // Ignore storage remove errors
              }
            }}
          />
        );
      case "tools":
        return (
          <PluginSidebar
            plugins={plugins}
            activeGuide={activeGuide}
            onSelectGuide={setActiveGuide}
            onRequestInstall={handleRequestInstallGuide}
            onPasteToTerminal={sendCommandToTerminal}
          />
        );
      case "notes":
        return (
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
        );
      case "extensions":
        return (
          <ExtensionsPane
            onNotify={showToast}
            onOpenHistory={(query) => {
              setHistoryQuerySeed(query);
              openBlockInNewTab("history");
            }}
          />
        );
      case "settings":
        return (
          <SettingsPane
            appearance={appearance}
            onChangeAppearance={setAppearance}
            scopeHosts={scopeHosts}
            denyHosts={denyHosts}
            allowLoopbackLab={allowLoopbackLab}
            vaultRoles={vaultRoles}
            workspaceDir={workspaceDir}
            proxyAddr={proxyAddr}
            onSaveScope={handleSaveScope}
            onStoreVaultRole={(r, h, s) => void handleStoreVaultRole(r, h, s)}
          />
        );
    }
  };

  // Spring-physics gliding tab indicator pill synced with active tab geometry
  const tabLayoutKey = `${activeTabId}:${tabs.map((t) => `${t.id}:${tabDisplayTitle(t.root)}`).join("|")}`;
  useFlipIndicator(tabStripRef, tabIndicatorRef, {
    activeKey: tabLayoutKey,
    getTarget: () => tabElsRef.current.get(activeTabId) ?? null,
    duration: 280,
  });

  // The active tab stays whole in a crowded tab bar: when it is opened or selected past the
  // edge, and when the bar narrows because the header beside it grew.
  useLayoutEffect(() => {
    const reveal = () =>
      tabElsRef.current.get(activeTabId)?.scrollIntoView({ block: "nearest", inline: "nearest" });
    reveal();
    // The strip is as wide as its tabs; the element that narrows is the bar scrolling it.
    const bar = tabStripRef.current?.parentElement;
    if (!bar) return;
    const observer = new ResizeObserver(reveal);
    observer.observe(bar);
    return () => observer.disconnect();
  }, [activeTabId, tabStripRef]);

  // Spring-physics gliding hover pill across tabs
  useFlipIndicator(tabStripRef, tabHoverRef, {
    activeKey: hoveredTabId && hoveredTabId !== activeTabId ? hoveredTabId : null,
    getTarget: () => (hoveredTabId ? (tabElsRef.current.get(hoveredTabId) ?? null) : null),
    duration: 190,
  });

  // GPU FLIP gliding hover highlight inside `+` Add Block popover
  useFlipIndicator(addPopoverRef, addSliderRef, {
    activeKey: addMenuOpen ? hoveredAddKind : null,
    getTarget: () => (hoveredAddKind ? (addRowRefs.current.get(hoveredAddKind) ?? null) : null),
    duration: 190,
    fullWidthInset: 4,
  });

  // Directional tab-canvas slide ("trượt") on every tab switch (click, shortcut, palette, + menu,
  // close) while Tab slide is on: sideways for tabs on top, up or down for side tabs.
  const tabSlide = appearance.tabSlide;
  useLayoutEffect(() => {
    const nextIdx = tabs.findIndex((t) => t.id === activeTabId);
    const prev = prevActiveTabRef.current;
    if (tabSlide && prev.id !== activeTabId && nextIdx !== -1) {
      const later = nextIdx >= prev.index;
      const dir = sideTabs ? (later ? "down" : "up") : later ? "right" : "left";
      animateSlideEnter(tabCanvasRefs.current.get(activeTabId) ?? null, dir, 56, 300);
    }
    if (nextIdx !== -1) {
      prevActiveTabRef.current = { id: activeTabId, index: nextIdx };
    }
  }, [activeTabId, tabs, tabSlide, sideTabs]);

  // Scroll over the tab list to switch tabs (Settings): one wheel or trackpad gesture, one tab.
  const wheelTabs = appearance.wheelTabs;
  const wheelStepRef = useRef<(step: 1 | -1) => void>(() => {});
  wheelStepRef.current = (step) => {
    const next = tabs[tabs.findIndex((t) => t.id === activeTabId) + step];
    if (next) {
      switchToTab(next.id);
    }
  };
  useEffect(() => {
    const strip = tabStripRef.current;
    if (!wheelTabs || !strip) {
      return;
    }
    let gate = IDLE_WHEEL_GATE;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const fed = feedWheel(gate, wheelTravel(e.deltaX, e.deltaY, e.deltaMode), e.timeStamp);
      gate = fed.gate;
      if (fed.step !== 0) {
        wheelStepRef.current(fed.step);
      }
    };
    strip.addEventListener("wheel", onWheel, { passive: false });
    return () => strip.removeEventListener("wheel", onWheel);
  }, [wheelTabs, tabStripRef]);

  const openTabContextMenu = useCallback(
    (tabId: string, e: React.MouseEvent) => {
      e.preventDefault();
      e.stopPropagation();
      setAddMenuOpen(false);
      const entries: ContextMenuEntry[] = [
        {
          type: "item",
          id: "new-shell",
          label: "New shell tab",
          icon: <AddIcon size={14} />,
          shortcut: keymap.label("open.terminal"),
          onSelect: () => openBlockInNewTab("terminal"),
        },
        {
          type: "item",
          id: "split-r",
          label: "Split shell right",
          icon: <Columns2Icon size={14} />,
          shortcut: splitShortcut(keymap, splitPlacement, "horizontal"),
          onSelect: () => {
            setActiveTabId(tabId);
            splitFocusedWith("terminal", "horizontal");
          },
        },
        {
          type: "item",
          id: "split-d",
          label: "Split shell down",
          icon: <Rows2Icon size={14} />,
          shortcut: splitShortcut(keymap, splitPlacement, "vertical"),
          onSelect: () => {
            setActiveTabId(tabId);
            splitFocusedWith("terminal", "vertical");
          },
        },
        { type: "sep", id: "sep-tab-close" },
        {
          type: "item",
          id: "close-tab",
          label: "Close tab",
          icon: <CloseIcon size={13} />,
          shortcut: keymap.label("pane.close"),
          danger: true,
          disabled: tabs.length <= 1,
          onSelect: () => handleCloseTab(tabId),
        },
      ];
      setContextMenu({ x: e.clientX, y: e.clientY, entries });
    },
    [tabs.length, openBlockInNewTab, splitFocusedWith, handleCloseTab, keymap, splitPlacement],
  );

  const openPaneContextMenu = useCallback(
    (tabId: string, leafCount: number, pane: LeafPane, e: React.MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (target?.closest("input, textarea")) {
        return;
      }
      e.preventDefault();
      e.stopPropagation();
      setAddMenuOpen(false);
      const entries: ContextMenuEntry[] = [];

      if (pane.kind === "terminal") {
        const selection = getTerminalSelection(pane.id);
        entries.push(
          {
            type: "item",
            id: "copy-term",
            label: "Copy selection",
            icon: <CopyIcon size={14} />,
            shortcut: "⌘C",
            disabled: !selection,
            onSelect: () => {
              if (selection && typeof navigator !== "undefined" && navigator.clipboard) {
                void navigator.clipboard.writeText(selection);
              }
            },
          },
          {
            type: "item",
            id: "paste-term",
            label: "Paste",
            icon: <CodeSquareIcon size={14} />,
            shortcut: "⌘V",
            onSelect: () => {
              if (typeof navigator !== "undefined" && navigator.clipboard) {
                void navigator.clipboard.readText().then((txt) => {
                  if (txt) {
                    pasteToTerminal(pane.id, txt);
                  }
                });
              }
            },
          },
          {
            type: "item",
            id: "clear-term",
            label: "Clear terminal",
            icon: <TrashBinMinimalisticIcon size={14} />,
            onSelect: () => clearTerminal(pane.id),
          },
          { type: "sep", id: "sep-term-split" },
        );
      }

      entries.push(
        {
          type: "item",
          id: "split-right",
          label: "Split shell right",
          icon: <Columns2Icon size={14} />,
          shortcut: splitShortcut(keymap, splitPlacement, "horizontal"),
          onSelect: () => splitFocusedWith("terminal", "horizontal", pane.id),
        },
        {
          type: "item",
          id: "split-down",
          label: "Split shell down",
          icon: <Rows2Icon size={14} />,
          shortcut: splitShortcut(keymap, splitPlacement, "vertical"),
          onSelect: () => splitFocusedWith("terminal", "vertical", pane.id),
        },
        {
          type: "item",
          id: "open-palette",
          label: "Command palette",
          icon: <MagnifierIcon size={14} />,
          shortcut: keymap.label("palette.toggle"),
          onSelect: () => setPaletteOpen(true),
        },
      );

      if (pane.kind === "terminal" && proxyAddr) {
        entries.push(
          { type: "sep", id: "sep-term-proxy" },
          {
            type: "item",
            id: "export-proxy",
            label: `Export proxy (${proxyAddr})`,
            icon: <RadioMinimalisticIcon size={14} />,
            onSelect: () =>
              sendLineToTerminal(
                pane.id,
                `export HTTP_PROXY="http://${proxyAddr}" HTTPS_PROXY="http://${proxyAddr}"`,
              ),
          },
        );
      }

      entries.push(
        { type: "sep", id: "sep-pane-app" },
        {
          type: "item",
          id: "toggle-theme",
          label: theme === "dark" ? "Switch to Kami Light" : "Switch to Dark Glass",
          icon: theme === "dark" ? <Sun2Icon size={14} /> : <MoonIcon size={14} />,
          onSelect: () => setTheme((t) => (t === "dark" ? "light" : "dark")),
        },
        {
          type: "item",
          id: "open-settings",
          label: "Settings & Appearance",
          icon: <SettingsIcon size={14} />,
          shortcut: keymap.label("open.settings"),
          onSelect: () => openBlockInNewTab("settings"),
        },
      );

      if (leafCount > 1) {
        entries.push(
          { type: "sep", id: "sep-pane-close" },
          {
            type: "item",
            id: "close-pane",
            label: `Close ${pane.title}`,
            icon: <CloseIcon size={13} />,
            shortcut: keymap.label("pane.close"),
            danger: true,
            onSelect: () => handleClosePane(tabId, pane.id),
          },
        );
      }

      setContextMenu({ x: e.clientX, y: e.clientY, entries });
    },
    [
      proxyAddr,
      theme,
      setTheme,
      splitFocusedWith,
      openBlockInNewTab,
      handleClosePane,
      keymap,
      splitPlacement,
    ],
  );

  useEffect(() => {
    const el = headerRef.current;
    if (!el || !isTauriRuntime()) {
      return;
    }
    let cachedWin: {
      startDragging: () => Promise<void>;
      toggleMaximize: () => Promise<void>;
    } | null = null;
    void import("@tauri-apps/api/window").then(({ getCurrentWindow }) => {
      cachedWin = getCurrentWindow();
    });

    const isInteractive = (target: HTMLElement | null) =>
      Boolean(
        target?.closest(
          'button, a, input, [role="tab"], .tern-popover, .tern-notif-popover, .tern-ctx-menu',
        ),
      );

    const onMouseDown = (e: MouseEvent) => {
      if (e.button !== 0 || isInteractive(e.target as HTMLElement | null)) {
        return;
      }
      if (e.detail === 2) {
        e.preventDefault();
        if (cachedWin) {
          void cachedWin.toggleMaximize();
        } else {
          void import("@tauri-apps/api/window").then(({ getCurrentWindow }) =>
            getCurrentWindow().toggleMaximize(),
          );
        }
        return;
      }
      if (e.detail === 1) {
        if (cachedWin) {
          void cachedWin.startDragging();
        } else {
          void import("@tauri-apps/api/window").then(({ getCurrentWindow }) =>
            getCurrentWindow().startDragging(),
          );
        }
      }
    };

    el.addEventListener("mousedown", onMouseDown);
    return () => {
      el.removeEventListener("mousedown", onMouseDown);
    };
  }, []);

  // The header's tools fold into a ⋯ menu when the window leaves the tabs too little room.
  const headerToolsRef = useRef<HTMLDivElement | null>(null);
  const expandedToolsWidth = useRef(0);
  const [headerCompact, setHeaderCompact] = useState(false);
  useLayoutEffect(() => {
    const header = headerRef.current;
    const tools = headerToolsRef.current;
    if (!header || !tools) {
      return;
    }
    const measure = () => {
      if (!headerCompact) {
        expandedToolsWidth.current = tools.offsetWidth;
      }
      setHeaderCompact(header.clientWidth < expandedToolsWidth.current + HEADER_TABS_ROOM_PX);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(header);
    observer.observe(tools);
    return () => observer.disconnect();
  }, [headerCompact]);

  /** Opens a header button's menu under it, or closes it when it is already open. */
  const toggleHeaderMenu = (element: HTMLElement, label: string, entries: ContextMenuEntry[]) => {
    if (contextMenu?.trigger?.element === element) {
      setContextMenu(null);
      element.focus();
      return;
    }
    const { left, bottom } = element.getBoundingClientRect();
    element.focus();
    setAddMenuOpen(false);
    setContextMenu({ x: left, y: bottom + 4, trigger: { element, label }, entries });
  };

  const caMenuEntries: ContextMenuEntry[] = [
    {
      type: "item",
      id: "ca-copy",
      label: "Copy CA certificate (PEM)",
      icon: <CopyIcon size={14} />,
      onSelect: () => {
        void invokeNative<{ pem: string }>("get_proxy_ca")
          .then(async (ca) => {
            if (!ca) {
              showToast("The proxy CA certificate is available inside Penta.app.");
              return;
            }
            await navigator.clipboard.writeText(ca.pem);
            showToast("Copied the proxy CA certificate. Import it as a trusted root.");
          })
          .catch((err: unknown) => showToast(String(err), "error"));
      },
    },
    {
      type: "item",
      id: "ca-reveal",
      label: "Show CA certificate in Finder",
      icon: <Folder2Icon size={14} />,
      onSelect: () => {
        if (!isTauriRuntime()) {
          showToast("The proxy CA certificate is available inside Penta.app.");
          return;
        }
        void invokeNative("reveal_proxy_ca").catch((err: unknown) =>
          showToast(String(err), "error"),
        );
      },
    },
    {
      type: "item",
      id: "ca-settings",
      label: "Proxy listener settings",
      icon: <SettingsIcon size={14} />,
      onSelect: () => {
        const listener = SETTINGS_REGISTRY.find((item) => item.id === "proxy-listener");
        if (listener) openSettingsEntry(listener);
      },
    },
  ];

  // The tab list, along the top or down the side (Settings → Tabs).
  const tabList = (
    <div
      ref={tabStripRef}
      role="tablist"
      aria-label="Workspace tabs"
      aria-orientation={sideTabs ? "vertical" : "horizontal"}
      className={`tern-tab-strip ${sideTabs ? "side" : ""}`}
      onMouseLeave={() => setHoveredTabId(null)}
    >
      <div ref={tabHoverRef} aria-hidden="true" className="tern-tab-hover" />
      <div ref={tabIndicatorRef} aria-hidden="true" className="tern-tab-indicator" />
      {tabs.map((tab) => {
        const isActive = tab.id === activeTabId;
        return (
          <div
            key={tab.id}
            ref={(node) => {
              if (node) {
                tabElsRef.current.set(tab.id, node);
              } else {
                tabElsRef.current.delete(tab.id);
              }
            }}
            role="tab"
            data-tab-id={tab.id}
            onPointerDown={(e) => paneDrag.start({ tabId: tab.id }, e)}
            aria-selected={isActive}
            tabIndex={isActive ? 0 : -1}
            className={`tern-tab ${isActive ? "active" : ""}`}
            onMouseEnter={() => setHoveredTabId(tab.id)}
            onClick={() => switchToTab(tab.id)}
            onContextMenu={(e) => openTabContextMenu(tab.id, e)}
            onAuxClick={(e) => {
              if (e.button === 1 && tabs.length > 1) {
                e.preventDefault();
                handleCloseTab(tab.id);
              }
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                switchToTab(tab.id);
              }
            }}
          >
            <span className="tern-tab-label">{tabDisplayTitle(tab.root)}</span>
            {tabs.length > 1 && (
              <Pressable
                className="tern-tab-close"
                aria-label={`Close tab ${tabDisplayTitle(tab.root)}`}
                onClick={(e) => {
                  e.stopPropagation();
                  handleCloseTab(tab.id);
                }}
              >
                <CloseIcon size={11} />
              </Pressable>
            )}
          </div>
        );
      })}
    </div>
  );

  return (
    <div className="tern-shell">
      {/* Native macOS Draggable Overlay Titlebar + Rune TabStrip (single handler prevents double toggleMaximize) */}
      <header ref={headerRef} className={`tern-tabbar ${isTauriRuntime() ? "macos-native" : ""}`}>
        <div className="tern-tabbar-left">
          <Pressable
            className="tern-session-badge"
            title={workspaceDir}
            aria-label={`Switch workspace: ${workspaceName}`}
            aria-haspopup="menu"
            aria-expanded={Boolean(contextMenu?.trigger)}
            onClick={(event) => {
              const element = event.currentTarget;
              if (contextMenu?.trigger?.element === element) {
                setContextMenu(null);
                element.focus();
                return;
              }
              const { left, bottom } = element.getBoundingClientRect();
              element.focus();
              setAddMenuOpen(false);
              setContextMenu({
                x: left,
                y: bottom,
                trigger: { element, label: "Switch workspace" },
                entries: [
                  ...workspaceActions.map(
                    (action): ContextMenuEntry => ({
                      type: "item",
                      id: action.id,
                      label: action.label,
                      title: action.keywords,
                      icon: action.icon,
                      onSelect: action.run,
                    }),
                  ),
                  { type: "sep", id: "workspace-menu-settings" },
                  {
                    type: "item",
                    id: "workspace-settings",
                    label: "Workspace & Scope Settings",
                    icon: <SettingsIcon size={14} />,
                    shortcut: keymap.label("open.settings"),
                    onSelect: () => openBlockInNewTab("settings"),
                  },
                ],
              });
            }}
          >
            <Home2Icon size={15} style={{ color: "var(--ink-secondary)" }} />
            <span>{workspaceName}</span>
          </Pressable>

          {!sideTabs && (
            <>
              <span className="tern-vsep" aria-hidden="true" />
              <div className="tern-tab-scroll">{tabList}</div>
            </>
          )}

          <div className="tern-add-wrap">
            <Pressable
              ref={addBtnRef}
              className="tern-tool-icon"
              aria-label="Open tab or split block"
              title="Open tab or split block"
              onClick={() => {
                placeAddMenu();
                setAddMenuOpen((o) => !o);
              }}
            >
              <AddIcon size={15} />
            </Pressable>

            {addMenuOpen && (
              <div
                ref={addPopoverRef}
                role="menu"
                aria-label="Open tab or split"
                className="tern-popover"
                style={{ left: addMenuLeft }}
                onMouseLeave={() => setHoveredAddKind(null)}
              >
                <span ref={addSliderRef} aria-hidden="true" className="tern-list-slider" />
                <div className="tern-popover-head">
                  <span>Open tab or split</span>
                  {keymap.label("palette.toggle") && (
                    <RuneKeybind shortcut={keymap.label("palette.toggle") ?? ""} variant="ghost" />
                  )}
                </div>
                {PANE_CATALOG.map((item) => {
                  const Icon = PANE_ICONS[item.kind];
                  return (
                    <div
                      key={item.kind}
                      ref={(node) => {
                        if (node) {
                          addRowRefs.current.set(item.kind, node);
                        } else {
                          addRowRefs.current.delete(item.kind);
                        }
                      }}
                      className={`tern-popover-row ${hoveredAddKind === item.kind ? "highlighted" : ""}`}
                    >
                      <Pressable
                        role="menuitem"
                        className="tern-popover-main"
                        onMouseEnter={() => setHoveredAddKind(item.kind)}
                        onClick={() => openBlockInNewTab(item.kind)}
                      >
                        <span className="wb-toolbar-group">
                          <Icon size={15} className="tern-pane-icon" />
                          <span>{item.title}</span>
                        </span>
                        {keymap.label(`open.${item.kind}`) && (
                          <RuneKeybind shortcut={keymap.label(`open.${item.kind}`) ?? ""} />
                        )}
                      </Pressable>
                      <IconButton
                        icon={<Columns2Icon size={14} />}
                        aria-label={`Split ${item.title} right`}
                        onMouseEnter={() => setHoveredAddKind(item.kind)}
                        onClick={() => splitFocusedWith(item.kind, "horizontal")}
                      />
                      <IconButton
                        icon={<Rows2Icon size={14} />}
                        aria-label={`Split ${item.title} down`}
                        onMouseEnter={() => setHoveredAddKind(item.kind)}
                        onClick={() => splitFocusedWith(item.kind, "vertical")}
                      />
                    </div>
                  );
                })}
              </div>
            )}
          </div>
          <div className="tern-drag-spacer" />
        </div>

        <div ref={headerToolsRef} className="tern-tabbar-right">
          {!headerCompact && (
            <>
              <Pressable
                className="tern-tool-icon"
                aria-label="Split shell right"
                title={withShortcut(
                  "Split right",
                  splitShortcut(keymap, splitPlacement, "horizontal"),
                )}
                onClick={() => splitFocusedWith("terminal", "horizontal")}
              >
                <Columns2Icon size={16} />
              </Pressable>

              <Pressable
                className="tern-tool-icon"
                aria-label="Split shell down"
                title={withShortcut(
                  "Split down",
                  splitShortcut(keymap, splitPlacement, "vertical"),
                )}
                onClick={() => splitFocusedWith("terminal", "vertical")}
              >
                <Rows2Icon size={16} />
              </Pressable>
            </>
          )}

          <Pressable
            className="tern-tool-icon"
            aria-label="Open command palette"
            title={titleWithKeys("Command palette", "palette.toggle")}
            onClick={() => setPaletteOpen(true)}
          >
            <MagnifierIcon size={16} />
          </Pressable>

          <span className="tern-vsep" aria-hidden="true" />

          {(interceptEnabled || pendingIntercepts.length > 0) && (
            <Pressable
              className="tern-tool-icon warn"
              aria-label={`Intercept on, ${pendingIntercepts.length} held`}
              title={withShortcut(
                `Intercept is holding traffic (${pendingIntercepts.length} held)`,
                keymap.label("intercept.toggle"),
              )}
              onClick={() => openBlockInNewTab("intercept")}
            >
              <ShieldWarningIcon size={15} />
              <span className="mono">{pendingIntercepts.length}</span>
            </Pressable>
          )}

          <Pressable
            className={`tern-tool-icon ${proxyAddr ? "live" : ""}`}
            aria-label={
              proxyAddr ? `Proxy listening on ${proxyAddr}. Stop it` : "Proxy off. Start it"
            }
            title={proxyAddr ? `Proxy listening on ${proxyAddr}. Click to stop` : "Start the proxy"}
            onClick={() => void handleToggleProxy()}
          >
            <RadioMinimalisticIcon size={16} />
            <span className={proxyAddr ? "mono" : undefined}>
              {proxyAddr
                ? headerCompact
                  ? `:${proxyAddr.split(":").at(-1) ?? proxyAddr}`
                  : proxyAddr
                : "Proxy off"}
            </span>
          </Pressable>

          {headerCompact ? (
            <Pressable
              className="tern-tool-icon"
              aria-label="More actions"
              title="More actions"
              aria-haspopup="menu"
              aria-expanded={contextMenu?.trigger?.label === "More actions"}
              onClick={(e) =>
                toggleHeaderMenu(e.currentTarget, "More actions", [
                  {
                    type: "item",
                    id: "more-browser",
                    label: "Open browser",
                    icon: <GlobalIcon size={14} />,
                    disabled: openingBrowser,
                    onSelect: () => void handleOpenBrowser(),
                  },
                  ...caMenuEntries,
                  { type: "sep", id: "more-sep-split" },
                  {
                    type: "item",
                    id: "more-split-right",
                    label: "Split right",
                    icon: <Columns2Icon size={14} />,
                    shortcut: splitShortcut(keymap, splitPlacement, "horizontal"),
                    onSelect: () => splitFocusedWith("terminal", "horizontal"),
                  },
                  {
                    type: "item",
                    id: "more-split-down",
                    label: "Split down",
                    icon: <Rows2Icon size={14} />,
                    shortcut: splitShortcut(keymap, splitPlacement, "vertical"),
                    onSelect: () => splitFocusedWith("terminal", "vertical"),
                  },
                  { type: "sep", id: "more-sep-lab" },
                  labBaseUrl
                    ? {
                        type: "item",
                        id: "more-assess",
                        label: "Run lab assessment",
                        icon: <PlayIcon size={14} />,
                        disabled: assessmentBusy,
                        onSelect: () => void handleRunAssessment(),
                      }
                    : {
                        type: "item",
                        id: "more-lab",
                        label: "Start Practice Lab",
                        icon: <FlaskIcon size={14} />,
                        onSelect: () => void handleStartLab(),
                      },
                ])
              }
            >
              <MenuDotsIcon size={16} />
            </Pressable>
          ) : (
            <>
              <Pressable
                className="tern-tool-icon"
                disabled={openingBrowser}
                title="Open a browser that goes through the proxy and trusts its certificate"
                onClick={() => void handleOpenBrowser()}
              >
                {openingBrowser ? (
                  <PentaSpinner
                    variant={appearance.spinnerStyle}
                    size={14}
                    label="Opening browser"
                  />
                ) : (
                  <GlobalIcon size={16} />
                )}
                <span>Open browser</span>
              </Pressable>

              <Pressable
                className="tern-tool-icon"
                aria-haspopup="menu"
                aria-expanded={contextMenu?.trigger?.label === "CA certificate"}
                title="The proxy's CA certificate, for browsers Penta did not open"
                onClick={(e) => toggleHeaderMenu(e.currentTarget, "CA certificate", caMenuEntries)}
              >
                <DiplomaVerifiedIcon size={16} />
                <span>CA certificate</span>
              </Pressable>

              {labBaseUrl ? (
                <Pressable
                  className="tern-tool-icon live"
                  disabled={assessmentBusy}
                  aria-label="Run lab assessment"
                  title={`Run assessment on Practice Lab (${labBaseUrl})`}
                  onClick={() => void handleRunAssessment()}
                >
                  {assessmentBusy ? (
                    <PentaSpinner
                      variant={appearance.spinnerStyle}
                      size={14}
                      label="Assessing lab"
                    />
                  ) : (
                    <PlayIcon size={14} />
                  )}
                  <span>Assess</span>
                </Pressable>
              ) : (
                <Pressable
                  className="tern-tool-icon"
                  aria-label="Start Practice Lab"
                  title="Start Practice Lab"
                  onClick={() => void handleStartLab()}
                >
                  <FlaskIcon size={16} />
                </Pressable>
              )}
            </>
          )}

          <Pressable
            data-notif-trigger="true"
            className={`tern-tool-icon ${notifOpen ? "accent" : ""}`}
            aria-label="Notifications"
            title="Notifications"
            onClick={() => {
              setAddMenuOpen(false);
              setNotifOpen((o) => !o);
            }}
          >
            <BellIcon size={16} />
            {notifications.some((n) => !n.read) && (
              <span className="tern-notif-dot" aria-hidden="true" />
            )}
          </Pressable>

          <Pressable
            className="tern-tool-icon"
            aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          >
            {theme === "dark" ? <Sun2Icon size={16} /> : <MoonIcon size={16} />}
          </Pressable>
        </div>
      </header>

      {/* Full-Bleed Tiled Canvas (All Tabs Stay Mounted — Zero Terminal Reset) */}
      <main className="tern-stage">
        {sideTabs && (
          <nav
            aria-label="Tabs"
            className={`tern-side-tabs ${appearance.tabsAutohide ? "autohide" : ""}`}
          >
            {tabList}
          </nav>
        )}
        {tabs.map((tab) => {
          const isActive = tab.id === activeTabId;
          const leavesCount = countLeaves(tab.root);
          return (
            <div
              key={tab.id}
              ref={(node) => {
                if (node) {
                  tabCanvasRefs.current.set(tab.id, node);
                } else {
                  tabCanvasRefs.current.delete(tab.id);
                }
              }}
              data-tab-canvas={tab.id}
              className={`tern-tab-canvas ${isActive ? "" : "hidden"}`}
              aria-hidden={!isActive}
            >
              <PaneErrorBoundary paneName={tabDisplayTitle(tab.root)}>
                <SplitTree
                  node={tab.root}
                  leafCount={leavesCount}
                  focusedPaneId={tab.focusedPaneId}
                  paneHeaders={appearance.paneHeaders}
                  onFocusPane={(paneId) =>
                    setTabs((prev) =>
                      prev.map((t) => (t.id === tab.id ? { ...t, focusedPaneId: paneId } : t)),
                    )
                  }
                  onResizeSplit={(splitId, ratio) =>
                    setTabs((prev) =>
                      prev.map((t) =>
                        t.id === tab.id ? { ...t, root: updateRatio(t.root, splitId, ratio) } : t,
                      ),
                    )
                  }
                  onClosePane={(paneId) => handleClosePane(tab.id, paneId)}
                  onContextMenuPane={(pane, e) => openPaneContextMenu(tab.id, leavesCount, pane, e)}
                  onPaneHeaderPointerDown={(paneId, e) =>
                    paneDrag.start({ tabId: tab.id, paneId }, e)
                  }
                  renderLeaf={(pane, focused) => (
                    <MessageActionsProvider
                      paneId={pane.id}
                      openMenu={setContextMenu}
                      onError={(error) => showToast(error, "error")}
                      resolve={(ref) =>
                        resolveMessage(ref, { exchanges, intercepts: pendingIntercepts })
                      }
                    >
                      {renderLeaf(pane, isActive, focused)}
                    </MessageActionsProvider>
                  )}
                />
              </PaneErrorBoundary>
            </div>
          );
        })}
      </main>

      <WidgetBar
        settings={appearance.widgets}
        sessionId={focusedTerminalId}
        proxyAddr={proxyAddr}
      />

      {toast && <RuneToast text={toast.text} tone={toast.tone} onClose={() => setToast(null)} />}

      <NotificationCenter
        open={notifOpen}
        notifications={notifications}
        onClose={() => setNotifOpen(false)}
        onMarkAllRead={() =>
          setNotifications((prev) => prev.map((item) => ({ ...item, read: true })))
        }
        onClearAll={() => setNotifications([])}
      />

      <ContextMenu menu={contextMenu} onClose={() => setContextMenu(null)} />
      <PaneDropPreview box={paneDrag.preview} />
      <OutOfScopeCapturePrompt onNotify={showToast} />

      <CommandPalette
        open={paletteOpen}
        actions={paletteActions}
        onClose={() => setPaletteOpen(false)}
        onOpenShortcuts={() => setShortcutsOpen(true)}
        onOpenSideQuestion={(question) => {
          setPaletteOpen(false);
          setBtw({ question });
        }}
      />
      {btw && (
        <SideQuestionDrawer
          key={btw.question ?? "btw"}
          open
          floating
          initialQuestion={btw.question}
          llmConfig={llmConfig}
          spinnerStyle={appearance.spinnerStyle}
          onClose={() => setBtw(null)}
          onSendToTerminal={sendCommandToTerminal}
        />
      )}

      <KeyboardShortcutsModal
        open={shortcutsOpen}
        onClose={() => setShortcutsOpen(false)}
        shortcuts={keyboardShortcuts}
      />

      <CurlImportDialog
        open={curlImportOpen}
        onClose={() => setCurlImportOpen(false)}
        onImport={(request) => {
          setCurlImportOpen(false);
          setRepeaterSeed(request);
          splitFocusedWith("repeater", "horizontal");
        }}
      />

      <DiscoverGuide
        open={discoverOpen}
        onClose={() => setDiscoverOpen(false)}
        proxyAddr={proxyAddr}
        onStartProxy={() => void handleToggleProxy()}
        onOpenBrowser={() => void handleOpenBrowser()}
        onOpenPane={openBlockInNewTab}
        onOpenScope={() => {
          const scope = SETTINGS_REGISTRY.find((item) => item.id === "scope");
          if (scope) openSettingsEntry(scope);
        }}
        onOpenShortcuts={() => setShortcutsOpen(true)}
      />

      {workspaceDialog && (
        <WorkspacePathDialog mode={workspaceDialog} onClose={() => setWorkspaceDialog(null)} />
      )}

      <ApprovalModal
        approval={approval}
        onDeny={() => {
          if (approval) {
            recordApprovalDecision(approval, "denied");
          }
          setApproval(null);
        }}
        onApprove={() => {
          if (approval) {
            recordApprovalDecision(approval, "approved");
            sendCommandToTerminal(approval.commandPreview);
          }
          setApproval(null);
        }}
      />
    </div>
  );
}
