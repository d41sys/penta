import {
  type ChangeEvent,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import type { LoaderStyle, UiLocale } from "../../lib/appearance";
import { bytesToBase64 } from "../../lib/bytes";
import { tr } from "../../lib/i18n";
import { findTraffic, invokeNative, isTauriRuntime } from "../../lib/ipc";
import { type MessageSelection, trafficMessage } from "../../lib/messageActions";
import {
  bodyTextUnedited,
  buildRawRequest,
  buildRawResponse,
  type HeaderLine,
  parseHttpUrl,
  parseRawRequest,
  setHeader,
  toWireRequest,
  type WireRequest,
} from "../../lib/rawHttp";
import {
  canStepHistory,
  contentLengthMismatch,
  currentSnapshot,
  deserializeRepeaterTabs,
  draftFromRequest,
  EMPTY_HISTORY,
  isHtmlResponse,
  jumpHistory,
  legacyRepeaterTabs,
  pushHistory,
  type RedirectMode,
  type RedirectStop,
  type RepeaterDraft,
  type RepeaterHistory,
  type RepeaterSnapshot,
  restoreHop,
  type SavedRepeaterTabs,
  sandboxedHtmlDocument,
  serializeRepeaterTabs,
  syncContentLength,
  targetOrigin,
  verbatimRequestBytes,
  verbatimUrl,
} from "../../lib/repeater";
import {
  clampRaceCount,
  type LastByteRaceReport,
  RACE_MAX,
  RACE_MIN,
} from "../../lib/repeaterRace";
import type {
  AuthMacroItem,
  RepeaterRequest,
  RoleDiffResponseItem,
  SessionCookieItem,
  SnippetLang,
  TrafficExchangeItem,
} from "../../lib/types";
import { useDirectionalSlide, useFlipIndicator } from "../../lib/useFlipSlide";
import { ContextMenu, type ContextMenuState } from "../ContextMenu";
import { MessageMenuButton, useMessageActions } from "../MessageContextMenu";
import {
  AddIcon,
  CloseCircleIcon,
  CloseIcon,
  CopyIcon,
  GitDiffIcon,
  PlayIcon,
  Radar2Icon,
} from "../PentaIcons";
import { PentaSpinner } from "../PentaSpinner";
import { ProSelect } from "../ProSelect";
import { RuneBadge, RuneCallout } from "../RunePrimitives";
import { SlidingSeg } from "../SlidingSeg";
import { CurlImportDialog } from "./CurlImportDialog";
import { HttpMessageView, type InspectorMode } from "./HttpMessageView";
import {
  computeJsonRoleFieldDiff,
  extractJsonBodyCandidate,
  JsonRoleDiffSummary,
} from "./JsonRoleDiff";
import { RepeaterRacePanel } from "./RepeaterRacePanel";
import {
  buildRepeaterSnippetFallback,
  CODE_SNIPPET_OPTIONS,
  methodClass,
  type NoticeTone,
  runPaneLoad,
  type TrafficNotice,
  TrafficNoticeBanner,
} from "./trafficShared";

interface RepeaterPaneProps {
  exchanges: TrafficExchangeItem[];
  defaultTargetUrl: string;
  spinnerStyle: LoaderStyle;
  repeaterSeed: RepeaterRequest | null;
  onConsumeRepeaterSeed: () => void;
  onRefreshTraffic: () => void;
  locale?: UiLocale;
}
type RepeaterResMode = InspectorMode | "render" | "diff";

interface RepeaterTabItem extends RepeaterDraft {
  history: RepeaterHistory;
  /** Hop of the shown send to display; null shows the last hop. */
  hopIndex: number | null;
  roleDiffResult: RoleDiffResponseItem | null;
  /** Last race of this tab; kept in memory only. */
  raceReport: LastByteRaceReport | null;
}

/** Native `repeater_send` result. */
interface RepeaterSendResultItem {
  hops: {
    method: string;
    url: string;
    traffic_id: number;
    status_code: number;
    headers: HeaderLine[];
    body_utf8: string;
    /** Exact response body bytes, base64. */
    body_b64: string;
    body_len: number;
    duration_ms: number;
    http_version: "HTTP/1.1" | "HTTP/2";
  }[];
  stop: RedirectStop;
  error: string | null;
}

/** Browser-wide key the tabs lived under before they moved into the workspace. */
const LEGACY_REPEATER_STORAGE_KEY = "penta-repeater-tabs-v1";
/** Quiet time before an edit is saved to the workspace. */
const SAVE_DELAY_MS = 400;

const REDIRECT_OPTIONS: { value: RedirectMode; label: string }[] = [
  { value: "never", label: "Redirects: never" },
  { value: "same_host", label: "Redirects: same host" },
  { value: "always", label: "Redirects: always" },
];

const STOP_NOTES: Partial<Record<RedirectStop, string>> = {
  cross_host: "Stopped: the next redirect leaves this host",
  hop_limit: "Stopped: redirect limit reached",
  invalid_location: "Stopped: the Location header is not an HTTP URL",
};

const HTTP2_TITLE =
  "Send over HTTP/2. Over HTTPS the server picks the protocol via ALPN, so it may fall back to HTTP/1.1; plain http uses HTTP/2 prior knowledge. Not used for plain http through an HTTP upstream proxy, or with Auto Content-Length off (exact bytes go over HTTP/1).";

const AUTO_LENGTH_TITLE =
  "On: Content-Length follows the body as you edit, and framing headers are recomputed on send. Off: the request is sent byte for byte as typed (request line, header case and order, duplicate or conflicting Content-Length and Transfer-Encoding), with CRLF line breaks.";

function createRepeaterTab(n: number, defaultTargetUrl: string): RepeaterTabItem {
  const target = /^(https?:\/\/[^/?#]+)/i.exec(defaultTargetUrl)?.[1] ?? defaultTargetUrl;
  return {
    id: `rep-${n}`,
    name: `Request ${n}`,
    ...draftFromRequest({ method: "GET", url: target, headers: [], body: "" }),
    redirectMode: "never",
    http2: false,
    autoContentLength: true,
    history: EMPTY_HISTORY,
    hopIndex: null,
    roleDiffResult: null,
    raceReport: null,
  };
}

/**
 * This workspace's saved tabs; null when it has none. The first time a workspace has none,
 * the tabs of the old browser-wide key move into it and the key is deleted.
 */
async function loadWorkspaceTabs(): Promise<SavedRepeaterTabs | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  const saved = await invokeNative<string | null>("load_repeater_tabs");
  if (saved) {
    return deserializeRepeaterTabs(saved);
  }
  const legacy = window.localStorage.getItem(LEGACY_REPEATER_STORAGE_KEY);
  if (legacy === null) {
    return null;
  }
  const migrated = { tabs: legacyRepeaterTabs(legacy), activeTabId: null };
  await invokeNative("save_repeater_tabs", { tabsJson: serializeRepeaterTabs(migrated) });
  window.localStorage.removeItem(LEGACY_REPEATER_STORAGE_KEY);
  return migrated;
}

/** Save `json` as this workspace's tabs and track it as the saved state. */
function saveWorkspaceTabs(
  json: string,
  saved: { current: string | null },
  unsaved: { current: string | null },
  setNotice: (notice: TrafficNotice) => void,
) {
  saved.current = json;
  if (unsaved.current === json) {
    unsaved.current = null;
  }
  invokeNative("save_repeater_tabs", { tabsJson: json }).catch((err: unknown) => {
    saved.current = null;
    setNotice({ text: `Could not save the Repeater tabs: ${String(err)}`, tone: "warn" });
  });
}

function hopPath(url: string): string {
  const parsed = parseHttpUrl(url);
  return parsed ? `${parsed.host}${parsed.pathname}${parsed.search}` : url;
}

export function RepeaterPane({
  exchanges,
  defaultTargetUrl,
  spinnerStyle,
  repeaterSeed,
  onConsumeRepeaterSeed,
  onRefreshTraffic,
  locale = "en",
}: RepeaterPaneProps) {
  const { bind, run } = useMessageActions();
  const [repSnippetLang, setRepSnippetLang] = useState<SnippetLang>("curl");
  const [sessionCookies, setSessionCookies] = useState<SessionCookieItem[]>([]);
  const [authMacros, setAuthMacros] = useState<AuthMacroItem[]>([]);
  const [cookieDomain, setCookieDomain] = useState("127.0.0.1");
  const [cookieName, setCookieName] = useState("session");
  const [cookieVal, setCookieVal] = useState("");
  const [macroName, setMacroName] = useState("Refresh JWT");
  const [macroUrl, setMacroUrl] = useState(`${defaultTargetUrl}/api/login`);
  const [macroExtract, setMacroExtract] = useState("token");
  const [notice, setNotice] = useState<TrafficNotice | null>(null);

  const showNotice = (text: string, tone: NoticeTone = "info") => {
    setNotice({ text, tone });
  };

  const [repTabs, setRepTabs] = useState<RepeaterTabItem[]>(() => [
    createRepeaterTab(1, defaultTargetUrl),
  ]);
  /** Saved tabs are seeded into and saved only once this workspace's tabs are in. */
  const [loadState, setLoadState] = useState<"loading" | "loaded" | "failed">("loading");
  const nextRepTabRef = useRef(2);
  const savedTabsJsonRef = useRef<string | null>(null);
  const unsavedTabsJsonRef = useRef<string | null>(null);
  const [selectedRepTabId, setActiveRepTabId] = useState<string>();
  const [repEditTab, setRepEditTab] = useState<"raw" | "session">("raw");
  const [repResMode, setRepResMode] = useState<RepeaterResMode>("pretty");
  const [repAction, setRepAction] = useState<"send" | "probe" | "diff" | "race" | null>(null);
  const [raceCount, setRaceCount] = useState(10);
  const [curlImportOpen, setCurlImportOpen] = useState(false);
  const [tabMenu, setTabMenu] = useState<ContextMenuState | null>(null);
  const [renamingTabId, setRenamingTabId] = useState<string | null>(null);
  const inFlightSendRef = useRef<string | null>(null);
  const draggedTabRef = useRef<string | null>(null);
  const consumedSeedRef = useRef<RepeaterRequest | null>(null);
  const rawEditorRef = useRef<HTMLTextAreaElement | null>(null);
  const pendingCaretRef = useRef<number | null>(null);
  const repBusy = repAction !== null;

  const activeRep = repTabs.find((t) => t.id === selectedRepTabId) ?? repTabs[0];
  const activeRepTabId = activeRep?.id ?? "";
  const repRaw = activeRep?.raw ?? "";
  const repTarget = activeRep?.target ?? "";
  const repHistory = activeRep?.history ?? EMPTY_HISTORY;
  const snapshot = currentSnapshot(repHistory);
  const hops = snapshot?.hops ?? [];
  const shownHopIndex = Math.min(activeRep?.hopIndex ?? hops.length - 1, hops.length - 1);
  const hop = hops[shownHopIndex];
  const roleDiffResult = activeRep?.roleDiffResult ?? null;
  const repResponse = !hop
    ? snapshot?.error
      ? `Request failed: ${snapshot.error}`
      : ""
    : hop.restored === "pending"
      ? ""
      : hop.restored === "missing"
        ? `HTTP ${hop.statusCode}: this response is no longer in History (item #${hop.trafficId}).`
        : buildRawResponse({
            statusCode: hop.statusCode,
            headers: hop.headers,
            body: hop.body,
            httpVersion: hop.httpVersion,
          });
  const htmlResponse = hop ? isHtmlResponse(hop.headers) : false;
  const lengthMismatch = activeRep?.autoContentLength
    ? null
    : contentLengthMismatch(repRaw, activeRep?.heldBody);
  const chainNote = snapshot
    ? snapshot.stop === "failed" && hops.length > 0
      ? `Next redirect failed: ${snapshot.error ?? "unknown error"}`
      : STOP_NOTES[snapshot.stop]
    : undefined;

  const updateTab = (tabId: string, patch: Partial<RepeaterTabItem>) => {
    setRepTabs((prev) => prev.map((t) => (t.id === tabId ? { ...t, ...patch } : t)));
  };
  const updateActiveRep = (patch: Partial<RepeaterTabItem>) => updateTab(activeRepTabId, patch);

  const readRepeaterRequest = (): RepeaterRequest | null => {
    try {
      const { method, path, url, headers, body } = parseRawRequest(repRaw);
      const held = activeRep?.heldBody;
      const bodyB64 = held && bodyTextUnedited(body, held.text) ? held.b64 : undefined;
      if (url) {
        return { method, url, headers, body, bodyB64 };
      }
      const origin = targetOrigin(repTarget);
      if (!origin) {
        throw new Error("Enter a target origin like https://example.com:8443.");
      }
      if (!path.startsWith("/")) {
        throw new Error("Start the request path with /, or include a complete HTTP or HTTPS URL.");
      }
      return { method, url: `${origin}${path}`, headers, body, bodyB64 };
    } catch (err) {
      showNotice(err instanceof Error ? err.message : String(err), "danger");
      return null;
    }
  };

  const repeaterRequestSelection = (): MessageSelection | null => {
    const request = readRepeaterRequest();
    return request ? { ref: { kind: "raw", request }, side: "request", rawText: repRaw } : null;
  };
  const repeaterResponseSelection = hop
    ? { ...trafficMessage(hop.trafficId, "response"), rawText: repResponse }
    : undefined;

  const sendOnShortcut = (e: ReactKeyboardEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      void handleSendRepeater();
    }
  };

  const handleRawChange = (e: ChangeEvent<HTMLTextAreaElement>) => {
    const typed = e.target.value;
    const next = activeRep?.autoContentLength ? syncContentLength(typed) : typed;
    if (next !== typed) {
      // The header sits before the caret when the body is edited; keep the caret on its text.
      const caret = e.target.selectionStart;
      let prefix = 0;
      while (prefix < typed.length && typed[prefix] === next[prefix]) {
        prefix++;
      }
      pendingCaretRef.current = caret > prefix ? caret + next.length - typed.length : caret;
    }
    updateActiveRep({ raw: next });
  };

  useLayoutEffect(() => {
    const caret = pendingCaretRef.current;
    if (caret !== null && rawEditorRef.current?.value === repRaw) {
      rawEditorRef.current.setSelectionRange(caret, caret);
      pendingCaretRef.current = null;
    }
  }, [repRaw]);

  const handleAddRepTab = (request?: RepeaterRequest) => {
    const n = nextRepTabRef.current++;
    const tab = createRepeaterTab(n, defaultTargetUrl);
    setRepTabs((prev) => [...prev, request ? { ...tab, ...draftFromRequest(request) } : tab]);
    setActiveRepTabId(tab.id);
    setRepEditTab("raw");
  };

  const handleCloseRepTab = (tabId: string) => {
    if (repTabs.length <= 1) {
      return;
    }
    const next = repTabs.filter((t) => t.id !== tabId);
    setRepTabs(next);
    if (activeRepTabId === tabId && next[0]) {
      setActiveRepTabId(next[0].id);
    }
  };

  const handleCloseOtherTabs = (tabId: string) => {
    setRepTabs((prev) => prev.filter((t) => t.id === tabId));
    setActiveRepTabId(tabId);
  };

  const handleDuplicateTab = (tabId: string) => {
    const source = repTabs.find((t) => t.id === tabId);
    if (!source) {
      return;
    }
    const copy: RepeaterTabItem = {
      ...createRepeaterTab(nextRepTabRef.current++, defaultTargetUrl),
      name: `${source.name} copy`,
      target: source.target,
      raw: source.raw,
      heldBody: source.heldBody,
      redirectMode: source.redirectMode,
      http2: source.http2,
      autoContentLength: source.autoContentLength,
    };
    setRepTabs((prev) => {
      const at = prev.findIndex((t) => t.id === tabId) + 1;
      return [...prev.slice(0, at), copy, ...prev.slice(at)];
    });
    setActiveRepTabId(copy.id);
  };

  const moveTab = (tabId: string, toIndex: number) => {
    setRepTabs((prev) => {
      const from = prev.findIndex((t) => t.id === tabId);
      const tab = prev[from];
      if (!tab || toIndex < 0 || toIndex >= prev.length || toIndex === from) {
        return prev;
      }
      const rest = prev.filter((t) => t.id !== tabId);
      return [...rest.slice(0, toIndex), tab, ...rest.slice(toIndex)];
    });
  };

  const commitRename = (tabId: string, name: string) => {
    const trimmed = name.trim();
    if (trimmed) {
      updateTab(tabId, { name: trimmed });
    }
    setRenamingTabId(null);
  };

  const openTabMenu = (event: ReactMouseEvent<HTMLElement>, tabId: string) => {
    event.preventDefault();
    const index = repTabs.findIndex((t) => t.id === tabId);
    setTabMenu({
      x: event.clientX,
      y: event.clientY,
      entries: [
        { type: "item", id: "rename", label: "Rename", onSelect: () => setRenamingTabId(tabId) },
        {
          type: "item",
          id: "duplicate",
          label: "Duplicate",
          onSelect: () => handleDuplicateTab(tabId),
        },
        {
          type: "item",
          id: "move-left",
          label: "Move left",
          disabled: index <= 0,
          onSelect: () => moveTab(tabId, index - 1),
        },
        {
          type: "item",
          id: "move-right",
          label: "Move right",
          disabled: index >= repTabs.length - 1,
          onSelect: () => moveTab(tabId, index + 1),
        },
        { type: "sep", id: "close-sep" },
        {
          type: "item",
          id: "close",
          label: "Close",
          disabled: repTabs.length <= 1,
          onSelect: () => handleCloseRepTab(tabId),
        },
        {
          type: "item",
          id: "close-others",
          label: "Close others",
          disabled: repTabs.length <= 1,
          danger: true,
          onSelect: () => handleCloseOtherTabs(tabId),
        },
      ],
    });
  };

  const showHistoryEntry = (index: number) => {
    setRepTabs((prev) =>
      prev.map((t) => {
        if (t.id !== activeRepTabId) {
          return t;
        }
        const history = jumpHistory(t.history, index);
        const entry = currentSnapshot(history);
        return entry && history !== t.history
          ? { ...t, history, hopIndex: null, raw: entry.raw, target: entry.target }
          : t;
      }),
    );
  };

  useEffect(() => {
    let active = true;
    loadWorkspaceTabs()
      .then((saved) => {
        if (!active) {
          return;
        }
        if (saved && saved.tabs.length > 0) {
          setRepTabs(
            saved.tabs.map((tab) => ({
              ...tab,
              hopIndex: null,
              roleDiffResult: null,
              raceReport: null,
            })),
          );
          setActiveRepTabId(saved.activeTabId ?? undefined);
          nextRepTabRef.current =
            saved.tabs.reduce(
              (max, tab) => Math.max(max, Number(tab.id.replace(/^rep-/, "")) || 0),
              0,
            ) + 1;
          savedTabsJsonRef.current = serializeRepeaterTabs(saved);
        }
        setLoadState("loaded");
      })
      .catch((err: unknown) => {
        if (active) {
          // Saving now would overwrite the tabs that failed to load.
          setNotice({
            text: `Could not load this workspace's Repeater tabs; edits here are not saved: ${String(err)}`,
            tone: "warn",
          });
          setLoadState("failed");
        }
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (loadState === "loading" || !repeaterSeed || consumedSeedRef.current === repeaterSeed) {
      return;
    }
    consumedSeedRef.current = repeaterSeed;
    // Keep existing drafts: the seed replaces only an untouched tab, otherwise opens a new one.
    const blank = createRepeaterTab(nextRepTabRef.current, defaultTargetUrl);
    const active = repTabs.find((t) => t.id === activeRepTabId);
    const untouched =
      active &&
      active.history.entries.length === 0 &&
      active.raw === blank.raw &&
      active.target === blank.target;
    const seeded = draftFromRequest(repeaterSeed);
    if (untouched) {
      updateTab(active.id, { ...seeded, roleDiffResult: null });
    } else {
      nextRepTabRef.current++;
      setRepTabs((prev) => [...prev, { ...blank, ...seeded }]);
      setActiveRepTabId(blank.id);
    }
    setRepEditTab("raw");
    onConsumeRepeaterSeed();
  });

  useEffect(() => {
    if (loadState !== "loaded") {
      return;
    }
    const json = serializeRepeaterTabs({ tabs: repTabs, activeTabId: activeRepTabId || null });
    if (json === savedTabsJsonRef.current) {
      unsavedTabsJsonRef.current = null;
      return;
    }
    unsavedTabsJsonRef.current = json;
    const timer = window.setTimeout(() => {
      saveWorkspaceTabs(json, savedTabsJsonRef, unsavedTabsJsonRef, setNotice);
    }, SAVE_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [repTabs, activeRepTabId, loadState]);

  // Leaving the pane saves an edit still waiting for its delay.
  useEffect(
    () => () => {
      const json = unsavedTabsJsonRef.current;
      if (json !== null) {
        saveWorkspaceTabs(json, savedTabsJsonRef, unsavedTabsJsonRef, setNotice);
      }
    },
    [],
  );

  // Sends restored from the workspace keep only traffic ids; read the shown one back.
  useEffect(() => {
    if (!snapshot?.hops.some((h) => h.restored === "pending")) {
      return;
    }
    const tabId = activeRepTabId;
    const entry = snapshot;
    let active = true;
    void Promise.all(
      entry.hops.map((h) =>
        h.restored === "pending"
          ? findTraffic(h.trafficId)
              .catch(() => null)
              .then((item) => restoreHop(h, item))
          : h,
      ),
    ).then((restored) => {
      if (!active) {
        return;
      }
      setRepTabs((prev) =>
        prev.map((t) =>
          t.id === tabId
            ? {
                ...t,
                history: {
                  ...t.history,
                  entries: t.history.entries.map((e) =>
                    e === entry ? { ...e, hops: restored } : e,
                  ),
                },
              }
            : t,
        ),
      );
    });
    return () => {
      active = false;
    };
  }, [snapshot, activeRepTabId]);

  const repTabsRef = useRef<HTMLDivElement | null>(null);
  const repTabPillRef = useRef<HTMLSpanElement | null>(null);
  const repBodyRef = useRef<HTMLDivElement | null>(null);
  const repEditBodyRef = useRef<HTMLDivElement | null>(null);

  useFlipIndicator(repTabsRef, repTabPillRef, {
    activeKey: `${activeRepTabId}:${repTabs.map((t) => `${t.id}:${t.name}`).join("|")}`,
    getTarget: (el) => el.querySelector<HTMLElement>(".pro-rep-tab.active"),
    duration: 250,
  });

  useEffect(() => {
    if (repEditTab !== "session") {
      return;
    }
    return runPaneLoad(async (isActive) => {
      const [cookiesRes, macrosRes] = await Promise.allSettled([
        invokeNative<SessionCookieItem[]>("list_session_cookies_cmd"),
        invokeNative<AuthMacroItem[]>("list_auth_macros_cmd"),
      ]);
      if (!isActive()) {
        return;
      }
      const errs: string[] = [];
      if (cookiesRes.status === "fulfilled") {
        if (cookiesRes.value) {
          setSessionCookies(cookiesRes.value);
        }
      } else {
        errs.push(`cookies (${String(cookiesRes.reason)})`);
      }
      if (macrosRes.status === "fulfilled") {
        if (macrosRes.value) {
          setAuthMacros(macrosRes.value);
        }
      } else {
        errs.push(`macros (${String(macrosRes.reason)})`);
      }
      if (errs.length > 0) {
        setNotice({ text: `Failed to load session data: ${errs.join("; ")}`, tone: "warn" });
      }
    }, setNotice);
  }, [repEditTab]);
  useDirectionalSlide(
    repBodyRef,
    activeRepTabId,
    repTabs.map((t) => t.id),
    28,
    240,
  );
  useDirectionalSlide(repEditBodyRef, repEditTab, ["headers", "body", "session"], 22, 210);

  const handleSendRepeater = async () => {
    if (repBusy || !activeRep) {
      return;
    }
    let wire: WireRequest & { rawB64: string | null };
    if (activeRep.autoContentLength) {
      const request = readRepeaterRequest();
      if (!request) {
        return;
      }
      wire = { ...toWireRequest(request), rawB64: null };
    } else {
      // Byte for byte as typed; the native side reads method, headers and body from the bytes.
      const url = verbatimUrl(repRaw, repTarget);
      if (!url) {
        showNotice(
          "Enter a target origin like https://example.com:8443, or an absolute URL in the request line.",
          "danger",
        );
        return;
      }
      const raw = verbatimRequestBytes(repRaw, activeRep.heldBody);
      wire = { method: "", url, headers: [], bodyB64: "", rawB64: bytesToBase64(raw) };
    }
    const targetTabId = activeRep.id;
    const requestId = `${targetTabId}:${Date.now()}`;
    const sent = { sentAt: Date.now(), target: activeRep.target, raw: activeRep.raw };
    const record = (entry: RepeaterSnapshot) =>
      setRepTabs((prev) =>
        prev.map((t) =>
          t.id === targetTabId
            ? { ...t, history: pushHistory(t.history, entry), hopIndex: null, roleDiffResult: null }
            : t,
        ),
      );
    inFlightSendRef.current = requestId;
    setRepAction("send");
    setNotice(null);
    try {
      const res = await invokeNative<RepeaterSendResultItem>("repeater_send", {
        requestId,
        ...wire,
        redirectMode: activeRep.redirectMode,
        http2: activeRep.http2,
      });
      if (res) {
        record({
          ...sent,
          hops: res.hops.map((h) => ({
            method: h.method,
            url: h.url,
            trafficId: h.traffic_id,
            statusCode: h.status_code,
            headers: h.headers,
            body: h.body_utf8,
            bodyB64: h.body_b64,
            bodyLen: h.body_len,
            durationMs: h.duration_ms,
            httpVersion: h.http_version,
          })),
          stop: res.stop,
          error: res.error,
        });
        if (repResMode === "diff") {
          setRepResMode("pretty");
        }
        onRefreshTraffic();
      } else {
        showNotice("HTTP replay runs inside Penta.app.");
      }
    } catch (err) {
      record({ ...sent, hops: [], stop: "failed", error: String(err) });
      onRefreshTraffic();
    } finally {
      inFlightSendRef.current = null;
      setRepAction(null);
    }
  };

  const handleCancelSend = () => {
    const requestId = inFlightSendRef.current;
    if (requestId) {
      invokeNative<boolean>("repeater_cancel", { requestId }).catch((err: unknown) =>
        showNotice(`Cancel failed: ${String(err)}`, "danger"),
      );
    }
  };

  const handleRace = async () => {
    if (repBusy || !activeRep) {
      return;
    }
    const request = readRepeaterRequest();
    if (!request) {
      return;
    }
    const targetTabId = activeRep.id;
    const copy = toWireRequest(request);
    const count = clampRaceCount(raceCount);
    setRaceCount(count);
    setRepAction("race");
    setNotice(null);
    try {
      const report = await invokeNative<LastByteRaceReport>("repeater_race", {
        requests: Array.from({ length: count }, () => copy),
      });
      if (report) {
        updateTab(targetTabId, { raceReport: report });
        onRefreshTraffic();
      } else {
        showNotice("Race runs inside Penta.app.");
      }
    } catch (err) {
      showNotice(`Race failed: ${String(err)}`, "danger");
    } finally {
      setRepAction(null);
    }
  };

  const handleQuickProbe = async () => {
    if (repBusy) {
      return;
    }
    const request = readRepeaterRequest();
    if (!request) {
      return;
    }
    setRepAction("probe");
    try {
      const res = await invokeNative<{
        url: string;
        status_code: number;
        title?: string | null;
        detected_tech: string[];
      }>("run_tier0_probe", { url: request.url });
      if (res) {
        showNotice(
          `Probe ${res.url}: HTTP ${res.status_code}${res.title ? ` (${res.title})` : ""}${
            res.detected_tech.length > 0 ? `, tech: ${res.detected_tech.join(", ")}` : ""
          }`,
          "info",
        );
        onRefreshTraffic();
      } else {
        showNotice("Tier-0 HTTP probe runs inside Penta.app.", "info");
      }
    } catch (err) {
      showNotice(`Probe blocked: ${String(err)}`, "danger");
    } finally {
      setRepAction(null);
    }
  };

  const handleRoleDiff = async () => {
    if (repBusy) {
      return;
    }
    const request = readRepeaterRequest();
    if (!request) {
      return;
    }
    const targetTabId = activeRepTabId;
    setRepAction("diff");
    try {
      const diff = await invokeNative<RoleDiffResponseItem>("diff_auth_roles_request", {
        method: request.method,
        url: request.url,
        headers: request.headers,
        body: request.body,
        baselineRole: "user_b",
        testRole: "user_a",
      });
      if (diff) {
        updateTab(targetTabId, { roleDiffResult: diff });
        setRepResMode("diff");
        onRefreshTraffic();
      } else {
        showNotice("Role Diff requires sealed Vault credentials inside Penta.app.", "info");
      }
    } catch (err) {
      showNotice(`Role Diff failed: ${String(err)}`, "danger");
    } finally {
      setRepAction(null);
    }
  };

  const handleCopyRepeaterCode = async () => {
    const request = readRepeaterRequest();
    if (!request) {
      return;
    }
    const { method, url, headers, body } = request;
    try {
      const code = await invokeNative<string>("generate_request_snippet_cmd", {
        method,
        url,
        headers,
        bodyUtf8: body,
        lang: repSnippetLang,
        redactAuth: true,
      });
      const text = code ?? buildRepeaterSnippetFallback(method, url, headers, body, repSnippetLang);
      if (typeof navigator !== "undefined" && navigator.clipboard) {
        await navigator.clipboard.writeText(text);
      }
      const langMeta = CODE_SNIPPET_OPTIONS.find((o) => o.value === repSnippetLang);
      showNotice(
        `Copied ${langMeta?.label ?? repSnippetLang} snippet from Repeater (auth headers redacted).`,
        "info",
      );
    } catch (err) {
      showNotice(`Failed to copy ${repSnippetLang} snippet: ${String(err)}`, "danger");
    }
  };

  const baselineExchange = roleDiffResult
    ? exchanges.find((e) => e.id === roleDiffResult.baseline_traffic_id)
    : undefined;
  const testExchange = roleDiffResult
    ? exchanges.find((e) => e.id === roleDiffResult.test_traffic_id)
    : undefined;
  const baselineLines = (
    baselineExchange?.responseRaw ?? "(Baseline response not in buffer)"
  ).split(/\r?\n/);
  const testLines = (testExchange?.responseRaw ?? "(Test response not in buffer)").split(/\r?\n/);
  const diffRows = Array.from({ length: Math.max(baselineLines.length, testLines.length) }).map(
    (_, idx) => {
      const left = baselineLines[idx] ?? "";
      const right = testLines[idx] ?? "";
      return { lineNo: idx + 1, left, right, changed: left !== right };
    },
  );

  const resModes: RepeaterResMode[] = [
    "pretty",
    "headers",
    "raw",
    "hex",
    ...(htmlResponse ? (["render"] as const) : []),
    ...(roleDiffResult ? (["diff"] as const) : []),
  ];
  const shownResMode: RepeaterResMode = resModes.includes(repResMode) ? repResMode : "pretty";
  const totalMs = hops.reduce((sum, h) => sum + h.durationMs, 0);

  // Repeater section: saved replay tabs + zero-shift request bar + syntax-highlighted inspector & diff
  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div ref={repTabsRef} className="pro-rep-tabs">
        <span ref={repTabPillRef} aria-hidden="true" className="pro-rep-tab-pill" />
        {repTabs.map((tab) => {
          const method = /^(\S+)[ \t]/.exec(tab.raw)?.[1] ?? "";
          return (
            <div
              key={tab.id}
              className={`pro-rep-tab ${tab.id === activeRepTabId ? "active" : ""}`}
            >
              {renamingTabId === tab.id ? (
                <input
                  aria-label="Tab name"
                  className="wb-input"
                  style={{ height: 20, width: 120, fontSize: "var(--text-xs)" }}
                  defaultValue={tab.name}
                  // biome-ignore lint/a11y/noAutofocus: the input appears only after the user asks to rename
                  autoFocus
                  onFocus={(e) => e.currentTarget.select()}
                  onBlur={(e) => commitRename(tab.id, e.currentTarget.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      commitRename(tab.id, e.currentTarget.value);
                    } else if (e.key === "Escape") {
                      e.currentTarget.value = tab.name;
                      setRenamingTabId(null);
                    }
                  }}
                />
              ) : (
                <button
                  type="button"
                  style={{
                    border: "none",
                    background: "transparent",
                    padding: 0,
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "var(--space-2xs)",
                    cursor: "pointer",
                  }}
                  title="Double-click to rename; right-click for tab actions"
                  draggable
                  onDragStart={(e) => {
                    draggedTabRef.current = tab.id;
                    e.dataTransfer.effectAllowed = "move";
                  }}
                  onDragOver={(e) => {
                    if (draggedTabRef.current) {
                      e.preventDefault();
                    }
                  }}
                  onDrop={(e) => {
                    const dragged = draggedTabRef.current;
                    draggedTabRef.current = null;
                    if (dragged) {
                      e.preventDefault();
                      moveTab(
                        dragged,
                        repTabs.findIndex((t) => t.id === tab.id),
                      );
                    }
                  }}
                  onDragEnd={() => {
                    draggedTabRef.current = null;
                  }}
                  onContextMenu={(e) => openTabMenu(e, tab.id)}
                  onClick={() => setActiveRepTabId(tab.id)}
                  onDoubleClick={() => setRenamingTabId(tab.id)}
                >
                  <span className={`mono ${methodClass(method)}`}>{method}</span>
                  <span>{tab.name}</span>
                </button>
              )}
              {repTabs.length > 1 && (
                <button
                  type="button"
                  className="wb-term-icon-btn"
                  style={{ width: 16, height: 16, minWidth: 16 }}
                  aria-label={`Close ${tab.name}`}
                  onClick={() => handleCloseRepTab(tab.id)}
                >
                  <CloseIcon size={10} />
                </button>
              )}
            </div>
          );
        })}
        <button
          type="button"
          className="pro-rep-tab"
          aria-label="New repeater request tab"
          onClick={() => handleAddRepTab()}
        >
          <AddIcon size={12} />
          <span>New</span>
        </button>
        <button
          type="button"
          className="pro-rep-tab"
          title="Paste a curl command (bash, cmd or Firefox) into a new tab"
          onClick={() => setCurlImportOpen(true)}
        >
          <span>From cURL…</span>
        </button>
      </div>
      <CurlImportDialog
        open={curlImportOpen}
        onClose={() => setCurlImportOpen(false)}
        onImport={(request) => {
          setCurlImportOpen(false);
          handleAddRepTab(request);
        }}
      />
      <ContextMenu menu={tabMenu} onClose={() => setTabMenu(null)} />

      <div
        className="wb-toolbar"
        style={{
          gap: "var(--space-xs)",
          flexWrap: "wrap",
          height: "auto",
          minHeight: "var(--toolbar-h)",
          padding: "6px var(--space-md)",
          rowGap: 6,
        }}
      >
        <label
          className="pro-request-bar"
          title="Connection origin for requests with a relative path"
        >
          <span className="pro-row-hint" style={{ paddingLeft: "var(--space-sm)" }}>
            Target
          </span>
          <input
            aria-label="Replay target URL"
            className="pro-request-input"
            value={repTarget}
            onChange={(e) => updateActiveRep({ target: e.target.value })}
            onKeyDown={sendOnShortcut}
            spellCheck={false}
          />
        </label>

        <div className="wb-toolbar-group" style={{ flexWrap: "wrap", rowGap: 6 }}>
          <button
            type="button"
            className={`wb-btn wb-btn-primary wb-btn-fixed ${repAction === "send" ? "busy" : ""}`}
            aria-busy={repAction === "send"}
            aria-disabled={repBusy}
            title="Send DNS-pinned scoped HTTP request (Cmd+Enter)"
            onClick={() => void handleSendRepeater()}
          >
            {repAction === "send" ? (
              <PentaSpinner variant={spinnerStyle} size={14} label="Sending request" />
            ) : (
              <PlayIcon size={13} />
            )}
            <span>{tr(locale, "action.send")}</span>
          </button>
          {repAction === "send" && (
            <button
              type="button"
              className="wb-btn"
              title="Stop waiting for this request; hops already answered stay in History"
              onClick={handleCancelSend}
            >
              <CloseCircleIcon size={13} />
              <span>Cancel</span>
            </button>
          )}
          <div className="wb-toolbar-group">
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              aria-label="Previous send"
              title="Previous send"
              disabled={!canStepHistory(repHistory, -1)}
              onClick={() => showHistoryEntry(repHistory.cursor - 1)}
            >
              ‹
            </button>
            {repHistory.entries.length > 0 && (
              <ProSelect
                ariaLabel="Send history"
                value={String(repHistory.cursor)}
                options={repHistory.entries.map((entry, index) => {
                  const last = entry.hops[entry.hops.length - 1];
                  const time = new Date(entry.sentAt).toLocaleTimeString();
                  return {
                    value: String(index),
                    label: `#${index + 1} ${last ? `HTTP ${last.statusCode}` : "failed"} · ${time}`,
                  };
                })}
                onChange={(v) => showHistoryEntry(Number(v))}
              />
            )}
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              aria-label="Next send"
              title="Next send"
              disabled={!canStepHistory(repHistory, 1)}
              onClick={() => showHistoryEntry(repHistory.cursor + 1)}
            >
              ›
            </button>
          </div>
          <ProSelect
            ariaLabel="Redirect handling"
            value={activeRep?.redirectMode ?? "never"}
            options={REDIRECT_OPTIONS}
            onChange={(v) => updateActiveRep({ redirectMode: v })}
          />
          <button
            type="button"
            className="wb-btn"
            aria-pressed={activeRep?.http2 ?? false}
            title={HTTP2_TITLE}
            onClick={() => updateActiveRep({ http2: !activeRep?.http2 })}
          >
            <span>HTTP/2</span>
          </button>
          <button
            type="button"
            className={`wb-btn ${activeRep?.autoContentLength ? "active" : ""}`}
            aria-pressed={activeRep?.autoContentLength ?? false}
            title={AUTO_LENGTH_TITLE}
            onClick={() =>
              updateActiveRep(
                activeRep?.autoContentLength
                  ? { autoContentLength: false }
                  : { autoContentLength: true, raw: syncContentLength(repRaw) },
              )
            }
          >
            <span>Auto Content-Length</span>
          </button>
          <button
            type="button"
            className={`wb-btn wb-btn-fixed ${repAction === "probe" ? "busy" : ""}`}
            aria-busy={repAction === "probe"}
            aria-disabled={repBusy}
            title="Fingerprint URL with built-in Tier-0 HTTP prober and add to Attack Graph"
            onClick={() => void handleQuickProbe()}
          >
            {repAction === "probe" ? (
              <PentaSpinner variant={spinnerStyle} size={14} label="Probing target" />
            ) : (
              <Radar2Icon size={14} />
            )}
            <span>{tr(locale, "traffic.probe")}</span>
          </button>
          <div className="wb-toolbar-group">
            <button
              type="button"
              className={`wb-btn wb-btn-fixed ${repAction === "race" ? "busy" : ""}`}
              aria-busy={repAction === "race"}
              aria-disabled={repBusy}
              title="Send N copies with last-byte sync: each request is held back by its final byte, then all are released together. Always HTTP/1.1, since the sync needs a separate HTTP/1.1 connection per request."
              onClick={() => void handleRace()}
            >
              {repAction === "race" ? (
                <PentaSpinner variant={spinnerStyle} size={14} label="Racing requests" />
              ) : (
                <PlayIcon size={13} />
              )}
              <span>Race</span>
            </button>
            <input
              type="number"
              aria-label="Race request count"
              title={`Requests to race (${RACE_MIN}–${RACE_MAX})`}
              className="wb-input mono"
              style={{ width: 56 }}
              min={RACE_MIN}
              max={RACE_MAX}
              value={Number.isNaN(raceCount) ? "" : raceCount}
              onChange={(e) => setRaceCount(e.target.valueAsNumber)}
              onBlur={() => setRaceCount(clampRaceCount(raceCount))}
            />
          </div>
          <button
            type="button"
            className={`wb-btn ${repAction === "diff" ? "busy" : ""}`}
            aria-busy={repAction === "diff"}
            aria-disabled={repBusy}
            title="Compare UserB vs UserA Vault credentials for authorization bypass"
            onClick={() => void handleRoleDiff()}
          >
            {repAction === "diff" ? (
              <PentaSpinner variant={spinnerStyle} size={14} label="Diffing roles" />
            ) : (
              <GitDiffIcon size={14} />
            )}
            <span>{tr(locale, "traffic.roleDiff")}</span>
          </button>
          <ProSelect
            ariaLabel="Repeater code language"
            value={repSnippetLang}
            options={CODE_SNIPPET_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
            onChange={(v) => setRepSnippetLang(v as SnippetLang)}
          />
          <button type="button" className="wb-btn" onClick={() => void handleCopyRepeaterCode()}>
            <CopyIcon size={13} />
            <span>{tr(locale, "traffic.copyAsCode")}</span>
          </button>
          <button
            type="button"
            className="wb-btn"
            onClick={() => run("decoder", repeaterResponseSelection ?? repeaterRequestSelection)}
          >
            <span>{tr(locale, "traffic.sendToDecoder")}</span>
          </button>
          <button
            type="button"
            className="wb-btn"
            onClick={() => run("comparer", repeaterResponseSelection ?? repeaterRequestSelection)}
          >
            <span>{tr(locale, "traffic.sendToComparer")}</span>
          </button>
        </div>
      </div>

      <TrafficNoticeBanner notice={notice} onDismiss={() => setNotice(null)} />

      {roleDiffResult && (
        <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
          <RuneCallout
            tone={roleDiffResult.potential_auth_bypass ? "warn" : "ok"}
            title={
              roleDiffResult.potential_auth_bypass ? "Potential IDOR detected" : "Roles isolated"
            }
            description={
              <span className="mono">
                {roleDiffResult.baseline_role} HTTP {roleDiffResult.baseline_status} vs{" "}
                {roleDiffResult.test_role} HTTP {roleDiffResult.test_status} (similarity{" "}
                {Math.round(roleDiffResult.similarity_ratio * 100)}%)
              </span>
            }
            onDismiss={() => updateActiveRep({ roleDiffResult: null })}
          />
        </div>
      )}

      <div ref={repBodyRef} className="wb-split-h">
        <div className="wb-pane wb-pane-right-border">
          <div className="wb-pane-header">
            <div className="wb-toolbar-group" style={{ overflow: "hidden" }}>
              <span>Request</span>
              {lengthMismatch && (
                <RuneBadge variant="warn" mono>
                  Content-Length {lengthMismatch.declared} ≠ body {lengthMismatch.actual} B
                </RuneBadge>
              )}
            </div>
            <SlidingSeg activeKey={repEditTab}>
              <button
                type="button"
                className={`wb-seg-btn ${repEditTab === "raw" ? "active" : ""}`}
                onClick={() => setRepEditTab("raw")}
              >
                Raw HTTP
              </button>
              <button
                type="button"
                className={`wb-seg-btn ${repEditTab === "session" ? "active" : ""}`}
                onClick={() => setRepEditTab("session")}
              >
                Session &amp; Macros
              </button>
            </SlidingSeg>
          </div>

          <div ref={repEditBodyRef} className="wb-pane" style={{ flex: 1 }}>
            {repEditTab === "session" ? (
              <div
                className="wb-scroll"
                style={{
                  padding: "var(--space-md)",
                  display: "flex",
                  flexDirection: "column",
                  gap: "var(--space-sm)",
                }}
              >
                <strong style={{ fontSize: "var(--text-xs)" }}>
                  Session Cookie Jar ({sessionCookies.length})
                </strong>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr auto", gap: 6 }}>
                  <input
                    aria-label="Cookie domain"
                    className="wb-input mono"
                    value={cookieDomain}
                    onChange={(e) => setCookieDomain(e.target.value)}
                    placeholder="127.0.0.1"
                  />
                  <input
                    aria-label="Cookie name"
                    className="wb-input mono"
                    value={cookieName}
                    onChange={(e) => setCookieName(e.target.value)}
                    placeholder="session"
                  />
                  <input
                    aria-label="Cookie value"
                    className="wb-input mono"
                    value={cookieVal}
                    onChange={(e) => setCookieVal(e.target.value)}
                    placeholder="cookie value"
                  />
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs"
                    onClick={async () => {
                      if (!cookieName.trim()) {
                        return;
                      }
                      try {
                        const saved = await invokeNative<SessionCookieItem>(
                          "upsert_session_cookie_cmd",
                          {
                            domain: cookieDomain,
                            path: "/",
                            name: cookieName,
                            value: cookieVal,
                            secure: false,
                            httpOnly: true,
                          },
                        );
                        const rec: SessionCookieItem = saved ?? {
                          id: `${cookieDomain}:/:${cookieName}`,
                          domain: cookieDomain,
                          path: "/",
                          name: cookieName,
                          value: cookieVal,
                          secure: false,
                          http_only: true,
                          updated_at_ms: Date.now(),
                        };
                        setSessionCookies((prev) => [rec, ...prev.filter((c) => c.id !== rec.id)]);
                        setCookieVal("");
                      } catch (err) {
                        showNotice(`Failed to save session cookie: ${String(err)}`, "danger");
                      }
                    }}
                  >
                    <AddIcon size={12} />
                    Add
                  </button>
                </div>
                {sessionCookies.length > 0 && (
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                    {sessionCookies.map((c) => (
                      <RuneBadge key={c.id} variant="subtle" mono>
                        {c.domain} {c.name}={c.value.slice(0, 14)}
                      </RuneBadge>
                    ))}
                  </div>
                )}

                <strong style={{ fontSize: "var(--text-xs)", marginTop: 4 }}>
                  Auth Refresh Macros ({authMacros.length})
                </strong>
                <div
                  style={{ display: "grid", gridTemplateColumns: "1fr 1.5fr 100px auto", gap: 6 }}
                >
                  <input
                    aria-label="Auth macro name"
                    className="wb-input"
                    value={macroName}
                    onChange={(e) => setMacroName(e.target.value)}
                    placeholder="Macro name"
                  />
                  <input
                    aria-label="Auth macro login URL"
                    className="wb-input mono"
                    value={macroUrl}
                    onChange={(e) => setMacroUrl(e.target.value)}
                    placeholder="http://127.0.0.1:3000/api/login"
                  />
                  <input
                    aria-label="JSON key to extract"
                    className="wb-input mono"
                    value={macroExtract}
                    onChange={(e) => setMacroExtract(e.target.value)}
                    placeholder="token"
                  />
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs wb-btn-primary"
                    onClick={async () => {
                      const id = `macro-${Date.now()}`;
                      try {
                        const saved = await invokeNative<AuthMacroItem>("upsert_auth_macro_cmd", {
                          id,
                          name: macroName,
                          loginMethod: "POST",
                          loginUrl: macroUrl,
                          loginBody: "{}",
                          extractKind: "json_key",
                          extractPattern: macroExtract,
                          injectHeader: "Authorization",
                          injectPrefix: "Bearer ",
                          enabled: true,
                        });
                        const rec: AuthMacroItem = saved ?? {
                          id,
                          name: macroName,
                          login_method: "POST",
                          login_url: macroUrl,
                          login_body: "{}",
                          extract_kind: "json_key",
                          extract_pattern: macroExtract,
                          inject_header: "Authorization",
                          inject_prefix: "Bearer ",
                          enabled: true,
                          updated_at_ms: Date.now(),
                        };
                        setAuthMacros((prev) => [rec, ...prev]);
                      } catch (err) {
                        showNotice(`Failed to save auth macro: ${String(err)}`, "danger");
                      }
                    }}
                  >
                    Save
                  </button>
                </div>
                {authMacros.map((m) => (
                  <div
                    key={m.id}
                    className="wb-toolbar-group"
                    style={{ justifyContent: "space-between" }}
                  >
                    <span className="mono" style={{ fontSize: "var(--text-xs)" }}>
                      {m.name} ({m.login_url})
                    </span>
                    <button
                      type="button"
                      className="wb-btn wb-btn-xs"
                      onClick={async () => {
                        try {
                          const request = parseRawRequest(repRaw);
                          const out = await invokeNative<{ inject_value: string }>(
                            "run_auth_macro_cmd",
                            {
                              id: m.id,
                            },
                          );
                          if (!out) {
                            showNotice("Auth macros run inside Penta.app.");
                            return;
                          }
                          const raw = buildRawRequest({
                            ...request,
                            path: request.url ?? request.path,
                            hostPort: parseHttpUrl(request.url ?? repTarget)?.host ?? "",
                            headers: setHeader(request.headers, m.inject_header, out.inject_value),
                          });
                          updateActiveRep({ raw });
                          showNotice(`Macro refreshed ${m.inject_header} header.`);
                        } catch (err) {
                          showNotice(`Auth macro failed: ${String(err)}`, "danger");
                        }
                      }}
                    >
                      Run Macro
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <div
                {...bind(repeaterRequestSelection)}
                style={{
                  padding: "var(--space-md)",
                  flex: 1,
                  display: "flex",
                  flexDirection: "column",
                  minHeight: 0,
                }}
              >
                <textarea
                  ref={rawEditorRef}
                  aria-label="Raw HTTP request"
                  className="wb-textarea"
                  style={{ flex: 1 }}
                  spellCheck={false}
                  value={repRaw}
                  onChange={handleRawChange}
                  onKeyDown={sendOnShortcut}
                />
              </div>
            )}
          </div>
        </div>

        <div className="wb-pane">
          <div className="wb-pane-header wb-message-header">
            <div className="wb-toolbar-group" style={{ overflow: "hidden" }}>
              <span style={{ whiteSpace: "nowrap" }}>Response</span>
              {hop && (
                <>
                  <RuneBadge
                    variant={
                      hop.statusCode >= 500
                        ? "danger"
                        : hop.statusCode >= 400
                          ? "warn"
                          : hop.statusCode >= 300
                            ? "info"
                            : "ok"
                    }
                    mono
                  >
                    HTTP {hop.statusCode}
                  </RuneBadge>
                  <RuneBadge variant="subtle" mono>
                    {hop.durationMs} ms
                  </RuneBadge>
                  <span title={HTTP2_TITLE}>
                    <RuneBadge variant={hop.httpVersion === "HTTP/2" ? "accent" : "subtle"} mono>
                      {hop.httpVersion ?? "HTTP/1.1"}
                    </RuneBadge>
                  </span>
                  {hops.length > 1 && (
                    <RuneBadge variant="subtle" mono>
                      chain {totalMs} ms
                    </RuneBadge>
                  )}
                  <RuneBadge variant="subtle" mono>
                    {hop.bodyLen} B
                  </RuneBadge>
                </>
              )}
              {repeaterResponseSelection && (
                <MessageMenuButton selection={repeaterResponseSelection} />
              )}
            </div>
            <SlidingSeg activeKey={shownResMode} style={{ flexShrink: 0 }}>
              {resModes.map((m) => (
                <button
                  key={m}
                  type="button"
                  className={`wb-seg-btn ${shownResMode === m ? "active" : ""}`}
                  onClick={() => setRepResMode(m)}
                >
                  {m === "diff"
                    ? "Diff"
                    : m === "render"
                      ? "Render"
                      : tr(locale, `traffic.mode.${m}`)}
                </button>
              ))}
            </SlidingSeg>
          </div>

          {(hops.length > 1 || chainNote) && (
            <div
              className="wb-toolbar-group"
              style={{ flexWrap: "wrap", padding: "4px var(--space-md)", rowGap: 4 }}
            >
              {hops.map((h, index) => (
                <span key={h.trafficId} style={{ display: "inline-flex", gap: 4 }}>
                  {index > 0 && <span aria-hidden="true">→</span>}
                  <button
                    type="button"
                    className={`wb-btn wb-btn-xs mono ${index === shownHopIndex ? "active" : ""}`}
                    aria-pressed={index === shownHopIndex}
                    title={`${h.method} ${h.url}`}
                    onClick={() => updateActiveRep({ hopIndex: index })}
                  >
                    {h.statusCode} {hopPath(h.url)}
                  </button>
                </span>
              ))}
              {chainNote && (
                <RuneBadge variant="warn" mono>
                  {chainNote}
                </RuneBadge>
              )}
            </div>
          )}

          {activeRep?.raceReport && (
            <RepeaterRacePanel
              report={activeRep.raceReport}
              onClose={() => updateActiveRep({ raceReport: null })}
            />
          )}

          {shownResMode === "diff" && roleDiffResult ? (
            <div className="wb-pane" style={{ flex: 1, minHeight: 0 }}>
              {baselineExchange && testExchange && (
                <JsonRoleDiffSummary
                  diff={computeJsonRoleFieldDiff(
                    extractJsonBodyCandidate(testExchange.responseRaw),
                    extractJsonBodyCandidate(baselineExchange.responseRaw),
                  )}
                  roleALabel={roleDiffResult.test_role}
                  roleBLabel={roleDiffResult.baseline_role}
                  locale={locale}
                />
              )}
              <div className="pro-diff-grid" style={{ flex: 1, minHeight: 0 }}>
                <div className="pro-diff-col">
                  <div className="pro-diff-col-head">
                    <span>{roleDiffResult.baseline_role}</span>
                    <span className="mono">HTTP {roleDiffResult.baseline_status}</span>
                  </div>
                  {diffRows.map((row) => (
                    <div
                      key={`base-${row.lineNo}`}
                      className={`pro-diff-line ${row.changed ? "changed" : ""}`}
                    >
                      {row.left || " "}
                    </div>
                  ))}
                </div>
                <div className="pro-diff-col">
                  <div className="pro-diff-col-head">
                    <span>{roleDiffResult.test_role}</span>
                    <span className="mono">HTTP {roleDiffResult.test_status}</span>
                  </div>
                  {diffRows.map((row) => (
                    <div
                      key={`test-${row.lineNo}`}
                      className={`pro-diff-line ${row.changed ? "changed" : ""}`}
                    >
                      {row.right || " "}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : shownResMode === "render" && hop ? (
            <iframe
              title="Rendered HTML response (scripts disabled)"
              sandbox=""
              referrerPolicy="no-referrer"
              srcDoc={sandboxedHtmlDocument(hop.body)}
              style={{ flex: 1, minHeight: 0, width: "100%", border: "none", background: "#fff" }}
            />
          ) : (
            <HttpMessageView
              selection={repeaterResponseSelection}
              raw={repResponse || null}
              bodyB64={hop?.bodyB64}
              mode={shownResMode === "diff" || shownResMode === "render" ? "pretty" : shownResMode}
              emptyText={
                hop?.restored === "pending"
                  ? "Reading this response back from History…"
                  : "Send a scoped request (⌘↵) to inspect highlighted headers, latency, and JSON body."
              }
              locale={locale}
            />
          )}
        </div>
      </div>
    </div>
  );
}
