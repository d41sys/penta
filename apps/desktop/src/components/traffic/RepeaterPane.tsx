import { type KeyboardEvent as ReactKeyboardEvent, useEffect, useRef, useState } from "react";
import type { LoaderStyle, UiLocale } from "../../lib/appearance";
import { tr } from "../../lib/i18n";
import { invokeNative } from "../../lib/ipc";
import { type MessageSelection, trafficMessage } from "../../lib/messageActions";
import {
  buildRawRequest,
  buildRawResponse,
  parseHttpUrl,
  parseRawRequest,
} from "../../lib/rawHttp";
import type {
  AuthMacroItem,
  RepeaterRequest,
  ReplayResponseItem,
  RoleDiffResponseItem,
  SessionCookieItem,
  SnippetLang,
  TrafficExchangeItem,
} from "../../lib/types";
import { useDirectionalSlide, useFlipIndicator } from "../../lib/useFlipSlide";
import { MessageMenuButton, useMessageActions } from "../MessageContextMenu";
import { AddIcon, CloseIcon, CopyIcon, GitDiffIcon, PlayIcon, Radar2Icon } from "../PentaIcons";
import { PentaSpinner } from "../PentaSpinner";
import { ProSelect } from "../ProSelect";
import { RuneBadge, RuneCallout } from "../RunePrimitives";
import { SlidingSeg } from "../SlidingSeg";
import { HttpMessageView, type InspectorMode } from "./HttpMessageView";
import {
  computeJsonRoleFieldDiff,
  extractJsonBodyCandidate,
  JsonRoleDiffSummary,
} from "./JsonRoleDiff";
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

type RepeaterResMode = InspectorMode | "diff";

interface RepeaterDraft {
  id: string;
  name: string;
  target: string;
  raw: string;
}

interface RepeaterTabItem extends RepeaterDraft {
  response: string;
  meta: {
    statusCode: number;
    durationMs: number;
    bytes: number;
    trafficId: number;
  } | null;
  roleDiffResult: RoleDiffResponseItem | null;
}

const REPEATER_STORAGE_KEY = "penta-repeater-tabs-v1";

function draftFromRequest({ method, url, headers, body }: RepeaterRequest) {
  const parts = /^(https?:\/\/([^/?#]+))([^#]*)/i.exec(url);
  const path = parts?.[3] ?? "";
  return {
    target: parts?.[1] ?? url,
    raw: buildRawRequest({
      method,
      path: path.startsWith("/") ? path : `/${path}`,
      hostPort: parts?.[2] ?? "",
      headers,
      body,
    }),
  };
}

function createRepeaterTab(n: number, defaultTargetUrl: string): RepeaterTabItem {
  const target = /^(https?:\/\/[^/?#]+)/i.exec(defaultTargetUrl)?.[1] ?? defaultTargetUrl;
  return {
    id: `rep-${n}`,
    name: `Request ${n}`,
    ...draftFromRequest({ method: "GET", url: target, headers: {}, body: "" }),
    response: "",
    meta: null,
    roleDiffResult: null,
  };
}

function loadRepeaterTabs(): RepeaterTabItem[] {
  if (typeof window === "undefined") {
    return [];
  }
  try {
    const stored = window.localStorage.getItem(REPEATER_STORAGE_KEY);
    const rows: unknown = stored ? JSON.parse(stored) : null;
    if (!Array.isArray(rows)) {
      return [];
    }
    return rows.flatMap((row: unknown) => {
      if (
        !row ||
        typeof row !== "object" ||
        !("id" in row) ||
        !("name" in row) ||
        typeof row.id !== "string" ||
        typeof row.name !== "string"
      ) {
        return [];
      }
      let draft: Pick<RepeaterDraft, "target" | "raw">;
      if (
        "target" in row &&
        "raw" in row &&
        typeof row.target === "string" &&
        typeof row.raw === "string"
      ) {
        draft = { target: row.target, raw: row.raw };
      } else if (
        "url" in row &&
        "method" in row &&
        typeof row.url === "string" &&
        typeof row.method === "string"
      ) {
        const auth =
          "authHeader" in row && typeof row.authHeader === "string" ? row.authHeader.trim() : "";
        draft = draftFromRequest({
          method: row.method,
          url: row.url,
          headers: auth ? { Authorization: auth } : {},
          body: "body" in row && typeof row.body === "string" ? row.body : "",
        });
      } else {
        return [];
      }
      return [
        { id: row.id, name: row.name, ...draft, response: "", meta: null, roleDiffResult: null },
      ];
    });
  } catch {
    return [];
  }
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

  const [repTabs, setRepTabs] = useState<RepeaterTabItem[]>(() => {
    const saved = loadRepeaterTabs();
    return saved.length > 0 ? saved : [createRepeaterTab(1, defaultTargetUrl)];
  });
  const nextRepTabRef = useRef(0);
  if (nextRepTabRef.current === 0) {
    nextRepTabRef.current =
      repTabs.reduce((max, tab) => Math.max(max, Number(tab.id.replace(/^rep-/, "")) || 0), 0) + 1;
  }
  const [selectedRepTabId, setActiveRepTabId] = useState<string>();
  const [repEditTab, setRepEditTab] = useState<"raw" | "session">("raw");
  const [repResMode, setRepResMode] = useState<RepeaterResMode>("pretty");
  const [repAction, setRepAction] = useState<"send" | "probe" | "diff" | null>(null);
  const repBusy = repAction !== null;

  const activeRep = repTabs.find((t) => t.id === selectedRepTabId) ?? repTabs[0];
  const activeRepTabId = activeRep?.id ?? "";
  const repRaw = activeRep?.raw ?? "";
  const repTarget = activeRep?.target ?? "";
  const repResponse = activeRep?.response ?? "";
  const repMeta = activeRep?.meta ?? null;
  const roleDiffResult = activeRep?.roleDiffResult ?? null;

  const updateActiveRep = (patch: Partial<RepeaterTabItem>) => {
    setRepTabs((prev) => prev.map((t) => (t.id === activeRepTabId ? { ...t, ...patch } : t)));
  };

  const readRepeaterRequest = (): RepeaterRequest | null => {
    try {
      const { method, path, url, headers, body } = parseRawRequest(repRaw);
      if (url) {
        return { method, url, headers, body };
      }
      const origin = /^https?:\/\/[^/?#\\]+(?=\/?$)/i.exec(repTarget.trim())?.[0];
      const target = origin ? parseHttpUrl(origin) : null;
      if (!target || target.username || target.password) {
        throw new Error("Enter a target origin like https://example.com:8443.");
      }
      if (!path.startsWith("/")) {
        throw new Error("Start the request path with /, or include a complete HTTP or HTTPS URL.");
      }
      return { method, url: `${target.origin}${path}`, headers, body };
    } catch (err) {
      showNotice(err instanceof Error ? err.message : String(err), "danger");
      return null;
    }
  };

  const repeaterRequestSelection = (): MessageSelection | null => {
    const request = readRepeaterRequest();
    return request ? { ref: { kind: "raw", request }, side: "request", rawText: repRaw } : null;
  };
  const repeaterResponseSelection = repMeta?.trafficId
    ? { ...trafficMessage(repMeta.trafficId, "response"), rawText: repResponse }
    : undefined;

  const sendOnShortcut = (e: ReactKeyboardEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      void handleSendRepeater();
    }
  };

  const handleAddRepTab = () => {
    const n = nextRepTabRef.current++;
    const tab = createRepeaterTab(n, defaultTargetUrl);
    setRepTabs((prev) => [...prev, tab]);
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

  useEffect(() => {
    if (!repeaterSeed) {
      return;
    }
    setRepTabs((prev) =>
      prev.map((tab) =>
        tab.id === activeRepTabId
          ? {
              ...tab,
              ...draftFromRequest(repeaterSeed),
              response: "",
              meta: null,
              roleDiffResult: null,
            }
          : tab,
      ),
    );
    setRepEditTab("raw");
    onConsumeRepeaterSeed();
  }, [repeaterSeed, activeRepTabId, onConsumeRepeaterSeed]);

  useEffect(() => {
    try {
      const drafts = repTabs.map(({ id, name, target, raw }) => ({ id, name, target, raw }));
      window.localStorage.setItem(REPEATER_STORAGE_KEY, JSON.stringify(drafts));
    } catch {
      // Keep requests usable when local storage is unavailable or full.
    }
  }, [repTabs]);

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
    if (repBusy) {
      return;
    }
    const request = readRepeaterRequest();
    if (!request) {
      return;
    }
    const { method, url, headers, body } = request;
    const targetTabId = activeRepTabId;
    setRepAction("send");
    setNotice(null);
    setRepTabs((prev) =>
      prev.map((t) => (t.id === targetTabId ? { ...t, roleDiffResult: null } : t)),
    );
    try {
      const res = await invokeNative<ReplayResponseItem>("replay_http_request", {
        method,
        url,
        headers,
        bodyUtf8: body,
      });
      if (res) {
        const meta = {
          statusCode: res.status_code,
          durationMs: res.duration_ms,
          bytes: new TextEncoder().encode(res.body_utf8).length,
          trafficId: res.traffic_id,
        };
        const response = buildRawResponse({
          statusCode: res.status_code,
          headers: res.headers,
          body: res.body_utf8,
        });
        setRepTabs((prev) =>
          prev.map((t) => (t.id === targetTabId ? { ...t, meta, response } : t)),
        );
        if (repResMode === "diff") {
          setRepResMode("pretty");
        }
        onRefreshTraffic();
      } else {
        showNotice("HTTP replay runs inside Penta.app.");
      }
    } catch (err) {
      setRepTabs((prev) =>
        prev.map((t) =>
          t.id === targetTabId
            ? { ...t, meta: null, response: `Request blocked: ${String(err)}` }
            : t,
        ),
      );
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
        baselineRole: "user_b",
        testRole: "user_a",
      });
      if (diff) {
        setRepTabs((prev) =>
          prev.map((t) => (t.id === targetTabId ? { ...t, roleDiffResult: diff } : t)),
        );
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
                onClick={() => setActiveRepTabId(tab.id)}
              >
                <span className={`mono ${methodClass(method)}`}>{method}</span>
                <span>{tab.name}</span>
              </button>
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
          onClick={handleAddRepTab}
        >
          <AddIcon size={12} />
          <span>New</span>
        </button>
      </div>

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
            <span>Request</span>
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
                          const header =
                            Object.keys(request.headers).find(
                              (name) => name.toLowerCase() === m.inject_header.toLowerCase(),
                            ) ?? m.inject_header;
                          const raw = buildRawRequest({
                            ...request,
                            path: request.url ?? request.path,
                            hostPort: parseHttpUrl(request.url ?? repTarget)?.host ?? "",
                            headers: { ...request.headers, [header]: out.inject_value },
                          });
                          updateActiveRep({ raw });
                          showNotice(`Macro refreshed ${header} header.`);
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
                  aria-label="Raw HTTP request"
                  className="wb-textarea"
                  style={{ flex: 1 }}
                  spellCheck={false}
                  value={repRaw}
                  onChange={(e) => updateActiveRep({ raw: e.target.value })}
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
              {repMeta && (
                <>
                  <RuneBadge
                    variant={
                      repMeta.statusCode >= 500
                        ? "danger"
                        : repMeta.statusCode >= 400
                          ? "warn"
                          : repMeta.statusCode >= 300
                            ? "info"
                            : "ok"
                    }
                    mono
                  >
                    HTTP {repMeta.statusCode}
                  </RuneBadge>
                  <RuneBadge variant="subtle" mono>
                    {repMeta.durationMs} ms
                  </RuneBadge>
                  <RuneBadge variant="subtle" mono>
                    {repMeta.bytes} B
                  </RuneBadge>
                </>
              )}
              {repeaterResponseSelection && (
                <MessageMenuButton selection={repeaterResponseSelection} />
              )}
            </div>
            <SlidingSeg activeKey={repResMode} style={{ flexShrink: 0 }}>
              {(roleDiffResult
                ? (["pretty", "headers", "raw", "hex", "diff"] as const)
                : (["pretty", "headers", "raw", "hex"] as const)
              ).map((m) => (
                <button
                  key={m}
                  type="button"
                  className={`wb-seg-btn ${repResMode === m ? "active" : ""}`}
                  onClick={() => setRepResMode(m)}
                >
                  {m === "diff" ? "Diff" : tr(locale, `traffic.mode.${m}`)}
                </button>
              ))}
            </SlidingSeg>
          </div>

          {repResMode === "diff" && roleDiffResult ? (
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
          ) : (
            <HttpMessageView
              selection={repeaterResponseSelection}
              raw={repResponse || null}
              mode={repResMode === "diff" ? "pretty" : repResMode}
              emptyText="Send a scoped request (⌘↵) to inspect highlighted headers, latency, and JSON body."
              locale={locale}
            />
          )}
        </div>
      </div>
    </div>
  );
}
