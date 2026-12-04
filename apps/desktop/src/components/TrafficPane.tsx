import { useVirtualizer } from "@tanstack/react-virtual";
import { useEffect, useMemo, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import type {
  PendingInterceptItem,
  ReplayResponseItem,
  RewriteRuleItem,
  RoleDiffResponseItem,
  TrafficExchangeItem,
  WsFrameItem,
} from "../lib/types";
import { CodeViewer, parseRawHttp } from "./CodeViewer";
import {
  AddIcon,
  ArrowRightUpIcon,
  CheckIcon,
  CloseCircleIcon,
  CopyIcon,
  DownloadMinimalisticIcon,
  GitDiffIcon,
  MagnifierIcon,
  PlayIcon,
  Radar2Icon,
  TrashBinMinimalisticIcon,
} from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";

interface Props {
  section: "history" | "intercept" | "repeater";
  exchanges: TrafficExchangeItem[];
  pendingIntercepts: PendingInterceptItem[];
  rewriteRules: RewriteRuleItem[];
  wsFrames: WsFrameItem[];
  interceptEnabled: boolean;
  defaultTargetUrl: string;
  repeaterSeed: { method: string; url: string } | null;
  onConsumeRepeaterSeed: () => void;
  onOpenInRepeater: (method: string, url: string) => void;
  onToggleIntercept: (enabled: boolean) => void;
  onResolveIntercept: (
    id: number,
    resolution:
      | { action: "forward" }
      | { action: "drop"; status_code: number; reason: string }
      | { action: "modify"; path?: string; headers: Record<string, string>; body_utf8: string },
  ) => void;
  onUpsertRewriteRule: (rule: RewriteRuleItem) => void;
  onDeleteRewriteRule: (id: string) => void;
  onRefreshTraffic: () => void;
}

type StatusChip = "all" | "2xx" | "4xx" | "5xx" | "write";
type InspectorMode = "pretty" | "headers" | "raw";

function methodClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "m-get";
    case "POST":
      return "m-post";
    case "PUT":
    case "PATCH":
      return "m-put";
    case "DELETE":
      return "m-delete";
    default:
      return "";
  }
}

function statusClass(code: number): string {
  if (code >= 500) {
    return "st-5xx";
  }
  if (code >= 400) {
    return "st-4xx";
  }
  if (code >= 300) {
    return "st-3xx";
  }
  if (code >= 200) {
    return "st-2xx";
  }
  return "";
}

function buildCurlCommand(item: TrafficExchangeItem): string {
  const parsed = parseRawHttp(item.requestRaw);
  const parts = [`curl -i -X ${item.method} 'http://${item.host}${item.path}'`];
  for (const [k, v] of parsed.headers) {
    if (k.toLowerCase() === "host" || k.toLowerCase() === "content-length") {
      continue;
    }
    const safeVal = v.replace(/'/g, "'\\''");
    parts.push(`  -H '${k}: ${safeVal}'`);
  }
  if (parsed.body.trim()) {
    const safeBody = parsed.body.replace(/'/g, "'\\''");
    parts.push(`  --data '${safeBody}'`);
  }
  return parts.join(" \\\n");
}

function HttpMessageView({
  raw,
  mode,
  emptyText,
}: {
  raw: string | null | undefined;
  mode: InspectorMode;
  emptyText: string;
}) {
  if (!raw) {
    return (
      <div className="wb-empty">
        <span>{emptyText}</span>
      </div>
    );
  }
  if (mode === "headers") {
    const parsed = parseRawHttp(raw);
    return (
      <div className="wb-scroll">
        <table className="wb-table">
          <thead>
            <tr>
              <th style={{ width: "36%" }}>Header</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            {parsed.startLine && (
              <tr>
                <td className="mono syn-kw">Start line</td>
                <td className="mono">{parsed.startLine}</td>
              </tr>
            )}
            {parsed.headers.map(([k, v], i) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: HTTP headers may repeat the same key
              <tr key={`${k}-${i}`}>
                <td className="mono syn-key">{k}</td>
                <td className="mono" style={{ wordBreak: "break-all" }}>
                  {v}
                </td>
              </tr>
            ))}
            {parsed.headers.length === 0 && (
              <tr>
                <td colSpan={2} style={{ color: "var(--ink-muted)" }}>
                  No headers parsed.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    );
  }
  return <CodeViewer code={raw} language={mode === "pretty" ? "http" : "plain"} flush />;
}

export function TrafficPane({
  section,
  exchanges,
  pendingIntercepts,
  rewriteRules,
  wsFrames,
  interceptEnabled,
  defaultTargetUrl,
  repeaterSeed,
  onConsumeRepeaterSeed,
  onOpenInRepeater,
  onToggleIntercept,
  onResolveIntercept,
  onUpsertRewriteRule,
  onDeleteRewriteRule,
  onRefreshTraffic,
}: Props) {
  const [interceptTab, setInterceptTab] = useState<"queue" | "rewrite" | "ws">("queue");
  const [searchQuery, setSearchQuery] = useState("");
  const [statusChip, setStatusChip] = useState<StatusChip>("all");
  const [ftsIds, setFtsIds] = useState<Set<number> | null>(null);
  const [selectedId, setSelectedId] = useState<number>(0);
  const [reqMode, setReqMode] = useState<InspectorMode>("pretty");
  const [resMode, setResMode] = useState<InspectorMode>("pretty");
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const [editBodies, setEditBodies] = useState<Record<number, string>>({});
  const [editPaths, setEditPaths] = useState<Record<number, string>>({});

  const [repMethod, setRepMethod] = useState("GET");
  const [repUrl, setRepUrl] = useState(`${defaultTargetUrl}/api/invoices/101`);
  const [repAuthHeader, setRepAuthHeader] = useState("");
  const [repBody, setRepBody] = useState("");
  const [repEditTab, setRepEditTab] = useState<"headers" | "body">("headers");
  const [repResMode, setRepResMode] = useState<InspectorMode>("pretty");
  const [repBusy, setRepBusy] = useState(false);
  const [repResponse, setRepResponse] = useState<string>("");
  const [repMeta, setRepMeta] = useState<{
    statusCode: number;
    durationMs: number;
    bytes: number;
    trafficId: number;
  } | null>(null);
  const [roleDiffResult, setRoleDiffResult] = useState<RoleDiffResponseItem | null>(null);

  const [ruleName, setRuleName] = useState("Add audit header");
  const [rulePhase, setRulePhase] = useState<"request" | "response">("request");
  const [rulePathRegex, setRulePathRegex] = useState("/api/.*");
  const [ruleActionKind, setRuleActionKind] = useState<"set_header" | "replace_body_regex">(
    "set_header",
  );
  const [ruleKeyOrPattern, setRuleKeyOrPattern] = useState("X-Penta-Audit");
  const [ruleValOrRepl, setRuleValOrRepl] = useState("authorized-test");

  useEffect(() => {
    if (repeaterSeed) {
      setRepMethod(repeaterSeed.method);
      setRepUrl(repeaterSeed.url);
      onConsumeRepeaterSeed();
    }
  }, [repeaterSeed, onConsumeRepeaterSeed]);

  // Keep Repeater default URL synced when Practice Lab binds a fresh loopback port
  useEffect(() => {
    setRepUrl((prev) =>
      prev.startsWith("http://127.0.0.1:3000")
        ? prev.replace("http://127.0.0.1:3000", defaultTargetUrl)
        : prev,
    );
  }, [defaultTargetUrl]);

  const filtered = useMemo(() => {
    let base = exchanges;
    if (ftsIds) {
      base = base.filter((e) => ftsIds.has(e.id));
    } else {
      const q = searchQuery.trim().toLowerCase();
      if (q) {
        base = base.filter(
          (e) =>
            e.path.toLowerCase().includes(q) ||
            e.host.toLowerCase().includes(q) ||
            e.method.toLowerCase().includes(q) ||
            e.requestRaw.toLowerCase().includes(q) ||
            e.responseRaw.toLowerCase().includes(q),
        );
      }
    }
    if (statusChip === "2xx") {
      return base.filter((e) => e.statusCode >= 200 && e.statusCode < 300);
    }
    if (statusChip === "4xx") {
      return base.filter((e) => e.statusCode >= 400 && e.statusCode < 500);
    }
    if (statusChip === "5xx") {
      return base.filter((e) => e.statusCode >= 500);
    }
    if (statusChip === "write") {
      return base.filter((e) =>
        ["POST", "PUT", "PATCH", "DELETE"].includes(e.method.toUpperCase()),
      );
    }
    return base;
  }, [exchanges, searchQuery, ftsIds, statusChip]);

  const parentRef = useRef<HTMLDivElement | null>(null);
  const virtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 30,
    overscan: 8,
  });

  const selected = filtered.find((e) => e.id === selectedId) ?? filtered[0] ?? null;

  useEffect(() => {
    if (section !== "history" || filtered.length === 0) {
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      const idx = filtered.findIndex((item) => item.id === selected?.id);
      if (e.key === "j" || e.key === "ArrowDown") {
        e.preventDefault();
        const next = filtered[Math.min(filtered.length - 1, idx + 1)];
        if (next) {
          setSelectedId(next.id);
        }
      } else if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault();
        const prev = filtered[Math.max(0, idx - 1)];
        if (prev) {
          setSelectedId(prev.id);
        }
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "r" && selected) {
        e.preventDefault();
        onOpenInRepeater(selected.method, `http://${selected.host}${selected.path}`);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [section, filtered, selected, onOpenInRepeater]);

  const handleFtsSearch = async (query: string) => {
    setSearchQuery(query);
    if (!query.trim()) {
      setFtsIds(null);
      return;
    }
    const hits = await invokeNative<Array<{ record: { id: number } }>>("search_traffic_fts", {
      query,
      limit: 250,
    });
    if (hits) {
      setFtsIds(new Set(hits.map((h) => h.record.id)));
    } else {
      setFtsIds(null);
    }
  };

  const handleCopyCurl = () => {
    if (!selected || typeof navigator === "undefined" || !navigator.clipboard) {
      return;
    }
    void navigator.clipboard.writeText(buildCurlCommand(selected));
    setCopiedCurl(true);
    window.setTimeout(() => setCopiedCurl(false), 1500);
  };

  const handleSendRepeater = async () => {
    setRepBusy(true);
    setRoleDiffResult(null);
    const headers: Record<string, string> = {};
    if (repAuthHeader.trim()) {
      headers.Authorization = repAuthHeader.trim();
    }
    try {
      const res = await invokeNative<ReplayResponseItem>("replay_http_request", {
        method: repMethod,
        url: repUrl,
        headers,
        bodyUtf8: repBody,
      });
      if (res) {
        const hdrLines = Object.entries(res.headers)
          .map(([k, v]) => `${k}: ${v}`)
          .join("\n");
        setRepMeta({
          statusCode: res.status_code,
          durationMs: res.duration_ms,
          bytes: new TextEncoder().encode(res.body_utf8).length,
          trafficId: res.traffic_id,
        });
        setRepResponse(`HTTP/1.1 ${res.status_code}\n${hdrLines}\n\n${res.body_utf8}`);
        onRefreshTraffic();
      } else {
        setRepMeta(null);
        setRepResponse(
          "HTTP/1.1 501 Desktop Runtime Required\n\nDNS-pinned HTTP replay runs inside Penta.app.",
        );
      }
    } catch (err) {
      setRepMeta(null);
      setRepResponse(`Request blocked: ${String(err)}`);
    } finally {
      setRepBusy(false);
    }
  };

  const handleQuickProbe = async () => {
    setRepBusy(true);
    try {
      const res = await invokeNative<{
        url: string;
        status_code: number;
        title?: string | null;
        detected_tech: string[];
      }>("run_tier0_probe", { url: repUrl });
      if (res) {
        setNotice(
          `Probe ${res.url}: HTTP ${res.status_code}${res.title ? ` (${res.title})` : ""}${
            res.detected_tech.length > 0 ? `, tech: ${res.detected_tech.join(", ")}` : ""
          }`,
        );
        onRefreshTraffic();
      } else {
        setNotice("Tier-0 HTTP probe runs inside Penta.app.");
      }
    } catch (err) {
      setNotice(`Probe blocked: ${String(err)}`);
    } finally {
      setRepBusy(false);
    }
  };

  const handleRoleDiff = async () => {
    setRepBusy(true);
    try {
      const diff = await invokeNative<RoleDiffResponseItem>("diff_auth_roles_request", {
        method: repMethod,
        url: repUrl,
        baselineRole: "user_b",
        testRole: "user_a",
      });
      if (diff) {
        setRoleDiffResult(diff);
        onRefreshTraffic();
      } else {
        setNotice("Role Diff requires sealed Vault credentials inside Penta.app.");
      }
    } catch (err) {
      setNotice(`Role Diff failed: ${String(err)}`);
    } finally {
      setRepBusy(false);
    }
  };

  const handleExportHar = async () => {
    const har = await invokeNative<string>("export_traffic_har_json", { limit: 500 });
    if (har) {
      if (typeof navigator !== "undefined" && navigator.clipboard) {
        void navigator.clipboard.writeText(har);
      }
      setNotice(`Copied HAR 1.2 (${har.length} bytes) to clipboard.`);
    } else {
      setNotice("HAR 1.2 export runs inside Penta.app.");
    }
  };

  const handleAddRule = () => {
    if (!ruleName.trim() || !ruleKeyOrPattern.trim()) {
      return;
    }
    const id = `rule-${Date.now()}`;
    const action =
      ruleActionKind === "set_header"
        ? ({ kind: "set_header", name: ruleKeyOrPattern.trim(), value: ruleValOrRepl } as const)
        : ({
            kind: "replace_body_regex",
            pattern: ruleKeyOrPattern.trim(),
            replacement: ruleValOrRepl,
          } as const);
    onUpsertRewriteRule({
      id,
      name: ruleName.trim(),
      enabled: true,
      priority: (rewriteRules.length + 1) * 10,
      phase: rulePhase,
      matcher: { path_regex: rulePathRegex.trim() || undefined },
      actions: [action],
    });
    setNotice(`Saved rewrite rule "${ruleName.trim()}".`);
  };

  if (section === "history") {
    const chips: Array<{ id: StatusChip; label: string }> = [
      { id: "all", label: "All" },
      { id: "2xx", label: "2xx" },
      { id: "4xx", label: "4xx" },
      { id: "5xx", label: "5xx" },
      { id: "write", label: "POST/PUT" },
    ];

    return (
      <div className="wb-pane" style={{ flex: 1 }}>
        <div className="wb-toolbar">
          <div className="wb-toolbar-group" style={{ flex: 1, minWidth: 220 }}>
            <MagnifierIcon size={14} style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
            <input
              aria-label="Search traffic FTS5"
              value={searchQuery}
              onChange={(e) => void handleFtsSearch(e.target.value)}
              placeholder="Filter traffic (FTS5 URL, headers, body)…"
              className="wb-input mono"
              style={{ flex: 1, maxWidth: 320 }}
            />
            <div className="wb-toolbar-group" style={{ gap: "var(--space-2xs)" }}>
              {chips.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  className={`pro-chip ${statusChip === c.id ? "active" : ""}`}
                  onClick={() => setStatusChip(c.id)}
                >
                  {c.label}
                </button>
              ))}
            </div>
          </div>
          <div className="wb-toolbar-group">
            <button type="button" className="wb-btn" disabled={!selected} onClick={handleCopyCurl}>
              {copiedCurl ? <CheckIcon size={13} /> : <CopyIcon size={14} />}
              {copiedCurl ? "Copied" : "cURL"}
            </button>
            <button
              type="button"
              className="wb-btn"
              disabled={!selected}
              onClick={() => {
                if (selected) {
                  onOpenInRepeater(selected.method, `http://${selected.host}${selected.path}`);
                }
              }}
            >
              <ArrowRightUpIcon size={14} />
              Repeater
            </button>
            <button
              type="button"
              className="wb-btn"
              disabled={exchanges.length === 0}
              onClick={() => void handleExportHar()}
            >
              <DownloadMinimalisticIcon size={14} />
              HAR
            </button>
          </div>
        </div>

        {notice && (
          <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
            <RuneCallout tone="info" description={notice} onDismiss={() => setNotice(null)} />
          </div>
        )}

        {exchanges.length === 0 ? (
          <div className="wb-empty">
            <strong>No HTTP traffic captured yet</strong>
            <span>
              Click the Proxy toggle in the top bar, send requests via Repeater, or route curl
              through <code className="penta-inline-code">HTTP_PROXY=http://127.0.0.1:8788</code>.
            </span>
          </div>
        ) : (
          <div className="wb-split-v">
            <div className="wb-pane wb-pane-bottom-border">
              <div className="wb-http-head">
                <span>#</span>
                <span>Method</span>
                <span>Status</span>
                <span>Host &amp; Path</span>
              </div>
              <div ref={parentRef} className="wb-scroll">
                <div style={{ height: `${virtualizer.getTotalSize()}px`, position: "relative" }}>
                  {virtualizer.getVirtualItems().map((row) => {
                    const item = filtered[row.index];
                    if (!item) {
                      return null;
                    }
                    const active = item.id === selected?.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        className={`wb-http-row ${active ? "selected" : ""}`}
                        style={{ height: `${row.size}px`, transform: `translateY(${row.start}px)` }}
                        onClick={() => setSelectedId(item.id)}
                      >
                        <span style={{ color: "var(--ink-muted)" }}>#{item.id}</span>
                        <span className={methodClass(item.method)}>{item.method}</span>
                        <span className={statusClass(item.statusCode)}>{item.statusCode}</span>
                        <span
                          style={{
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {item.host}
                          {item.path}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            <div className="wb-split-h">
              <div className="wb-pane wb-pane-right-border">
                <div className="wb-pane-header">
                  <div className="wb-toolbar-group">
                    <span>Request</span>
                    {selected && (
                      <span
                        className="mono"
                        style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
                      >
                        #{selected.id}
                      </span>
                    )}
                  </div>
                  <div className="wb-seg">
                    {(["pretty", "headers", "raw"] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={`wb-seg-btn ${reqMode === m ? "active" : ""}`}
                        onClick={() => setReqMode(m)}
                      >
                        {m === "pretty" ? "Pretty" : m === "headers" ? "Headers" : "Raw"}
                      </button>
                    ))}
                  </div>
                </div>
                <HttpMessageView
                  raw={selected?.requestRaw}
                  mode={reqMode}
                  emptyText="Select an exchange to inspect its request."
                />
              </div>

              <div className="wb-pane">
                <div className="wb-pane-header">
                  <div className="wb-toolbar-group">
                    <span>Response</span>
                    {selected && (
                      <RuneBadge
                        variant={
                          selected.statusCode >= 500
                            ? "danger"
                            : selected.statusCode >= 400
                              ? "warn"
                              : selected.statusCode >= 300
                                ? "info"
                                : "ok"
                        }
                        mono
                      >
                        HTTP {selected.statusCode}
                      </RuneBadge>
                    )}
                  </div>
                  <div className="wb-seg">
                    {(["pretty", "headers", "raw"] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={`wb-seg-btn ${resMode === m ? "active" : ""}`}
                        onClick={() => setResMode(m)}
                      >
                        {m === "pretty" ? "Pretty" : m === "headers" ? "Headers" : "Raw"}
                      </button>
                    ))}
                  </div>
                </div>
                <HttpMessageView
                  raw={selected?.responseRaw}
                  mode={resMode}
                  emptyText="Select an exchange to inspect its response."
                />
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  if (section === "intercept") {
    return (
      <div className="wb-pane" style={{ flex: 1 }}>
        <div className="wb-toolbar">
          <div className="wb-seg">
            <button
              type="button"
              className={`wb-seg-btn ${interceptTab === "queue" ? "active" : ""}`}
              onClick={() => setInterceptTab("queue")}
            >
              Intercept queue ({pendingIntercepts.length})
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${interceptTab === "rewrite" ? "active" : ""}`}
              onClick={() => setInterceptTab("rewrite")}
            >
              Rewrite rules ({rewriteRules.length})
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${interceptTab === "ws" ? "active" : ""}`}
              onClick={() => setInterceptTab("ws")}
            >
              WebSockets ({wsFrames.length})
            </button>
          </div>

          <div className="wb-toolbar-group">
            <span
              style={{
                fontSize: "var(--text-xs)",
                color: interceptEnabled ? "var(--ink-bright)" : "var(--ink-muted)",
              }}
            >
              {interceptEnabled ? "Intercept active" : "Intercept off"}
            </span>
            <RuneSwitch
              checked={interceptEnabled}
              ariaLabel="Toggle live request intercept"
              onToggle={() => onToggleIntercept(!interceptEnabled)}
            />
          </div>
        </div>

        {notice && (
          <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
            <RuneCallout tone="info" description={notice} onDismiss={() => setNotice(null)} />
          </div>
        )}

        {interceptTab === "queue" &&
          (pendingIntercepts.length === 0 ? (
            <div className="wb-empty">
              <strong>
                {interceptEnabled ? "Waiting for matching requests" : "Intercept is off"}
              </strong>
              <span>
                {interceptEnabled
                  ? "Proxied requests pause here so you can inspect, modify, forward, or drop them."
                  : "Enable the Proxy toggle in the top bar and switch Intercept on to hold live traffic."}
              </span>
            </div>
          ) : (
            <div className="wb-scroll" style={{ padding: "var(--space-md)" }}>
              {pendingIntercepts.map((item) => {
                const curPath = editPaths[item.id] ?? item.path;
                const curBody = editBodies[item.id] ?? item.body_utf8;
                return (
                  <div
                    key={item.id}
                    className="pro-card"
                    style={{
                      marginBottom: "var(--space-sm)",
                      padding: "var(--space-sm)",
                      display: "flex",
                      flexDirection: "column",
                      gap: "var(--space-xs)",
                    }}
                  >
                    <div
                      className="wb-toolbar-group"
                      style={{ justifyContent: "space-between", width: "100%" }}
                    >
                      <span className="mono" style={{ fontWeight: 600 }}>
                        #{item.id} [{item.phase}] {item.method} {item.host}
                      </span>
                      <div className="wb-toolbar-group">
                        <button
                          type="button"
                          className="wb-btn wb-btn-primary"
                          onClick={() =>
                            onResolveIntercept(item.id, {
                              action: "modify",
                              path: curPath,
                              headers: item.headers,
                              body_utf8: curBody,
                            })
                          }
                        >
                          <PlayIcon size={13} />
                          Modify &amp; forward
                        </button>
                        <button
                          type="button"
                          className="wb-btn"
                          onClick={() => onResolveIntercept(item.id, { action: "forward" })}
                        >
                          Forward
                        </button>
                        <button
                          type="button"
                          className="wb-btn wb-btn-danger"
                          onClick={() =>
                            onResolveIntercept(item.id, {
                              action: "drop",
                              status_code: 499,
                              reason: "Dropped by operator",
                            })
                          }
                        >
                          <CloseCircleIcon size={13} />
                          Drop
                        </button>
                      </div>
                    </div>
                    <input
                      aria-label={`Intercept path ${item.id}`}
                      className="wb-input mono"
                      value={curPath}
                      onChange={(e) =>
                        setEditPaths((prev) => ({ ...prev, [item.id]: e.target.value }))
                      }
                    />
                    <textarea
                      aria-label={`Intercept body ${item.id}`}
                      className="wb-textarea"
                      rows={4}
                      value={curBody}
                      onChange={(e) =>
                        setEditBodies((prev) => ({ ...prev, [item.id]: e.target.value }))
                      }
                    />
                  </div>
                );
              })}
            </div>
          ))}

        {interceptTab === "rewrite" && (
          <div className="wb-pane" style={{ flex: 1 }}>
            <div
              style={{
                padding: "var(--space-sm) var(--space-md)",
                borderBottom: "1px solid var(--border-subtle)",
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(128px, 1fr))",
                gap: "var(--space-xs)",
              }}
            >
              <input
                aria-label="Rewrite rule name"
                className="wb-input"
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                placeholder="Rule name"
              />
              <ProSelect
                ariaLabel="Rewrite phase"
                value={rulePhase}
                options={[
                  { value: "request", label: "Request" },
                  { value: "response", label: "Response" },
                ]}
                onChange={setRulePhase}
              />
              <input
                aria-label="Path regex matcher"
                className="wb-input mono"
                value={rulePathRegex}
                onChange={(e) => setRulePathRegex(e.target.value)}
                placeholder="/api/.*"
              />
              <ProSelect
                ariaLabel="Rewrite action kind"
                value={ruleActionKind}
                options={[
                  { value: "set_header", label: "Set header" },
                  { value: "replace_body_regex", label: "Replace body" },
                ]}
                onChange={setRuleActionKind}
              />
              <input
                aria-label="Header name or regex pattern"
                className="wb-input mono"
                value={ruleKeyOrPattern}
                onChange={(e) => setRuleKeyOrPattern(e.target.value)}
                placeholder="Header / regex"
              />
              <input
                aria-label="Header value or replacement"
                className="wb-input mono"
                value={ruleValOrRepl}
                onChange={(e) => setRuleValOrRepl(e.target.value)}
                placeholder="Value"
              />
              <button type="button" className="wb-btn wb-btn-primary" onClick={handleAddRule}>
                <AddIcon size={14} />
                Add
              </button>
            </div>

            {rewriteRules.length === 0 ? (
              <div className="wb-empty">
                <strong>No rewrite rules</strong>
                <span>
                  Add a rule above to rewrite headers or bodies in flight through the proxy.
                </span>
              </div>
            ) : (
              <div className="wb-scroll">
                <table className="wb-table">
                  <thead>
                    <tr>
                      <th>Rule</th>
                      <th>Phase</th>
                      <th>Path match</th>
                      <th>Action</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {rewriteRules.map((rule) => (
                      <tr key={rule.id}>
                        <td style={{ fontWeight: 500 }}>{rule.name}</td>
                        <td>{rule.phase}</td>
                        <td className="mono">{rule.matcher.path_regex ?? "any"}</td>
                        <td className="mono">{JSON.stringify(rule.actions)}</td>
                        <td>
                          <button
                            type="button"
                            className="wb-btn wb-btn-xs wb-btn-ghost"
                            aria-label={`Delete rule ${rule.name}`}
                            onClick={() => onDeleteRewriteRule(rule.id)}
                          >
                            <TrashBinMinimalisticIcon size={13} />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {interceptTab === "ws" &&
          (wsFrames.length === 0 ? (
            <div className="wb-empty">
              <strong>No WebSocket frames captured</strong>
              <span>Proxied WebSocket upgrades decode RFC 6455 frames here automatically.</span>
            </div>
          ) : (
            <div className="wb-scroll">
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>Direction</th>
                    <th>Opcode</th>
                    <th>Payload</th>
                  </tr>
                </thead>
                <tbody>
                  {wsFrames.map((f) => (
                    <tr key={f.id}>
                      <td>{f.direction}</td>
                      <td className="mono">{f.opcode}</td>
                      <td className="mono">{f.payload_preview}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
      </div>
    );
  }

  // Repeater section: unified request bar + syntax-highlighted inspector
  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar" style={{ gap: "var(--space-xs)" }}>
        <div className="pro-request-bar">
          <ProSelect
            ariaLabel="Replay HTTP method"
            variant="request-method"
            value={repMethod}
            valueClassName={methodClass(repMethod)}
            options={[
              { value: "GET", label: "GET", className: "m-get mono" },
              { value: "POST", label: "POST", className: "m-post mono" },
              { value: "PUT", label: "PUT", className: "m-put mono" },
              { value: "PATCH", label: "PATCH", className: "m-put mono" },
              { value: "DELETE", label: "DELETE", className: "m-delete mono" },
            ]}
            onChange={setRepMethod}
          />
          <input
            aria-label="Replay target URL"
            className="pro-request-input"
            value={repUrl}
            onChange={(e) => setRepUrl(e.target.value)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && !repBusy) {
                e.preventDefault();
                void handleSendRepeater();
              }
            }}
          />
        </div>

        <div className="wb-toolbar-group">
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={repBusy}
            title="Send DNS-pinned scoped HTTP request (Cmd+Enter)"
            onClick={() => void handleSendRepeater()}
          >
            <PlayIcon size={13} />
            {repBusy ? "Sending…" : "Send"}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={repBusy}
            title="Fingerprint URL with built-in Tier-0 HTTP prober and add to Attack Graph"
            onClick={() => void handleQuickProbe()}
          >
            <Radar2Icon size={14} />
            Probe
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={repBusy}
            title="Compare UserB vs UserA Vault credentials for authorization bypass"
            onClick={() => void handleRoleDiff()}
          >
            <GitDiffIcon size={14} />
            Role Diff
          </button>
        </div>
      </div>

      {notice && (
        <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
          <RuneCallout tone="info" description={notice} onDismiss={() => setNotice(null)} />
        </div>
      )}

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
            onDismiss={() => setRoleDiffResult(null)}
          />
        </div>
      )}

      <div className="wb-split-h">
        <div className="wb-pane wb-pane-right-border">
          <div className="wb-pane-header">
            <span>Request</span>
            <div className="wb-seg">
              <button
                type="button"
                className={`wb-seg-btn ${repEditTab === "headers" ? "active" : ""}`}
                onClick={() => setRepEditTab("headers")}
              >
                Auth &amp; Headers
              </button>
              <button
                type="button"
                className={`wb-seg-btn ${repEditTab === "body" ? "active" : ""}`}
                onClick={() => setRepEditTab("body")}
              >
                Body{repBody.trim() ? " •" : ""}
              </button>
            </div>
          </div>

          {repEditTab === "headers" ? (
            <div
              style={{
                padding: "var(--space-md)",
                display: "flex",
                flexDirection: "column",
                gap: "var(--space-sm)",
              }}
            >
              <label className="wb-field">
                <span>Authorization header</span>
                <input
                  aria-label="Authorization header"
                  className="wb-input mono"
                  value={repAuthHeader}
                  onChange={(e) => setRepAuthHeader(e.target.value)}
                  placeholder="Bearer eyJ…"
                />
              </label>
              <span className="pro-row-hint">
                DNS-pinned and scope-gated in Rust. Sealed Vault identities can be compared directly
                with{" "}
                <strong style={{ color: "var(--ink-primary)", fontWeight: 500 }}>Role Diff</strong>.
              </span>
            </div>
          ) : (
            <div
              style={{
                padding: "var(--space-md)",
                flex: 1,
                display: "flex",
                flexDirection: "column",
                minHeight: 0,
              }}
            >
              <textarea
                aria-label="Replay request body"
                className="wb-textarea"
                style={{ flex: 1 }}
                value={repBody}
                onChange={(e) => setRepBody(e.target.value)}
                onKeyDown={(e) => {
                  if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && !repBusy) {
                    e.preventDefault();
                    void handleSendRepeater();
                  }
                }}
                placeholder='{"amount": 100}'
              />
            </div>
          )}
        </div>

        <div className="wb-pane">
          <div className="wb-pane-header">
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
            </div>
            <div className="wb-seg" style={{ flexShrink: 0 }}>
              {(["pretty", "headers", "raw"] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  className={`wb-seg-btn ${repResMode === m ? "active" : ""}`}
                  onClick={() => setRepResMode(m)}
                >
                  {m === "pretty" ? "Pretty" : m === "headers" ? "Headers" : "Raw"}
                </button>
              ))}
            </div>
          </div>

          <HttpMessageView
            raw={repResponse || null}
            mode={repResMode}
            emptyText="Send a scoped request (⌘↵) to inspect highlighted headers, latency, and JSON body."
          />
        </div>
      </div>
    </div>
  );
}
