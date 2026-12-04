import { useVirtualizer } from "@tanstack/react-virtual";
import {
  ArrowUpRight,
  Download,
  GitCompare,
  Play,
  Plus,
  Radar,
  Search,
  Trash2,
  XCircle,
} from "lucide-react";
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
  const [ftsIds, setFtsIds] = useState<Set<number> | null>(null);
  const [selectedId, setSelectedId] = useState<number>(0);
  const [notice, setNotice] = useState<string | null>(null);

  const [editBodies, setEditBodies] = useState<Record<number, string>>({});
  const [editPaths, setEditPaths] = useState<Record<number, string>>({});

  const [repMethod, setRepMethod] = useState("GET");
  const [repUrl, setRepUrl] = useState(`${defaultTargetUrl}/api/invoices/101`);
  const [repAuthHeader, setRepAuthHeader] = useState("");
  const [repBody, setRepBody] = useState("");
  const [repBusy, setRepBusy] = useState(false);
  const [repResponse, setRepResponse] = useState<string>("");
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
    if (ftsIds) {
      return exchanges.filter((e) => ftsIds.has(e.id));
    }
    const q = searchQuery.trim().toLowerCase();
    if (!q) {
      return exchanges;
    }
    return exchanges.filter(
      (e) =>
        e.path.toLowerCase().includes(q) ||
        e.host.toLowerCase().includes(q) ||
        e.method.toLowerCase().includes(q) ||
        e.requestRaw.toLowerCase().includes(q) ||
        e.responseRaw.toLowerCase().includes(q),
    );
  }, [exchanges, searchQuery, ftsIds]);

  const parentRef = useRef<HTMLDivElement | null>(null);
  const virtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 30,
    overscan: 8,
  });

  const selected = filtered.find((e) => e.id === selectedId) ?? filtered[0] ?? null;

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
        setRepResponse(
          `HTTP ${res.status_code} (${res.duration_ms} ms, #${res.traffic_id})\n${hdrLines}\n\n${res.body_utf8}`,
        );
        onRefreshTraffic();
      } else {
        setRepResponse("DNS-pinned HTTP replay runs inside Penta.app.");
      }
    } catch (err) {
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
            res.detected_tech.length > 0 ? ` — ${res.detected_tech.join(", ")}` : ""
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
        setNotice("Role diff requires sealed Vault credentials inside Penta.app.");
      }
    } catch (err) {
      setNotice(`Role diff failed: ${String(err)}`);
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
    return (
      <div className="wb-pane" style={{ flex: 1 }}>
        <div className="wb-toolbar">
          <div className="wb-toolbar-group" style={{ flex: 1, maxWidth: 520 }}>
            <span className="wb-page-title" style={{ marginRight: 8 }}>
              HTTP History
            </span>
            <Search size={13} style={{ color: "var(--ink-muted)" }} />
            <input
              aria-label="Search traffic FTS5"
              value={searchQuery}
              onChange={(e) => void handleFtsSearch(e.target.value)}
              placeholder="Filter captured HTTP traffic (URL, headers, body)..."
              className="wb-input mono"
              style={{ flex: 1 }}
            />
          </div>
          <div className="wb-toolbar-group">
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
              <ArrowUpRight size={12} />
              Send to Repeater
            </button>
            <button
              type="button"
              className="wb-btn"
              disabled={exchanges.length === 0}
              onClick={() => void handleExportHar()}
            >
              <Download size={12} />
              Export HAR
            </button>
          </div>
        </div>

        {notice && (
          <div className="wb-banner">
            <span>{notice}</span>
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-ghost"
              onClick={() => setNotice(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        {exchanges.length === 0 ? (
          <div className="wb-empty">
            <strong>No HTTP traffic captured yet</strong>
            <span>
              Start the MITM Proxy from the sidebar, send requests via Repeater, or route curl
              through <code>HTTP_PROXY=http://127.0.0.1:8788</code>.
            </span>
          </div>
        ) : (
          <div className="wb-split-v">
            <div className="wb-pane wb-pane-bottom-border">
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
                  <span>Request</span>
                  {selected && <span className="mono">#{selected.id}</span>}
                </div>
                <pre className="wb-code-pre">
                  {selected?.requestRaw ?? "Select an exchange to inspect its request."}
                </pre>
              </div>
              <div className="wb-pane">
                <div className="wb-pane-header">
                  <span>Response</span>
                  {selected && (
                    <span className={`mono ${statusClass(selected.statusCode)}`}>
                      HTTP {selected.statusCode}
                    </span>
                  )}
                </div>
                <pre className="wb-code-pre">
                  {selected?.responseRaw ?? "Select an exchange to inspect its response."}
                </pre>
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

          <button
            type="button"
            className={`wb-btn ${interceptEnabled ? "wb-btn-primary" : ""}`}
            onClick={() => onToggleIntercept(!interceptEnabled)}
          >
            {interceptEnabled ? "Intercept active" : "Enable intercept"}
          </button>
        </div>

        {notice && (
          <div className="wb-banner">
            <span>{notice}</span>
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-ghost"
              onClick={() => setNotice(null)}
            >
              Dismiss
            </button>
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
                  : "Start the MITM Proxy in the sidebar and enable intercept to hold live traffic."}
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
                    style={{
                      paddingBottom: "var(--space-md)",
                      marginBottom: "var(--space-md)",
                      borderBottom: "1px solid var(--border-subtle)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 8,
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
                          <Play size={11} />
                          Modify & forward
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
                          className="wb-btn"
                          onClick={() =>
                            onResolveIntercept(item.id, {
                              action: "drop",
                              status_code: 499,
                              reason: "Dropped by operator",
                            })
                          }
                        >
                          <XCircle size={11} />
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
                padding: "var(--space-sm)",
                borderBottom: "1px solid var(--border-subtle)",
                background: "var(--bg-sidebar)",
                display: "grid",
                gridTemplateColumns: "1fr 100px 1fr 140px 1fr 1fr auto",
                gap: 6,
              }}
            >
              <input
                aria-label="Rewrite rule name"
                className="wb-input"
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                placeholder="Rule name"
              />
              <select
                aria-label="Rewrite phase"
                className="wb-select"
                value={rulePhase}
                onChange={(e) => setRulePhase(e.target.value as "request" | "response")}
              >
                <option value="request">Request</option>
                <option value="response">Response</option>
              </select>
              <input
                aria-label="Path regex matcher"
                className="wb-input mono"
                value={rulePathRegex}
                onChange={(e) => setRulePathRegex(e.target.value)}
                placeholder="/api/.*"
              />
              <select
                aria-label="Rewrite action kind"
                className="wb-select"
                value={ruleActionKind}
                onChange={(e) =>
                  setRuleActionKind(e.target.value as "set_header" | "replace_body_regex")
                }
              >
                <option value="set_header">Set header</option>
                <option value="replace_body_regex">Replace body</option>
              </select>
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
                <Plus size={12} />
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
                            <Trash2 size={12} />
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

  // Repeater section (includes DNS-pinned replay, role diff, and Tier-0 HTTP probe)
  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" style={{ flex: 1 }}>
          <select
            aria-label="Replay HTTP method"
            className="wb-select mono"
            value={repMethod}
            onChange={(e) => setRepMethod(e.target.value)}
          >
            <option value="GET">GET</option>
            <option value="POST">POST</option>
            <option value="PUT">PUT</option>
            <option value="PATCH">PATCH</option>
            <option value="DELETE">DELETE</option>
          </select>
          <input
            aria-label="Replay target URL"
            className="wb-input mono"
            style={{ flex: 1 }}
            value={repUrl}
            onChange={(e) => setRepUrl(e.target.value)}
          />
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={repBusy}
            onClick={() => void handleSendRepeater()}
          >
            <Play size={11} />
            Send
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={repBusy}
            title="Fingerprint URL with built-in Tier-0 HTTP prober and add to Asset Graph"
            onClick={() => void handleQuickProbe()}
          >
            <Radar size={12} />
            Probe
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={repBusy}
            title="Compare UserB vs UserA Vault credentials for authorization bypass"
            onClick={() => void handleRoleDiff()}
          >
            <GitCompare size={12} />
            Role diff
          </button>
        </div>
      </div>

      {notice && (
        <div className="wb-banner">
          <span>{notice}</span>
          <button
            type="button"
            className="wb-btn wb-btn-xs wb-btn-ghost"
            onClick={() => setNotice(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {roleDiffResult && (
        <div className={`wb-banner ${roleDiffResult.potential_auth_bypass ? "warn" : ""}`}>
          <span className="mono">
            {roleDiffResult.baseline_role} HTTP {roleDiffResult.baseline_status} vs{" "}
            {roleDiffResult.test_role} HTTP {roleDiffResult.test_status} (similarity{" "}
            {Math.round(roleDiffResult.similarity_ratio * 100)}%) —{" "}
            {roleDiffResult.potential_auth_bypass ? "Potential IDOR" : "Isolated"}
          </span>
          <button
            type="button"
            className="wb-btn wb-btn-xs wb-btn-ghost"
            onClick={() => setRoleDiffResult(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="wb-split-h">
        <div
          className="wb-pane wb-pane-right-border"
          style={{ padding: "var(--space-sm)", gap: 8 }}
        >
          <label className="wb-field">
            <span>Authorization header</span>
            <input
              aria-label="Authorization header"
              className="wb-input mono"
              value={repAuthHeader}
              onChange={(e) => setRepAuthHeader(e.target.value)}
              placeholder="Bearer ..."
            />
          </label>
          <label className="wb-field" style={{ flex: 1 }}>
            <span>Request body</span>
            <textarea
              aria-label="Replay request body"
              className="wb-textarea"
              style={{ flex: 1 }}
              value={repBody}
              onChange={(e) => setRepBody(e.target.value)}
              placeholder="Optional HTTP body..."
            />
          </label>
        </div>

        <div className="wb-pane">
          <div className="wb-pane-header">
            <span>Response</span>
            <span className="mono" style={{ fontWeight: 400, color: "var(--ink-muted)" }}>
              DNS-pinned · Scope-gated
            </span>
          </div>
          {repResponse ? (
            <pre className="wb-code-pre">{repResponse}</pre>
          ) : (
            <div className="wb-empty">
              <span>Send a scoped request to inspect raw headers, latency, and body.</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
