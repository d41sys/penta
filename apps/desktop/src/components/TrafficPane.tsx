import { useVirtualizer } from "@tanstack/react-virtual";
import {
  ArrowRight,
  Download,
  GitCompare,
  Play,
  Plus,
  Search,
  Trash2,
  XCircle,
} from "lucide-react";
import { useMemo, useRef, useState } from "react";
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
  exchanges: TrafficExchangeItem[];
  pendingIntercepts: PendingInterceptItem[];
  rewriteRules: RewriteRuleItem[];
  wsFrames: WsFrameItem[];
  interceptEnabled: boolean;
  labBaseUrl: string;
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

type TrafficSubTab = "history" | "intercept" | "repeater" | "rewrite" | "ws";

export function TrafficPane({
  exchanges,
  pendingIntercepts,
  rewriteRules,
  wsFrames,
  interceptEnabled,
  labBaseUrl,
  onToggleIntercept,
  onResolveIntercept,
  onUpsertRewriteRule,
  onDeleteRewriteRule,
  onRefreshTraffic,
}: Props) {
  const [subTab, setSubTab] = useState<TrafficSubTab>("history");
  const [searchQuery, setSearchQuery] = useState("");
  const [ftsIds, setFtsIds] = useState<Set<number> | null>(null);
  const [selectedId, setSelectedId] = useState<number>(exchanges[0]?.id ?? 0);
  const [notice, setNotice] = useState<string | null>(null);

  const [editBodies, setEditBodies] = useState<Record<number, string>>({});
  const [editPaths, setEditPaths] = useState<Record<number, string>>({});

  const [repMethod, setRepMethod] = useState("GET");
  const [repUrl, setRepUrl] = useState(`${labBaseUrl}/api/invoices/102`);
  const [repAuthHeader, setRepAuthHeader] = useState("Bearer demo-token-alice");
  const [repBody, setRepBody] = useState("");
  const [repBusy, setRepBusy] = useState(false);
  const [repResponse, setRepResponse] = useState<string>(
    "Send a scoped request to inspect status, headers, latency, and response body.",
  );
  const [roleDiffResult, setRoleDiffResult] = useState<RoleDiffResponseItem | null>(null);

  const [ruleName, setRuleName] = useState("Add audit header");
  const [rulePhase, setRulePhase] = useState<"request" | "response">("request");
  const [rulePathRegex, setRulePathRegex] = useState("/api/.*");
  const [ruleActionKind, setRuleActionKind] = useState<"set_header" | "replace_body_regex">(
    "set_header",
  );
  const [ruleKeyOrPattern, setRuleKeyOrPattern] = useState("X-Penta-Audit");
  const [ruleValOrRepl, setRuleValOrRepl] = useState("authorized-test");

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
    estimateSize: () => 36,
    overscan: 6,
  });

  const selected = filtered.find((e) => e.id === selectedId) ?? filtered[0];

  const handleFtsSearch = async (query: string) => {
    setSearchQuery(query);
    if (!query.trim()) {
      setFtsIds(null);
      return;
    }
    const hits = await invokeNative<Array<{ record: { id: number } }>>("search_traffic_fts", {
      query,
      limit: 200,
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
          `HTTP ${res.status_code} (${res.duration_ms}ms, exchange #${res.traffic_id})\n${hdrLines}\n\n${res.body_utf8}`,
        );
        onRefreshTraffic();
      } else {
        setRepResponse(
          `Preview replay: ${repMethod} ${repUrl}\nLaunch Penta.app to execute live DNS-pinned requests.`,
        );
      }
    } catch (err) {
      setRepResponse(`Replay blocked: ${String(err)}`);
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
        setRoleDiffResult({
          baseline_role: "user_b",
          test_role: "user_a",
          baseline_status: 200,
          test_status: 200,
          status_match: true,
          baseline_len: 89,
          test_len: 89,
          similarity_ratio: 1.0,
          potential_auth_bypass: true,
          baseline_traffic_id: 1,
          test_traffic_id: 2,
        });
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
      setNotice(
        `HAR 1.2 export ready (${exchanges.length} exchanges). Run inside Penta.app or CLI.`,
      );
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
      matcher: {
        path_regex: rulePathRegex.trim() || undefined,
      },
      actions: [action],
    });
    setNotice(`Saved rewrite rule "${ruleName.trim()}".`);
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      <div className="penta-subbar">
        <div className="penta-tabs">
          <button
            type="button"
            className={`penta-tab ${subTab === "history" ? "active" : ""}`}
            onClick={() => setSubTab("history")}
          >
            History ({filtered.length})
          </button>
          <button
            type="button"
            className={`penta-tab ${subTab === "intercept" ? "active" : ""}`}
            onClick={() => setSubTab("intercept")}
          >
            Intercept ({pendingIntercepts.length})
          </button>
          <button
            type="button"
            className={`penta-tab ${subTab === "repeater" ? "active" : ""}`}
            onClick={() => setSubTab("repeater")}
          >
            Repeater
          </button>
          <button
            type="button"
            className={`penta-tab ${subTab === "rewrite" ? "active" : ""}`}
            onClick={() => setSubTab("rewrite")}
          >
            Rewrite ({rewriteRules.length})
          </button>
          <button
            type="button"
            className={`penta-tab ${subTab === "ws" ? "active" : ""}`}
            onClick={() => setSubTab("ws")}
          >
            WebSockets ({wsFrames.length})
          </button>
        </div>

        <div className="penta-subbar-group">
          <button
            type="button"
            className={`penta-btn penta-btn-sm ${interceptEnabled ? "penta-btn-primary" : ""}`}
            onClick={() => onToggleIntercept(!interceptEnabled)}
          >
            {interceptEnabled ? "Intercept on" : "Intercept off"}
          </button>
          <button
            type="button"
            className="penta-btn penta-btn-sm"
            onClick={() => void handleExportHar()}
          >
            <Download size={12} />
            Export HAR
          </button>
        </div>
      </div>

      {notice && (
        <div className="penta-notice">
          <span>{notice}</span>
          <button
            type="button"
            className="penta-btn penta-btn-sm penta-btn-ghost"
            onClick={() => setNotice(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {subTab === "history" && (
        <div
          style={{
            flex: 1,
            minHeight: 0,
            display: "grid",
            gridTemplateRows: "260px minmax(0, 1fr)",
          }}
        >
          <div
            className="penta-pane"
            style={{ borderBottom: "var(--rule-hair) solid var(--color-rule)" }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: "var(--space-xs)",
                padding: "var(--space-xs) var(--space-md)",
                background: "var(--color-paper)",
                borderBottom: "var(--rule-hair) solid var(--color-rule)",
              }}
            >
              <Search size={14} />
              <input
                aria-label="Search traffic FTS5"
                value={searchQuery}
                onChange={(e) => void handleFtsSearch(e.target.value)}
                placeholder="Search captured traffic (URLs, headers, bodies)..."
                className="penta-input penta-mono"
                style={{ flex: 1 }}
              />
              <button
                type="button"
                className="penta-btn penta-btn-sm penta-btn-accent"
                disabled={!selected}
                onClick={() => {
                  if (!selected) {
                    return;
                  }
                  setRepMethod(selected.method);
                  setRepUrl(`http://${selected.host}${selected.path}`);
                  setSubTab("repeater");
                }}
              >
                <ArrowRight size={12} />
                Open in Repeater
              </button>
            </div>
            <div ref={parentRef} style={{ flex: 1, overflow: "auto" }}>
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
                      className={`penta-traffic-row ${active ? "selected" : ""}`}
                      style={{ height: `${row.size}px`, transform: `translateY(${row.start}px)` }}
                      onClick={() => setSelectedId(item.id)}
                    >
                      <span style={{ color: "var(--color-muted)" }}>#{item.id}</span>
                      <span style={{ color: "var(--color-accent)", fontWeight: 600 }}>
                        {item.method}
                      </span>
                      <span style={{ fontWeight: item.statusCode >= 500 ? 700 : 500 }}>
                        {item.statusCode}
                      </span>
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

          <div className="penta-split-even">
            <div className="penta-pane penta-pane-bordered">
              <div className="penta-subbar" style={{ background: "var(--color-paper)" }}>
                <span style={{ fontWeight: 600, fontSize: "var(--text-xs)" }}>Request</span>
                {selected && <span className="penta-tag">#{selected.id}</span>}
              </div>
              <pre
                className="penta-mono"
                style={{
                  flex: 1,
                  overflow: "auto",
                  padding: "var(--space-md)",
                  fontSize: "var(--text-xs)",
                  whiteSpace: "pre-wrap",
                }}
              >
                {selected?.requestRaw ?? "Select an exchange to inspect its request."}
              </pre>
            </div>
            <div className="penta-pane">
              <div className="penta-subbar" style={{ background: "var(--color-paper)" }}>
                <span style={{ fontWeight: 600, fontSize: "var(--text-xs)" }}>Response</span>
                {selected && (
                  <span className="penta-tag penta-tag-accent">HTTP {selected.statusCode}</span>
                )}
              </div>
              <pre
                className="penta-mono"
                style={{
                  flex: 1,
                  overflow: "auto",
                  padding: "var(--space-md)",
                  fontSize: "var(--text-xs)",
                  whiteSpace: "pre-wrap",
                }}
              >
                {selected?.responseRaw ?? "Select an exchange to inspect its response."}
              </pre>
            </div>
          </div>
        </div>
      )}

      {subTab === "intercept" && (
        <div className="penta-pane" style={{ flex: 1 }}>
          {pendingIntercepts.length === 0 ? (
            <div className="penta-empty">
              {interceptEnabled
                ? "Intercept is active. Matching proxied requests pause here for review."
                : "Intercept is off. Start the proxy and turn Intercept on to pause live requests."}
            </div>
          ) : (
            <div
              className="penta-pane-scroll"
              style={{ display: "flex", flexDirection: "column", gap: "var(--space-md)" }}
            >
              {pendingIntercepts.map((item) => {
                const curPath = editPaths[item.id] ?? item.path;
                const curBody = editBodies[item.id] ?? item.body_utf8;
                return (
                  <div
                    key={item.id}
                    style={{
                      borderBottom: "var(--rule-hair) solid var(--color-rule)",
                      paddingBottom: "var(--space-md)",
                      display: "flex",
                      flexDirection: "column",
                      gap: "var(--space-xs)",
                    }}
                  >
                    <div className="penta-subbar-group" style={{ justifyContent: "space-between" }}>
                      <span className="penta-mono" style={{ fontWeight: 600 }}>
                        #{item.id} ({item.phase}) {item.method} {item.host}
                      </span>
                      <div className="penta-subbar-group">
                        <button
                          type="button"
                          className="penta-btn penta-btn-sm penta-btn-primary"
                          onClick={() =>
                            onResolveIntercept(item.id, {
                              action: "modify",
                              path: curPath,
                              headers: item.headers,
                              body_utf8: curBody,
                            })
                          }
                        >
                          <Play size={12} />
                          Modify and forward
                        </button>
                        <button
                          type="button"
                          className="penta-btn penta-btn-sm"
                          onClick={() => onResolveIntercept(item.id, { action: "forward" })}
                        >
                          Forward
                        </button>
                        <button
                          type="button"
                          className="penta-btn penta-btn-sm"
                          onClick={() =>
                            onResolveIntercept(item.id, {
                              action: "drop",
                              status_code: 499,
                              reason: "Dropped by operator",
                            })
                          }
                        >
                          <XCircle size={12} />
                          Drop
                        </button>
                      </div>
                    </div>
                    <input
                      aria-label={`Intercept path ${item.id}`}
                      className="penta-input penta-mono"
                      value={curPath}
                      onChange={(e) =>
                        setEditPaths((prev) => ({ ...prev, [item.id]: e.target.value }))
                      }
                    />
                    <textarea
                      aria-label={`Intercept body ${item.id}`}
                      className="penta-textarea"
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
          )}
        </div>
      )}

      {subTab === "repeater" && (
        <div className="penta-split-even">
          <div
            className="penta-pane penta-pane-bordered"
            style={{ padding: "var(--space-md)", gap: "var(--space-sm)" }}
          >
            <div className="penta-subbar-group">
              <select
                aria-label="Replay HTTP method"
                className="penta-select penta-mono"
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
                className="penta-input penta-mono"
                style={{ flex: 1 }}
                value={repUrl}
                onChange={(e) => setRepUrl(e.target.value)}
              />
              <button
                type="button"
                className="penta-btn penta-btn-primary"
                disabled={repBusy}
                onClick={() => void handleSendRepeater()}
              >
                <Play size={12} />
                Send
              </button>
            </div>
            <input
              aria-label="Authorization header"
              className="penta-input penta-mono"
              value={repAuthHeader}
              onChange={(e) => setRepAuthHeader(e.target.value)}
              placeholder="Authorization header"
            />
            <textarea
              aria-label="Replay request body"
              className="penta-textarea"
              style={{ flex: 1 }}
              value={repBody}
              onChange={(e) => setRepBody(e.target.value)}
              placeholder="Optional request body..."
            />
            <div
              className="penta-subbar-group"
              style={{
                justifyContent: "space-between",
                paddingTop: "var(--space-sm)",
                borderTop: "var(--rule-hair) solid var(--color-rule)",
              }}
            >
              <span style={{ fontSize: "var(--text-xs)", color: "var(--color-muted)" }}>
                Compare Vault UserB against UserA for authorization bypass
              </span>
              <button
                type="button"
                className="penta-btn penta-btn-sm penta-btn-accent"
                disabled={repBusy}
                onClick={() => void handleRoleDiff()}
              >
                <GitCompare size={12} />
                Run role diff
              </button>
            </div>
          </div>

          <div className="penta-pane">
            <div className="penta-subbar" style={{ background: "var(--color-paper)" }}>
              <span style={{ fontWeight: 600, fontSize: "var(--text-xs)" }}>Response</span>
              <span className="penta-tag">DNS-pinned</span>
            </div>
            {roleDiffResult && (
              <div className="penta-notice">
                <span className="penta-mono">
                  {roleDiffResult.baseline_role} HTTP {roleDiffResult.baseline_status} vs{" "}
                  {roleDiffResult.test_role} HTTP {roleDiffResult.test_status} (similarity{" "}
                  {Math.round(roleDiffResult.similarity_ratio * 100)}%)
                </span>
                <span className="penta-tag penta-tag-accent">
                  {roleDiffResult.potential_auth_bypass ? "Potential IDOR" : "Isolated"}
                </span>
              </div>
            )}
            <pre
              className="penta-mono"
              style={{
                flex: 1,
                overflow: "auto",
                padding: "var(--space-md)",
                fontSize: "var(--text-xs)",
                whiteSpace: "pre-wrap",
              }}
            >
              {repResponse}
            </pre>
          </div>
        </div>
      )}

      {subTab === "rewrite" && (
        <div className="penta-pane" style={{ flex: 1 }}>
          <div
            style={{
              padding: "var(--space-md)",
              borderBottom: "var(--rule-hair) solid var(--color-rule)",
              background: "var(--color-paper)",
              display: "grid",
              gridTemplateColumns: "1fr 120px 1fr 160px 1fr 1fr auto",
              gap: "var(--space-xs)",
            }}
          >
            <input
              aria-label="Rewrite rule name"
              className="penta-input"
              value={ruleName}
              onChange={(e) => setRuleName(e.target.value)}
              placeholder="Rule name"
            />
            <select
              aria-label="Rewrite phase"
              className="penta-select"
              value={rulePhase}
              onChange={(e) => setRulePhase(e.target.value as "request" | "response")}
            >
              <option value="request">Request</option>
              <option value="response">Response</option>
            </select>
            <input
              aria-label="Path regex matcher"
              className="penta-input penta-mono"
              value={rulePathRegex}
              onChange={(e) => setRulePathRegex(e.target.value)}
              placeholder="/api/.*"
            />
            <select
              aria-label="Rewrite action kind"
              className="penta-select"
              value={ruleActionKind}
              onChange={(e) =>
                setRuleActionKind(e.target.value as "set_header" | "replace_body_regex")
              }
            >
              <option value="set_header">Set header</option>
              <option value="replace_body_regex">Replace body regex</option>
            </select>
            <input
              aria-label="Header name or regex pattern"
              className="penta-input penta-mono"
              value={ruleKeyOrPattern}
              onChange={(e) => setRuleKeyOrPattern(e.target.value)}
              placeholder="Name or regex"
            />
            <input
              aria-label="Header value or replacement"
              className="penta-input penta-mono"
              value={ruleValOrRepl}
              onChange={(e) => setRuleValOrRepl(e.target.value)}
              placeholder="Value"
            />
            <button type="button" className="penta-btn penta-btn-primary" onClick={handleAddRule}>
              <Plus size={12} />
              Add rule
            </button>
          </div>

          {rewriteRules.length === 0 ? (
            <div className="penta-empty">
              No rewrite rules configured. Add a rule above to transform headers or bodies in
              flight.
            </div>
          ) : (
            <div style={{ flex: 1, overflow: "auto" }}>
              <table className="penta-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Phase</th>
                    <th>Path match</th>
                    <th>Actions</th>
                    <th>Remove</th>
                  </tr>
                </thead>
                <tbody>
                  {rewriteRules.map((rule) => (
                    <tr key={rule.id}>
                      <td style={{ fontWeight: 500 }}>{rule.name}</td>
                      <td>
                        <span className="penta-tag penta-tag-accent">{rule.phase}</span>
                      </td>
                      <td className="penta-mono">{rule.matcher.path_regex ?? "any"}</td>
                      <td className="penta-mono" style={{ fontSize: "var(--text-xs)" }}>
                        {JSON.stringify(rule.actions)}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="penta-btn penta-btn-sm penta-btn-ghost"
                          aria-label={`Delete rule ${rule.name}`}
                          onClick={() => onDeleteRewriteRule(rule.id)}
                        >
                          <Trash2 size={13} />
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

      {subTab === "ws" && (
        <div className="penta-pane" style={{ flex: 1 }}>
          {wsFrames.length === 0 ? (
            <div className="penta-empty">
              No WebSocket frames captured yet. Proxied WebSocket upgrades stream RFC 6455 frames
              here.
            </div>
          ) : (
            <div style={{ flex: 1, overflow: "auto" }}>
              <table className="penta-table">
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
                      <td>
                        <span className="penta-tag penta-tag-accent">{f.direction}</span>
                      </td>
                      <td>
                        <span className="penta-tag">{f.opcode}</span>
                      </td>
                      <td className="penta-mono">{f.payload_preview}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
