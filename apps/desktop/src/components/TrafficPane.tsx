import { useVirtualizer } from "@tanstack/react-virtual";
import {
  Activity,
  ArrowRight,
  Download,
  GitCompare,
  PauseCircle,
  Play,
  Plus,
  Radio,
  Repeat,
  Search,
  SlidersHorizontal,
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

  // Intercept inline edits keyed by intercept ID
  const [editBodies, setEditBodies] = useState<Record<number, string>>({});
  const [editPaths, setEditPaths] = useState<Record<number, string>>({});

  // Repeater + Role Diff state
  const [repMethod, setRepMethod] = useState("GET");
  const [repUrl, setRepUrl] = useState(`${labBaseUrl}/api/invoices/102`);
  const [repAuthHeader, setRepAuthHeader] = useState("Bearer demo-token-alice");
  const [repBody, setRepBody] = useState("");
  const [repBusy, setRepBusy] = useState(false);
  const [repResponse, setRepResponse] = useState<string>(
    "Send a scoped request to inspect status, headers, latency, and response body.",
  );
  const [roleDiffResult, setRoleDiffResult] = useState<RoleDiffResponseItem | null>(null);

  // Rewrite Rule builder state
  const [ruleName, setRuleName] = useState("Inject X-Audit-Trace Header");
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
    estimateSize: () => 33,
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
          `HTTP ${res.status_code} · ${res.duration_ms}ms · traffic #${res.traffic_id}\n${hdrLines}\n\n${res.body_utf8}`,
        );
        onRefreshTraffic();
      } else {
        setRepResponse(
          `[Preview Replay] ${repMethod} ${repUrl}\nHTTP 200 · 4ms (simulated)\n\nLaunch native desktop via \`npm run tauri:dev\` to send live DNS-pinned requests.`,
        );
      }
    } catch (err) {
      setRepResponse(`Replay blocked/failed: ${String(err)}`);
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
      setNotice(`Exported HAR 1.2 (${har.length} bytes) and copied to clipboard.`);
    } else {
      setNotice(
        `HAR 1.2 ready (${exchanges.length} exchanges). Use CLI \`penta export --format har\` or Tauri desktop.`,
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
    setNotice(`Saved compiled rewrite rule "${ruleName.trim()}".`);
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      <div className="penta-pane-header" style={{ flexWrap: "nowrap", overflowX: "auto" }}>
        <div className="penta-tabs" style={{ flexWrap: "nowrap", flexShrink: 0 }}>
          <button
            type="button"
            className={`penta-tab ${subTab === "history" ? "active" : ""}`}
            onClick={() => setSubTab("history")}
          >
            <Activity size={12} />
            History ({filtered.length})
          </button>
          <button
            type="button"
            className={`penta-tab ${subTab === "intercept" ? "active" : ""}`}
            onClick={() => setSubTab("intercept")}
          >
            <PauseCircle size={12} />
            Intercept ({pendingIntercepts.length})
          </button>
          <button
            type="button"
            className={`penta-tab ${subTab === "repeater" ? "active" : ""}`}
            onClick={() => setSubTab("repeater")}
          >
            <Repeat size={12} />
            Repeater
          </button>
          <button
            type="button"
            className={`penta-tab ${subTab === "rewrite" ? "active" : ""}`}
            onClick={() => setSubTab("rewrite")}
          >
            <SlidersHorizontal size={12} />
            Rewrite ({rewriteRules.length})
          </button>
          <button
            type="button"
            className={`penta-tab ${subTab === "ws" ? "active" : ""}`}
            onClick={() => setSubTab("ws")}
          >
            <Radio size={12} />
            WS ({wsFrames.length})
          </button>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "0.35rem", flexShrink: 0 }}>
          <button
            type="button"
            className={`penta-btn penta-btn-sm ${interceptEnabled ? "penta-btn-primary" : ""}`}
            onClick={() => onToggleIntercept(!interceptEnabled)}
          >
            {interceptEnabled ? "Intercept: ON" : "Intercept: OFF"}
          </button>
          <button
            type="button"
            className="penta-btn penta-btn-sm"
            onClick={() => void handleExportHar()}
          >
            <Download size={12} />
            HAR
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
            gridTemplateRows: "235px minmax(0, 1fr)",
          }}
        >
          <div
            style={{
              display: "flex",
              flexDirection: "column",
              background: "var(--penta-surface)",
              borderBottom: "1px solid var(--penta-rule)",
              minHeight: 0,
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: "0.5rem",
                padding: "0.4rem 0.75rem",
                background: "var(--penta-paper)",
                borderBottom: "1px solid var(--penta-rule)",
              }}
            >
              <Search size={13} color="var(--penta-soft)" />
              <input
                aria-label="Search traffic FTS5"
                value={searchQuery}
                onChange={(e) => void handleFtsSearch(e.target.value)}
                placeholder="SQLite FTS5 full-text search across URLs, headers, and bodies..."
                className="penta-input penta-mono"
                style={{ flex: 1, height: "25px", fontSize: "11.5px" }}
              />
              <button
                type="button"
                className="penta-btn penta-btn-sm penta-btn-accent-ghost"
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
                Send to Repeater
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
                      <span style={{ color: "var(--penta-soft)" }}>#{item.id}</span>
                      <span style={{ color: "var(--penta-accent)", fontWeight: 600 }}>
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

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "1fr 1fr",
              minHeight: 0,
              background: "var(--penta-surface)",
            }}
          >
            <div
              style={{
                borderRight: "1px solid var(--penta-rule)",
                display: "flex",
                flexDirection: "column",
                minHeight: 0,
              }}
            >
              <div className="penta-pane-header" style={{ background: "var(--penta-paper)" }}>
                <span className="penta-section-heading">Raw Request</span>
                {selected && <span className="penta-pill">#{selected.id}</span>}
              </div>
              <pre
                className="penta-mono"
                style={{
                  flex: 1,
                  overflow: "auto",
                  padding: "0.75rem",
                  fontSize: "11.5px",
                  whiteSpace: "pre-wrap",
                }}
              >
                {selected?.requestRaw ?? "No traffic exchange selected."}
              </pre>
            </div>
            <div style={{ display: "flex", flexDirection: "column", minHeight: 0 }}>
              <div className="penta-pane-header" style={{ background: "var(--penta-paper)" }}>
                <span className="penta-section-heading">Raw Response</span>
                {selected && (
                  <span className="penta-pill penta-pill-accent">HTTP {selected.statusCode}</span>
                )}
              </div>
              <pre
                className="penta-mono"
                style={{
                  flex: 1,
                  overflow: "auto",
                  padding: "0.75rem",
                  fontSize: "11.5px",
                  whiteSpace: "pre-wrap",
                }}
              >
                {selected?.responseRaw ?? "No traffic exchange selected."}
              </pre>
            </div>
          </div>
        </div>
      )}

      {subTab === "intercept" && (
        <div
          style={{
            flex: 1,
            overflow: "auto",
            padding: "0.85rem 1rem",
            display: "flex",
            flexDirection: "column",
            gap: "0.75rem",
          }}
        >
          <div style={{ fontSize: "12px", color: "var(--penta-muted)" }}>
            {interceptEnabled
              ? "Intercept breakpoint queue is live. Edit path/body inline and release or drop held requests."
              : "Intercept is currently off. Start the MITM proxy and click 'Intercept: ON' to pause matching live HTTP/HTTPS traffic."}
          </div>
          {pendingIntercepts.length === 0 ? (
            <div
              style={{
                padding: "1.5rem",
                background: "var(--penta-surface)",
                border: "1px dashed var(--penta-rule-solid)",
                borderRadius: "6px",
                textAlign: "center",
                color: "var(--penta-soft)",
                fontSize: "12px",
              }}
            >
              No requests currently paused in the breakpoint queue.
            </div>
          ) : (
            pendingIntercepts.map((item) => {
              const curPath = editPaths[item.id] ?? item.path;
              const curBody = editBodies[item.id] ?? item.body_utf8;
              return (
                <div
                  key={item.id}
                  style={{
                    background: "var(--penta-surface)",
                    border: "1px solid var(--penta-accent-border)",
                    borderRadius: "6px",
                    padding: "0.8rem",
                    display: "flex",
                    flexDirection: "column",
                    gap: "0.55rem",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: "0.5rem",
                    }}
                  >
                    <span className="penta-mono" style={{ fontSize: "12px", fontWeight: 600 }}>
                      #{item.id} [{item.phase.toUpperCase()}] {item.method} {item.host}
                    </span>
                    <div style={{ display: "flex", gap: "0.35rem" }}>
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
                        <Play size={11} />
                        Modify & Forward
                      </button>
                      <button
                        type="button"
                        className="penta-btn penta-btn-sm"
                        onClick={() => onResolveIntercept(item.id, { action: "forward" })}
                      >
                        Forward Original
                      </button>
                      <button
                        type="button"
                        className="penta-btn penta-btn-sm"
                        onClick={() =>
                          onResolveIntercept(item.id, {
                            action: "drop",
                            status_code: 499,
                            reason: "Dropped by Penta operator",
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
            })
          )}
        </div>
      )}

      {subTab === "repeater" && (
        <div
          style={{
            flex: 1,
            minHeight: 0,
            display: "grid",
            gridTemplateColumns: "1fr 1fr",
            background: "var(--penta-surface)",
          }}
        >
          <div
            style={{
              borderRight: "1px solid var(--penta-rule)",
              padding: "0.85rem",
              display: "flex",
              flexDirection: "column",
              gap: "0.55rem",
              minHeight: 0,
            }}
          >
            <div style={{ display: "flex", gap: "0.4rem" }}>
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
              placeholder="Authorization header (e.g. Bearer demo-token-alice)"
            />
            <textarea
              aria-label="Replay request body"
              className="penta-textarea"
              style={{ flex: 1 }}
              value={repBody}
              onChange={(e) => setRepBody(e.target.value)}
              placeholder="Optional JSON / form payload..."
            />
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                paddingTop: "0.45rem",
                borderTop: "1px solid var(--penta-rule)",
              }}
            >
              <span style={{ fontSize: "11.5px", color: "var(--penta-muted)" }}>
                Cross-Role BOLA / IDOR Check (Vault UserB vs UserA)
              </span>
              <button
                type="button"
                className="penta-btn penta-btn-sm penta-btn-accent-ghost"
                disabled={repBusy}
                onClick={() => void handleRoleDiff()}
              >
                <GitCompare size={12} />
                Run Role Diff
              </button>
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", minHeight: 0 }}>
            <div className="penta-pane-header" style={{ background: "var(--penta-paper)" }}>
              <span className="penta-section-heading">Scoped DNS-Pinned Response</span>
              <span className="penta-pill">Recorded to SQLite + FTS5</span>
            </div>
            {roleDiffResult && (
              <div
                style={{
                  padding: "0.65rem 0.85rem",
                  background: "var(--penta-accent-tint)",
                  borderBottom: "1px solid var(--penta-accent-border)",
                  fontSize: "11.5px",
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                }}
              >
                <span className="penta-mono">
                  {roleDiffResult.baseline_role} (HTTP {roleDiffResult.baseline_status},{" "}
                  {roleDiffResult.baseline_len}B) vs {roleDiffResult.test_role} (HTTP{" "}
                  {roleDiffResult.test_status}, {roleDiffResult.test_len}B) · Similarity{" "}
                  {Math.round(roleDiffResult.similarity_ratio * 100)}%
                </span>
                <span className="penta-pill penta-pill-accent">
                  {roleDiffResult.potential_auth_bypass ? "Potential IDOR" : "Isolated"}
                </span>
              </div>
            )}
            <pre
              className="penta-mono"
              style={{
                flex: 1,
                overflow: "auto",
                padding: "0.85rem",
                fontSize: "11.5px",
                whiteSpace: "pre-wrap",
              }}
            >
              {repResponse}
            </pre>
          </div>
        </div>
      )}

      {subTab === "rewrite" && (
        <div
          style={{
            flex: 1,
            overflow: "auto",
            padding: "0.85rem 1rem",
            display: "flex",
            flexDirection: "column",
            gap: "0.85rem",
          }}
        >
          <div
            style={{
              background: "var(--penta-surface)",
              border: "1px solid var(--penta-rule)",
              borderRadius: "6px",
              padding: "0.85rem",
              display: "grid",
              gridTemplateColumns: "1fr 120px 1fr",
              gap: "0.55rem",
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
              placeholder="Path regex (e.g. /api/.*)"
            />
            <select
              aria-label="Rewrite action kind"
              className="penta-select"
              value={ruleActionKind}
              onChange={(e) =>
                setRuleActionKind(e.target.value as "set_header" | "replace_body_regex")
              }
            >
              <option value="set_header">Set Header</option>
              <option value="replace_body_regex">Replace Body Regex</option>
            </select>
            <input
              aria-label="Header name or regex pattern"
              className="penta-input penta-mono"
              value={ruleKeyOrPattern}
              onChange={(e) => setRuleKeyOrPattern(e.target.value)}
              placeholder={ruleActionKind === "set_header" ? "Header Name" : "Regex Pattern"}
            />
            <div style={{ display: "flex", gap: "0.4rem" }}>
              <input
                aria-label="Header value or replacement"
                className="penta-input penta-mono"
                style={{ flex: 1 }}
                value={ruleValOrRepl}
                onChange={(e) => setRuleValOrRepl(e.target.value)}
                placeholder="Value / Replacement"
              />
              <button type="button" className="penta-btn penta-btn-primary" onClick={handleAddRule}>
                <Plus size={12} />
                Add Rule
              </button>
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "0.45rem" }}>
            {rewriteRules.length === 0 ? (
              <div style={{ fontSize: "12px", color: "var(--penta-soft)" }}>
                No active rewrite rules yet. Add a compiled match/rewrite rule above to transform
                proxied headers or bodies in real time.
              </div>
            ) : (
              rewriteRules.map((rule) => (
                <div
                  key={rule.id}
                  style={{
                    background: "var(--penta-surface)",
                    border: "1px solid var(--penta-rule)",
                    borderRadius: "6px",
                    padding: "0.65rem 0.85rem",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: "0.5rem",
                  }}
                >
                  <div>
                    <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
                      <strong style={{ fontSize: "12.5px" }}>{rule.name}</strong>
                      <span className="penta-pill penta-pill-accent">{rule.phase}</span>
                      {rule.matcher.path_regex && (
                        <span className="penta-pill">{rule.matcher.path_regex}</span>
                      )}
                    </div>
                    <div
                      className="penta-mono"
                      style={{ fontSize: "11px", color: "var(--penta-muted)", marginTop: "0.2rem" }}
                    >
                      {JSON.stringify(rule.actions)}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="penta-btn penta-btn-sm penta-btn-ghost"
                    onClick={() => onDeleteRewriteRule(rule.id)}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {subTab === "ws" && (
        <div style={{ flex: 1, overflow: "auto", padding: "0.85rem 1rem" }}>
          {wsFrames.length === 0 ? (
            <div
              style={{
                padding: "1.5rem",
                background: "var(--penta-surface)",
                border: "1px dashed var(--penta-rule-solid)",
                borderRadius: "6px",
                textAlign: "center",
                color: "var(--penta-soft)",
                fontSize: "12px",
              }}
            >
              No WebSocket frames captured yet. Proxied <code>Upgrade: websocket</code> connections
              automatically stream decoded RFC 6455 frames here.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "0.4rem" }}>
              {wsFrames.map((f) => (
                <div
                  key={f.id}
                  style={{
                    background: "var(--penta-surface)",
                    border: "1px solid var(--penta-rule)",
                    borderRadius: "5px",
                    padding: "0.5rem 0.7rem",
                    display: "flex",
                    alignItems: "center",
                    gap: "0.6rem",
                  }}
                >
                  <span className="penta-pill penta-pill-accent">{f.direction}</span>
                  <span className="penta-pill">{f.opcode}</span>
                  <code className="penta-mono" style={{ fontSize: "11.5px" }}>
                    {f.payload_preview}
                  </code>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
