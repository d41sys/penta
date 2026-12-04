import { useVirtualizer } from "@tanstack/react-virtual";
import { useMemo, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { PendingInterceptItem, ReplayResponseItem, TrafficExchangeItem } from "../lib/types";

interface Props {
  exchanges: TrafficExchangeItem[];
  pendingIntercepts: PendingInterceptItem[];
  interceptEnabled: boolean;
  onToggleIntercept: (enabled: boolean) => void;
  onResolveIntercept: (id: number, action: "forward" | "drop") => void;
  onRefreshTraffic: () => void;
}

type TrafficMode = "history" | "intercept" | "repeater";

export function TrafficPane({
  exchanges,
  pendingIntercepts,
  interceptEnabled,
  onToggleIntercept,
  onResolveIntercept,
  onRefreshTraffic,
}: Props) {
  const [subView, setSubView] = useState<TrafficMode>("history");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedId, setSelectedId] = useState<number>(exchanges[0]?.id ?? 0);

  // Request Repeater state
  const [repMethod, setRepMethod] = useState("GET");
  const [repUrl, setRepUrl] = useState("http://127.0.0.1:3000/api/invoices/102");
  const [repAuthHeader, setRepAuthHeader] = useState("Bearer demo-token-alice");
  const [repBody, setRepBody] = useState("");
  const [repResponse, setRepResponse] = useState<string>(
    "Send a scoped request to inspect response.",
  );
  const [harNotice, setHarNotice] = useState<string | null>(null);

  const filtered = useMemo(() => {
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
  }, [exchanges, searchQuery]);

  const parentRef = useRef<HTMLDivElement | null>(null);
  const virtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 34,
    overscan: 5,
  });

  const selected = filtered.find((e) => e.id === selectedId) ?? filtered[0];

  const handleSendRepeater = async () => {
    const headers: Record<string, string> = {};
    if (repAuthHeader.trim()) {
      headers.Authorization = repAuthHeader.trim();
    }
    const res = await invokeNative<ReplayResponseItem>("replay_http_request", {
      method: repMethod,
      url: repUrl,
      headers,
      bodyUtf8: repBody,
    });
    if (res) {
      setRepResponse(
        `HTTP ${res.status_code} (${res.duration_ms}ms · traffic #${res.traffic_id})\n\n${res.body_utf8}`,
      );
      onRefreshTraffic();
    } else {
      setRepResponse(
        `[Browser Preview] ${repMethod} ${repUrl}\nRun inside Tauri Desktop (` +
          "`cargo tauri dev`" +
          `) to execute live DNS-pinned replay through penta-proxy.`,
      );
    }
  };

  const handleExportHar = async () => {
    const har = await invokeNative<string>("export_traffic_har_json", { limit: 200 });
    setHarNotice(
      har
        ? `Exported HAR 1.2 (${har.length} bytes)`
        : `HAR 1.2 ready (${exchanges.length} exchanges — run via CLI \`penta export --format har\`)`,
    );
  };

  const loadSelectedIntoRepeater = () => {
    if (!selected) {
      return;
    }
    setRepMethod(selected.method);
    setRepUrl(`http://${selected.host}${selected.path}`);
    setSubView("repeater");
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem", height: "100%" }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: "0.5rem",
          padding: "0.45rem 0.75rem",
          background: "#ffffff",
          border: "1px solid var(--penta-rule)",
          borderRadius: "6px",
        }}
      >
        <div style={{ display: "flex", gap: "0.4rem" }}>
          <button
            type="button"
            className={subView === "history" ? "penta-btn penta-btn-primary" : "penta-btn"}
            onClick={() => setSubView("history")}
          >
            History ({filtered.length})
          </button>
          <button
            type="button"
            className={subView === "intercept" ? "penta-btn penta-btn-primary" : "penta-btn"}
            onClick={() => setSubView("intercept")}
          >
            Intercept ({pendingIntercepts.length})
          </button>
          <button
            type="button"
            className={subView === "repeater" ? "penta-btn penta-btn-primary" : "penta-btn"}
            onClick={() => setSubView("repeater")}
          >
            Repeater
          </button>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <button
            type="button"
            className={interceptEnabled ? "penta-btn penta-btn-primary" : "penta-btn"}
            onClick={() => onToggleIntercept(!interceptEnabled)}
          >
            {interceptEnabled ? "Intercept: ON" : "Intercept: OFF"}
          </button>
          <button type="button" className="penta-btn" onClick={() => void handleExportHar()}>
            Export HAR 1.2
          </button>
        </div>
      </div>

      {harNotice && (
        <div
          style={{
            padding: "0.35rem 0.65rem",
            background: "var(--penta-accent-tint)",
            border: "1px solid var(--penta-rule)",
            borderRadius: "5px",
            fontSize: "11.5px",
            color: "var(--penta-accent)",
          }}
        >
          {harNotice}
        </div>
      )}

      {subView === "history" && (
        <div
          style={{
            display: "grid",
            gridTemplateRows: "220px 1fr",
            gap: "0.75rem",
            flex: 1,
            minHeight: 0,
          }}
        >
          <div
            style={{
              background: "#ffffff",
              border: "1px solid var(--penta-rule)",
              borderRadius: "6px",
              display: "flex",
              flexDirection: "column",
              overflow: "hidden",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                gap: "0.5rem",
                padding: "0.4rem 0.75rem",
                background: "var(--penta-paper-2)",
                borderBottom: "1px solid var(--penta-rule)",
              }}
            >
              <input
                aria-label="Search traffic FTS5"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="FTS5 filter: path, header, token, status..."
                style={{
                  flex: 1,
                  padding: "0.25rem 0.5rem",
                  borderRadius: "4px",
                  border: "1px solid var(--penta-rule-solid)",
                  background: "#ffffff",
                  fontFamily: "var(--penta-mono)",
                  fontSize: "11px",
                }}
              />
              <button
                type="button"
                className="penta-btn penta-btn-accent-ghost"
                onClick={loadSelectedIntoRepeater}
              >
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
                      onClick={() => setSelectedId(item.id)}
                      style={{
                        position: "absolute",
                        top: 0,
                        left: 0,
                        width: "100%",
                        height: `${row.size}px`,
                        transform: `translateY(${row.start}px)`,
                        display: "grid",
                        gridTemplateColumns: "48px 56px 56px 1fr",
                        alignItems: "center",
                        textAlign: "left",
                        padding: "0 0.75rem",
                        border: "none",
                        borderBottom: "1px solid var(--penta-rule)",
                        background: active ? "var(--penta-accent-tint)" : "#ffffff",
                        fontFamily: "var(--penta-mono)",
                        fontSize: "11px",
                        cursor: "pointer",
                      }}
                    >
                      <span style={{ color: "var(--penta-soft)" }}>#{item.id}</span>
                      <span style={{ color: "var(--penta-accent)", fontWeight: 600 }}>
                        {item.method}
                      </span>
                      <span>{item.statusCode}</span>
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
              gap: "0.75rem",
              minHeight: 0,
            }}
          >
            <div
              style={{
                background: "#ffffff",
                border: "1px solid var(--penta-rule)",
                borderRadius: "6px",
                padding: "0.75rem",
                overflow: "auto",
              }}
            >
              <div className="penta-pill" style={{ marginBottom: "0.5rem" }}>
                Raw Request
              </div>
              <pre
                style={{
                  fontFamily: "var(--penta-mono)",
                  fontSize: "11px",
                  whiteSpace: "pre-wrap",
                }}
              >
                {selected?.requestRaw ?? "No exchange selected"}
              </pre>
            </div>
            <div
              style={{
                background: "#ffffff",
                border: "1px solid var(--penta-rule)",
                borderRadius: "6px",
                padding: "0.75rem",
                overflow: "auto",
              }}
            >
              <div className="penta-pill penta-pill-accent" style={{ marginBottom: "0.5rem" }}>
                Raw Response
              </div>
              <pre
                style={{
                  fontFamily: "var(--penta-mono)",
                  fontSize: "11px",
                  whiteSpace: "pre-wrap",
                }}
              >
                {selected?.responseRaw ?? "No exchange selected"}
              </pre>
            </div>
          </div>
        </div>
      )}

      {subView === "intercept" && (
        <div
          style={{
            flex: 1,
            background: "#ffffff",
            border: "1px solid var(--penta-rule)",
            borderRadius: "6px",
            padding: "0.85rem",
            overflow: "auto",
            display: "flex",
            flexDirection: "column",
            gap: "0.65rem",
          }}
        >
          <div style={{ fontSize: "12px", color: "var(--penta-muted)" }}>
            {interceptEnabled
              ? "Live breakpoint queue is active. Matching proxy exchanges pause here for review."
              : "Intercept is paused. Toggle 'Intercept: ON' after starting the MITM proxy to hold live requests."}
          </div>
          {pendingIntercepts.length === 0 ? (
            <div style={{ fontSize: "12px", color: "var(--penta-soft)" }}>
              No requests currently held in the breakpoint queue.
            </div>
          ) : (
            pendingIntercepts.map((item) => (
              <div
                key={item.id}
                style={{
                  border: "1px solid var(--penta-rule)",
                  borderRadius: "6px",
                  padding: "0.7rem",
                  display: "flex",
                  flexDirection: "column",
                  gap: "0.45rem",
                }}
              >
                <div
                  style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}
                >
                  <strong style={{ fontFamily: "var(--penta-mono)", fontSize: "12px" }}>
                    #{item.id} [{item.phase.toUpperCase()}] {item.method} {item.host}
                    {item.path}
                  </strong>
                  <div style={{ display: "flex", gap: "0.4rem" }}>
                    <button
                      type="button"
                      className="penta-btn penta-btn-primary"
                      onClick={() => onResolveIntercept(item.id, "forward")}
                    >
                      Forward
                    </button>
                    <button
                      type="button"
                      className="penta-btn"
                      onClick={() => onResolveIntercept(item.id, "drop")}
                    >
                      Drop
                    </button>
                  </div>
                </div>
                <pre
                  style={{
                    fontFamily: "var(--penta-mono)",
                    fontSize: "11px",
                    background: "var(--penta-paper-2)",
                    padding: "0.5rem",
                    borderRadius: "4px",
                    whiteSpace: "pre-wrap",
                  }}
                >
                  {JSON.stringify(item.headers, null, 2)}
                  {item.body_utf8 ? `\n\n${item.body_utf8}` : ""}
                </pre>
              </div>
            ))
          )}
        </div>
      )}

      {subView === "repeater" && (
        <div
          style={{
            flex: 1,
            minHeight: 0,
            display: "grid",
            gridTemplateColumns: "1fr 1fr",
            gap: "0.75rem",
          }}
        >
          <div
            style={{
              background: "#ffffff",
              border: "1px solid var(--penta-rule)",
              borderRadius: "6px",
              padding: "0.75rem",
              display: "flex",
              flexDirection: "column",
              gap: "0.5rem",
            }}
          >
            <div style={{ display: "flex", gap: "0.4rem" }}>
              <select
                aria-label="Replay HTTP method"
                value={repMethod}
                onChange={(e) => setRepMethod(e.target.value)}
                style={{
                  padding: "0.3rem 0.45rem",
                  borderRadius: "4px",
                  border: "1px solid var(--penta-rule-solid)",
                  fontFamily: "var(--penta-mono)",
                  fontSize: "11.5px",
                }}
              >
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="DELETE">DELETE</option>
              </select>
              <input
                aria-label="Replay target URL"
                value={repUrl}
                onChange={(e) => setRepUrl(e.target.value)}
                style={{
                  flex: 1,
                  padding: "0.3rem 0.5rem",
                  borderRadius: "4px",
                  border: "1px solid var(--penta-rule-solid)",
                  fontFamily: "var(--penta-mono)",
                  fontSize: "11.5px",
                }}
              />
              <button
                type="button"
                className="penta-btn penta-btn-primary"
                onClick={() => void handleSendRepeater()}
              >
                Send
              </button>
            </div>
            <input
              aria-label="Authorization header"
              value={repAuthHeader}
              onChange={(e) => setRepAuthHeader(e.target.value)}
              placeholder="Authorization header (e.g. Bearer ...)"
              style={{
                padding: "0.3rem 0.5rem",
                borderRadius: "4px",
                border: "1px solid var(--penta-rule-solid)",
                fontFamily: "var(--penta-mono)",
                fontSize: "11px",
              }}
            />
            <textarea
              aria-label="Replay request body"
              value={repBody}
              onChange={(e) => setRepBody(e.target.value)}
              placeholder="Optional JSON / form request body..."
              style={{
                flex: 1,
                padding: "0.5rem",
                borderRadius: "4px",
                border: "1px solid var(--penta-rule-solid)",
                fontFamily: "var(--penta-mono)",
                fontSize: "11px",
                resize: "none",
              }}
            />
          </div>
          <div
            style={{
              background: "#ffffff",
              border: "1px solid var(--penta-rule)",
              borderRadius: "6px",
              padding: "0.75rem",
              overflow: "auto",
            }}
          >
            <div className="penta-pill penta-pill-accent" style={{ marginBottom: "0.5rem" }}>
              Repeater Response (DNS-Pinned & Scoped)
            </div>
            <pre
              style={{ fontFamily: "var(--penta-mono)", fontSize: "11px", whiteSpace: "pre-wrap" }}
            >
              {repResponse}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
