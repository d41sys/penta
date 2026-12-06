import {
  addEdge,
  Background,
  type Connection,
  Controls,
  type Edge,
  type Node,
  Position,
  ReactFlow,
  useEdgesState,
  useNodesState,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useCallback, useEffect, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import type {
  AssetEnrichmentItem,
  GraphEdgeData,
  GraphNodeData,
  HypothesisItem,
  SearchableAssetItem,
  SiteMapHostItem,
} from "../lib/types";
import { CodeViewer } from "./CodeViewer";
import {
  AddIcon,
  MagnifierIcon,
  Radar2Icon,
  RefreshIcon,
  TrashBinMinimalisticIcon,
} from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

interface Props {
  assetNodes: GraphNodeData[];
  assetEdges: GraphEdgeData[];
  explorationNodes: GraphNodeData[];
  explorationEdges: GraphEdgeData[];
  onRefreshGraphs: () => void;
  onOpenInRepeater?: (method: string, url: string) => void;
}

/**
 * Build a normalized endpoint URL from a site-map host and path:
 * - Preserves an existing `http://` or `https://` scheme (lowercased), defaulting to `http://`.
 * - Trims trailing slashes on the host and ensures a single leading `/` on the path.
 */
export function buildSiteMapEndpointUrl(host: string, path: string): string {
  const trimmedHost = host.trim().replace(/\/+$/, "");
  const schemeMatch = /^(https?):\/\/(.*)$/i.exec(trimmedHost);
  const normalizedHost = schemeMatch
    ? `${(schemeMatch[1] ?? "http").toLowerCase()}://${schemeMatch[2] ?? ""}`
    : `http://${trimmedHost}`;
  const trimmedPath = path.trim();
  const normalizedPath = `/${trimmedPath.replace(/^\/+/, "")}`;
  return `${normalizedHost}${normalizedPath}`;
}

function buildNodeStyle(highlighted: boolean) {
  return {
    background: highlighted ? "var(--accent-tint)" : "var(--bg-surface)",
    border: highlighted ? "1.5px solid var(--accent)" : "1px solid var(--border-strong)",
    borderRadius: "var(--radius-sm)",
    color: "var(--ink-primary)",
    fontSize: "var(--text-xs)",
    fontFamily: "var(--font-mono)",
    fontWeight: highlighted ? 600 : 500,
    padding: "var(--space-xs) var(--space-sm)",
    width: 224,
  };
}

function toFlowNodes(
  items: GraphNodeData[],
  selectedId: string | null,
  prevPositions: Map<string, { x: number; y: number }>,
): Node[] {
  return items.map((item, idx) => {
    const upperKind = item.kind.toUpperCase();
    const isRoot = idx === 0 || upperKind === "ORIGIN" || upperKind === "GOAL";
    const col = isRoot ? 0 : upperKind === "FINDING" ? 2 : 1;
    const row = isRoot ? 1 : idx - 1;
    const highlighted = item.id === selectedId || Boolean(item.focal);
    const saved = prevPositions.get(item.id);
    return {
      id: item.id,
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
      position: saved ?? { x: 48 + col * 300, y: 64 + row * 88 },
      data: { label: `${item.kind.toLowerCase()}: ${item.label}` },
      style: buildNodeStyle(highlighted),
    };
  });
}

function toFlowEdges(items: GraphEdgeData[]): Edge[] {
  return items.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.label.toLowerCase(),
    style: { stroke: "var(--ink-muted)", strokeWidth: 1.25 },
    labelStyle: { fill: "var(--ink-secondary)", fontSize: 11, fontWeight: 500 },
    labelBgStyle: { fill: "var(--bg-surface)", fillOpacity: 0.92 },
  }));
}

export function DualGraphPane({
  assetNodes,
  assetEdges,
  explorationNodes,
  explorationEdges,
  onRefreshGraphs,
  onOpenInRepeater,
}: Props) {
  const [graphView, setGraphView] = useState<
    "asset" | "sitemap" | "exploration" | "hypotheses" | "import"
  >("asset");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [customNodes, setCustomNodes] = useState<Record<"asset" | "exploration", GraphNodeData[]>>({
    asset: [],
    exploration: [],
  });
  const [customEdges, setCustomEdges] = useState<Record<"asset" | "exploration", Edge[]>>({
    asset: [],
    exploration: [],
  });
  const nextCustomIdRef = useRef(1);

  const [enrichTarget, setEnrichTarget] = useState("http://127.0.0.1:3000");
  const [enrichBusy, setEnrichBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const [hypotheses, setHypotheses] = useState<HypothesisItem[]>([]);
  const [newHypothesis, setNewHypothesis] = useState("");
  const [newDirection, setNewDirection] = useState("");
  const [transitionNote, setTransitionNote] = useState("");

  const [siteMap, setSiteMap] = useState<SiteMapHostItem[]>([]);
  const [dslQuery, setDslQuery] = useState("");
  const [dslResults, setDslResults] = useState<SearchableAssetItem[] | null>(null);
  const [importKind, setImportKind] = useState<
    "api_schema" | "nmap_xml" | "nuclei_jsonl" | "httpx_json" | "ffuf_json"
  >("api_schema");
  const [importBaseUrl, setImportBaseUrl] = useState("http://127.0.0.1:3000");
  const [importPayload, setImportPayload] = useState(
    JSON.stringify(
      {
        openapi: "3.0.0",
        servers: [{ url: "http://127.0.0.1:3000" }],
        paths: { "/api/invoices/{id}": { get: { summary: "Fetch invoice" } } },
      },
      null,
      2,
    ),
  );

  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  const canvasView: "asset" | "exploration" = graphView === "exploration" ? "exploration" : "asset";
  const serverItems = canvasView === "asset" ? assetNodes : explorationNodes;
  const serverEdges = canvasView === "asset" ? assetEdges : explorationEdges;
  const userNodes = customNodes[canvasView];
  const userEdges = customEdges[canvasView];

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const loaded = await invokeNative<HypothesisItem[]>("list_hypotheses_cmd");
        if (!cancelled && loaded) {
          setHypotheses(loaded);
        }
      } catch {
        // Keep empty local state when running outside Tauri
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (graphView !== "sitemap") {
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const res = await invokeNative<SiteMapHostItem[]>("get_site_map_cmd");
        if (!cancelled && res) {
          setSiteMap(res);
        }
      } catch (err) {
        if (!cancelled) {
          setNotice(`Failed to load site map: ${String(err)}`);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [graphView]);

  useEffect(() => {
    const combined = [...serverItems, ...userNodes];
    setNodes((prev) => {
      const prevPos = new Map(prev.map((n) => [n.id, n.position]));
      return toFlowNodes(combined, selectedNodeId, prevPos);
    });
  }, [serverItems, userNodes, selectedNodeId, setNodes]);

  useEffect(() => {
    const base = toFlowEdges(serverEdges);
    setEdges([...base, ...userEdges]);
  }, [serverEdges, userEdges, setEdges]);

  const handleConnect = useCallback(
    (connection: Connection) => {
      const edge: Edge = {
        ...connection,
        id: `custom-edge-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        style: { stroke: "var(--accent)", strokeWidth: 1.5 },
      };
      setEdges((eds) => addEdge(edge, eds));
      setCustomEdges((prev) => ({
        ...prev,
        [canvasView]: [...prev[canvasView], edge],
      }));
    },
    [canvasView, setEdges],
  );

  const handleAddNode = useCallback(() => {
    const n = nextCustomIdRef.current++;
    const kind = canvasView === "asset" ? "ENDPOINT" : "HYPOTHESIS";
    const id = `wb-${canvasView}-${n}`;
    const newNode: GraphNodeData = {
      id,
      kind,
      label: canvasView === "asset" ? `/api/target-${n}` : `Step ${n}: test auth boundary`,
      focal: false,
    };
    setCustomNodes((prev) => ({
      ...prev,
      [canvasView]: [...prev[canvasView], newNode],
    }));
    setSelectedNodeId(id);
  }, [canvasView]);

  const handleDeleteSelected = useCallback(() => {
    if (!selectedNodeId?.startsWith("wb-")) {
      return;
    }
    setCustomNodes((prev) => ({
      ...prev,
      [canvasView]: prev[canvasView].filter((n) => n.id !== selectedNodeId),
    }));
    setCustomEdges((prev) => ({
      ...prev,
      [canvasView]: prev[canvasView].filter(
        (e) => e.source !== selectedNodeId && e.target !== selectedNodeId,
      ),
    }));
    setSelectedNodeId(null);
  }, [canvasView, selectedNodeId]);

  const handleEnrichAsset = useCallback(async () => {
    const target = enrichTarget.trim();
    if (!target) {
      return;
    }
    setEnrichBusy(true);
    setNotice(null);
    try {
      const result = await invokeNative<AssetEnrichmentItem>("enrich_asset_host_cmd", { target });
      if (result) {
        const missing =
          result.missing_security_headers.length > 0
            ? ` Missing headers: ${result.missing_security_headers.join(", ")}.`
            : "";
        setNotice(
          `Enriched ${result.host} (${result.resolved_ips.join(", ") || "no DNS IPs"}), HTTP ${result.status_code ?? "n/a"}, +${result.nodes_added} nodes.${missing}`,
        );
        onRefreshGraphs();
      } else {
        setNotice(`Preview mode: queued passive DNS & header enrichment for ${target}.`);
      }
    } catch (err) {
      setNotice(`Enrichment blocked or failed: ${String(err)}`);
    } finally {
      setEnrichBusy(false);
    }
  }, [enrichTarget, onRefreshGraphs]);

  const handleAddHypothesis = useCallback(async () => {
    const hyp = newHypothesis.trim();
    if (!hyp) {
      return;
    }
    const dir = newDirection.trim() || "Authorization & state checks";
    const id = `hyp-${Date.now()}`;
    const draft: HypothesisItem = {
      id,
      hypothesis: hyp,
      direction: dir,
      status: "open",
      close_reason: "",
      new_evidence: "",
      reopen_reason: "",
      updated_at_ms: Date.now(),
    };
    try {
      const saved = await invokeNative<HypothesisItem>("upsert_hypothesis_cmd", {
        payload: {
          id: draft.id,
          hypothesis: draft.hypothesis,
          direction: draft.direction,
          status: draft.status,
          closeReason: draft.close_reason,
          newEvidence: draft.new_evidence,
          reopenReason: draft.reopen_reason,
        },
      });
      setHypotheses((prev) => [saved ?? draft, ...prev]);
      setNewHypothesis("");
      setNewDirection("");
      setNotice(null);
    } catch (err) {
      setNotice(`Failed to save hypothesis: ${String(err)}`);
    }
  }, [newDirection, newHypothesis]);

  const handleToggleHypothesis = useCallback(
    async (item: HypothesisItem) => {
      const closing = item.status === "open";
      const note = transitionNote.trim();
      const next: HypothesisItem = closing
        ? {
            ...item,
            status: "closed",
            close_reason: note || "Verified via authorized check",
            updated_at_ms: Date.now(),
          }
        : {
            ...item,
            status: "open",
            new_evidence: note || "New response signal observed",
            reopen_reason: note || "Reopened for follow-up validation",
            updated_at_ms: Date.now(),
          };
      try {
        const saved = await invokeNative<HypothesisItem>("upsert_hypothesis_cmd", {
          payload: {
            id: next.id,
            hypothesis: next.hypothesis,
            direction: next.direction,
            status: next.status,
            closeReason: next.close_reason,
            newEvidence: next.new_evidence,
            reopenReason: next.reopen_reason,
          },
        });
        setHypotheses((prev) => prev.map((h) => (h.id === item.id ? (saved ?? next) : h)));
        setTransitionNote("");
        setNotice(null);
      } catch (err) {
        setNotice(`Failed to update hypothesis: ${String(err)}`);
      }
    },
    [transitionNote],
  );

  const allItems = [...serverItems, ...userNodes];
  const selectedNode = allItems.find((n) => n.id === selectedNodeId) ?? null;
  const assetTotal = assetNodes.length + customNodes.asset.length;
  const explorationTotal = explorationNodes.length + customNodes.exploration.length;

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={graphView}>
          <button
            type="button"
            className={`wb-seg-btn ${graphView === "asset" ? "active" : ""}`}
            onClick={() => {
              setGraphView("asset");
              setSelectedNodeId(null);
            }}
          >
            Asset graph ({assetTotal})
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${graphView === "sitemap" ? "active" : ""}`}
            onClick={() => {
              setGraphView("sitemap");
              setSelectedNodeId(null);
            }}
          >
            Site Map ({siteMap.length})
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${graphView === "exploration" ? "active" : ""}`}
            onClick={() => {
              setGraphView("exploration");
              setSelectedNodeId(null);
            }}
          >
            Exploration ({explorationTotal})
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${graphView === "hypotheses" ? "active" : ""}`}
            onClick={() => {
              setGraphView("hypotheses");
              setSelectedNodeId(null);
            }}
          >
            Hypotheses ({hypotheses.length})
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${graphView === "import" ? "active" : ""}`}
            onClick={() => {
              setGraphView("import");
              setSelectedNodeId(null);
            }}
          >
            Import API / Scan
          </button>
        </SlidingSeg>

        {(graphView === "asset" || graphView === "exploration") && (
          <div className="wb-toolbar-group">
            {graphView === "asset" && (
              <>
                <input
                  aria-label="Target URL to enrich"
                  className="wb-input mono"
                  style={{ width: 210 }}
                  value={enrichTarget}
                  onChange={(e) => setEnrichTarget(e.target.value)}
                  placeholder="http://127.0.0.1:3000"
                />
                <button
                  type="button"
                  className="wb-btn"
                  disabled={enrichBusy}
                  onClick={() => void handleEnrichAsset()}
                >
                  <Radar2Icon size={14} />
                  {enrichBusy ? "Enriching..." : "Enrich"}
                </button>
              </>
            )}
            <button type="button" className="wb-btn" onClick={handleAddNode}>
              <AddIcon size={14} />
              Add node
            </button>
            <button type="button" className="wb-btn" onClick={onRefreshGraphs}>
              <RefreshIcon size={14} />
              Refresh
            </button>
          </div>
        )}
      </div>

      {notice && (
        <div style={{ padding: "var(--space-xs) var(--space-md) 0" }}>
          <RuneCallout tone="info" description={notice} onDismiss={() => setNotice(null)} />
        </div>
      )}

      {graphView === "sitemap" ? (
        <div className="wb-pane" style={{ flex: 1 }}>
          <div className="wb-toolbar" style={{ gap: "var(--space-xs)" }}>
            <MagnifierIcon size={14} style={{ color: "var(--ink-muted)" }} />
            <input
              aria-label="Asset DSL search expression"
              className="wb-input mono"
              style={{ flex: 1 }}
              value={dslQuery}
              onChange={(e) => setDslQuery(e.target.value)}
              placeholder={"Asset DSL: domain=lab AND status_code>=200 OR method=POST"}
            />
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              onClick={async () => {
                try {
                  const res = await invokeNative<SearchableAssetItem[]>("search_assets_dsl_cmd", {
                    query: dslQuery,
                  });
                  if (res) {
                    setDslResults(res);
                  } else {
                    const q = dslQuery.trim().toLowerCase();
                    setDslResults(
                      assetNodes
                        .filter((n) => !q || n.label.toLowerCase().includes(q))
                        .map((n) => ({
                          id: n.id,
                          kind: n.kind,
                          label: n.label,
                          domain: n.label,
                          ip: "",
                          method: "",
                          technology: "",
                        })),
                    );
                  }
                } catch (err) {
                  setNotice(`DSL parse error: ${String(err)}`);
                }
              }}
            >
              Filter DSL
            </button>
            {dslResults && (
              <button type="button" className="wb-btn" onClick={() => setDslResults(null)}>
                Clear
              </button>
            )}
          </div>

          {dslResults ? (
            <div className="wb-scroll">
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>Kind</th>
                    <th>Label</th>
                    <th>Domain / IP</th>
                    <th>Tech</th>
                  </tr>
                </thead>
                <tbody>
                  {dslResults.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <RuneBadge variant="accent" mono>
                          {a.kind}
                        </RuneBadge>
                      </td>
                      <td className="mono">{a.label}</td>
                      <td className="mono">{a.domain || a.ip}</td>
                      <td style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                        {a.technology}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : siteMap.length === 0 ? (
            <div className="wb-empty">
              <strong>Site Map is empty</strong>
              <span>
                Capture HTTP traffic via the proxy or Repeater to build a hierarchical host &amp;
                endpoint tree automatically.
              </span>
            </div>
          ) : (
            <div className="wb-scroll" style={{ padding: "var(--space-md)" }}>
              {siteMap.map((h) => (
                <div
                  key={h.host}
                  className="pro-card"
                  style={{ marginBottom: "var(--space-sm)", padding: "var(--space-sm)" }}
                >
                  <div
                    className="wb-toolbar-group"
                    style={{ justifyContent: "space-between", marginBottom: 6 }}
                  >
                    <strong className="mono">{h.host}</strong>
                    <RuneBadge variant="subtle" mono>
                      {h.total_requests} reqs
                    </RuneBadge>
                  </div>
                  <table className="wb-table">
                    <tbody>
                      {h.endpoints.map((ep) => (
                        <tr key={ep.path}>
                          <td className="mono">{ep.path}</td>
                          <td className="mono">{ep.methods.join(", ")}</td>
                          <td className="mono">{ep.status_codes.join(", ")}</td>
                          <td style={{ textAlign: "right" }}>
                            {onOpenInRepeater && (
                              <button
                                type="button"
                                className="wb-btn wb-btn-xs"
                                onClick={() =>
                                  onOpenInRepeater(
                                    ep.methods[0] ?? "GET",
                                    buildSiteMapEndpointUrl(h.host, ep.path),
                                  )
                                }
                              >
                                Repeater
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : graphView === "import" ? (
        <div
          className="wb-scroll"
          style={{
            padding: "var(--space-md)",
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-sm)",
          }}
        >
          <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
            <ProSelect
              ariaLabel="Import format"
              value={importKind}
              options={[
                { value: "api_schema", label: "OpenAPI / Swagger / GraphQL JSON" },
                { value: "nuclei_jsonl", label: "Nuclei JSONL (-jsonl)" },
                { value: "httpx_json", label: "httpx JSONL (-json)" },
                { value: "ffuf_json", label: "ffuf JSON (-of json)" },
                { value: "nmap_xml", label: "Nmap XML (-oX)" },
              ]}
              onChange={setImportKind}
            />
            {importKind === "api_schema" && (
              <input
                aria-label="Default API base URL"
                className="wb-input mono"
                style={{ width: 220 }}
                value={importBaseUrl}
                onChange={(e) => setImportBaseUrl(e.target.value)}
                placeholder="http://127.0.0.1:3000"
              />
            )}
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              onClick={async () => {
                try {
                  if (importKind === "api_schema") {
                    const res = await invokeNative<{
                      schema_kind: string;
                      endpoints: unknown[];
                      nodes_added: number;
                    }>("import_api_schema_cmd", {
                      rawJson: importPayload,
                      defaultBaseUrl: importBaseUrl,
                    });
                    setNotice(
                      res
                        ? `Imported ${res.endpoints.length} ${res.schema_kind.toUpperCase()} endpoints (+${res.nodes_added} graph nodes).`
                        : "Preview mode: parsed OpenAPI/GraphQL schema endpoints.",
                    );
                  } else {
                    const res = await invokeNative<{
                      format: string;
                      assets_added: number;
                      findings_added: number;
                      findings_deduplicated: number;
                    }>("ingest_scan_output_cmd", {
                      format: importKind,
                      rawContent: importPayload,
                    });
                    setNotice(
                      res
                        ? `Ingested ${res.format}: +${res.assets_added} assets, +${res.findings_added} findings (${res.findings_deduplicated} deduplicated).`
                        : `Preview mode: deterministically parsed ${importKind} output.`,
                    );
                  }
                  onRefreshGraphs();
                } catch (err) {
                  setNotice(`Import error: ${String(err)}`);
                }
              }}
            >
              <AddIcon size={14} />
              Import deterministically
            </button>
          </div>
          <textarea
            aria-label="API schema or scanner output payload"
            className="wb-textarea mono"
            rows={14}
            value={importPayload}
            onChange={(e) => setImportPayload(e.target.value)}
          />
        </div>
      ) : graphView === "hypotheses" ? (
        <div className="wb-pane" style={{ flex: 1 }}>
          <div
            style={{
              padding: "var(--space-sm) var(--space-md)",
              borderBottom: "1px solid var(--border-subtle)",
              display: "grid",
              gridTemplateColumns: "2fr 1.2fr 1.2fr auto",
              gap: "var(--space-xs)",
            }}
          >
            <input
              aria-label="Hypothesis statement"
              className="wb-input"
              value={newHypothesis}
              onChange={(e) => setNewHypothesis(e.target.value)}
              placeholder="Hypothesis (e.g., Invoice download lacks tenant ownership check)"
            />
            <input
              aria-label="Investigation direction"
              className="wb-input"
              value={newDirection}
              onChange={(e) => setNewDirection(e.target.value)}
              placeholder="Direction (e.g., IDOR / AuthZ)"
            />
            <input
              aria-label="Close or reopen evidence note"
              className="wb-input"
              value={transitionNote}
              onChange={(e) => setTransitionNote(e.target.value)}
              placeholder="Evidence note for close/reopen"
            />
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              onClick={() => void handleAddHypothesis()}
            >
              <AddIcon size={14} />
              Add
            </button>
          </div>

          {hypotheses.length === 0 ? (
            <div className="wb-empty">
              <strong>No planner hypotheses logged yet</strong>
              <span>
                Track security hypotheses with required close reasons and new evidence before
                reopening.
              </span>
            </div>
          ) : (
            <div className="wb-scroll">
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>Status</th>
                    <th>Hypothesis</th>
                    <th>Direction</th>
                    <th>Evidence / Reason</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {hypotheses.map((h) => (
                    <tr key={h.id}>
                      <td>
                        <RuneBadge variant={h.status === "open" ? "accent" : "neutral"} mono>
                          {h.status}
                        </RuneBadge>
                      </td>
                      <td style={{ fontWeight: 500 }}>{h.hypothesis}</td>
                      <td>{h.direction}</td>
                      <td style={{ color: "var(--ink-secondary)", fontSize: "var(--text-xs)" }}>
                        {h.status === "closed"
                          ? h.close_reason || "Closed"
                          : h.reopen_reason || h.new_evidence || "Active investigation"}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="wb-btn wb-btn-xs"
                          onClick={() => void handleToggleHypothesis(h)}
                        >
                          {h.status === "open" ? "Close" : "Reopen"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : (
        <div className="wb-graph-canvas">
          <div className="wb-graph-legend">
            <span className="wb-graph-legend-item">
              <span className="wb-dot accent" />
              {canvasView === "asset" ? "Origin" : "Goal"}
            </span>
            <span className="wb-graph-legend-item">
              <span className="wb-dot" />
              {canvasView === "asset" ? "Endpoint / Service" : "Intent / Step"}
            </span>
            <span className="wb-graph-legend-item">
              <span className="wb-dot err" />
              Finding
            </span>
          </div>

          {nodes.length === 0 && (
            <div className="wb-graph-empty-hint">
              Click “Add node” to sketch attack paths, or enrich a scoped target to populate live
              nodes.
            </div>
          )}

          <ReactFlow
            key={canvasView}
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onConnect={handleConnect}
            onNodeClick={(_ev, node) => setSelectedNodeId(node.id)}
            onPaneClick={() => setSelectedNodeId(null)}
            proOptions={{ hideAttribution: true }}
            fitView={nodes.length > 0}
            fitViewOptions={{ padding: 0.24 }}
          >
            <Background color="var(--border-strong)" gap={24} />
            <Controls showInteractive={false} />
          </ReactFlow>

          {selectedNode && (
            <div className="wb-graph-card">
              <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                <RuneBadge variant="accent" mono>
                  {selectedNode.kind.toLowerCase()}
                </RuneBadge>
                <div className="wb-toolbar-group">
                  {selectedNode.id.startsWith("wb-") && (
                    <button
                      type="button"
                      className="wb-btn wb-btn-xs wb-btn-danger"
                      aria-label="Delete custom node"
                      onClick={handleDeleteSelected}
                    >
                      <TrashBinMinimalisticIcon size={12} />
                    </button>
                  )}
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs wb-btn-ghost"
                    onClick={() => setSelectedNodeId(null)}
                  >
                    Close
                  </button>
                </div>
              </div>
              {selectedNode.id.startsWith("wb-") ? (
                <input
                  aria-label="Edit node label"
                  className="wb-input mono"
                  value={selectedNode.label}
                  onChange={(e) => {
                    const nextLabel = e.target.value;
                    setCustomNodes((prev) => ({
                      ...prev,
                      [canvasView]: prev[canvasView].map((n) =>
                        n.id === selectedNode.id ? { ...n, label: nextLabel } : n,
                      ),
                    }));
                  }}
                />
              ) : (
                <strong className="mono" style={{ fontSize: "var(--text-xs)" }}>
                  {selectedNode.label}
                </strong>
              )}
              <div
                className="mono"
                style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
              >
                {selectedNode.id}
              </div>
              {selectedNode.metadata && (
                <CodeViewer code={selectedNode.metadata} language="json" showLineNumbers={false} />
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
