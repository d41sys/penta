import {
  Background,
  Controls,
  type Edge,
  MiniMap,
  type Node,
  Position,
  ReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { RefreshCw } from "lucide-react";
import { useState } from "react";
import type { GraphEdgeData, GraphNodeData } from "../lib/types";

interface Props {
  assetNodes: GraphNodeData[];
  assetEdges: GraphEdgeData[];
  explorationNodes: GraphNodeData[];
  explorationEdges: GraphEdgeData[];
  onRefreshGraphs: () => void;
}

function toFlowNodes(items: GraphNodeData[], selectedId: string | null): Node[] {
  return items.map((item, idx) => {
    const upperKind = item.kind.toUpperCase();
    const isRoot = idx === 0 || upperKind === "ORIGIN" || upperKind === "GOAL";
    const col = isRoot ? 0 : upperKind === "FINDING" ? 2 : 1;
    const row = isRoot ? 1 : idx - 1;
    const selected = item.id === selectedId;
    return {
      id: item.id,
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
      position: { x: 40 + col * 320, y: 60 + row * 86 },
      data: { label: `${item.kind.toLowerCase()}: ${item.label}` },
      style: {
        background: selected || item.focal ? "var(--accent-tint)" : "var(--bg-surface)",
        border:
          selected || item.focal ? "1.5px solid var(--accent)" : "1px solid var(--border-strong)",
        borderRadius: "6px",
        color: "var(--ink-primary)",
        fontSize: "12px",
        fontFamily: "var(--font-mono)",
        fontWeight: item.focal ? 600 : 500,
        padding: "8px 10px",
        width: 244,
      },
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
}: Props) {
  const [graphView, setGraphView] = useState<"asset" | "exploration">("asset");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const activeItems = graphView === "asset" ? assetNodes : explorationNodes;
  const activeEdges = graphView === "asset" ? assetEdges : explorationEdges;
  const nodes = toFlowNodes(activeItems, selectedNodeId);
  const edges = toFlowEdges(activeEdges);
  const selectedNode = activeItems.find((n) => n.id === selectedNodeId) ?? null;

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <span className="wb-page-title">Attack Graph</span>
          <div className="wb-seg">
            <button
              type="button"
              className={`wb-seg-btn ${graphView === "asset" ? "active" : ""}`}
              onClick={() => {
                setGraphView("asset");
                setSelectedNodeId(null);
              }}
            >
              Asset graph ({assetNodes.length})
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${graphView === "exploration" ? "active" : ""}`}
              onClick={() => {
                setGraphView("exploration");
                setSelectedNodeId(null);
              }}
            >
              Exploration graph ({explorationNodes.length})
            </button>
          </div>
        </div>

        <button type="button" className="wb-btn" onClick={onRefreshGraphs}>
          <RefreshCw size={12} />
          Refresh
        </button>
      </div>

      {activeItems.length === 0 ? (
        <div className="wb-empty">
          <strong>No nodes in {graphView === "asset" ? "Asset" : "Exploration"} graph yet</strong>
          <span>
            Probe a target in Repeater, proxy HTTP traffic, or run an assessment on the Practice Lab
            to populate the graph from SQLite.
          </span>
        </div>
      ) : (
        <div style={{ flex: 1, minHeight: 0, position: "relative", background: "var(--bg-app)" }}>
          <div className="wb-graph-legend">
            <span className="wb-graph-legend-item">
              <span className="wb-dot accent" />
              {graphView === "asset" ? "Origin" : "Goal"}
            </span>
            <span className="wb-graph-legend-item">
              <span className="wb-dot" />
              {graphView === "asset" ? "Endpoint / Service" : "Intent / Step"}
            </span>
            <span className="wb-graph-legend-item">
              <span className="wb-dot err" />
              Finding
            </span>
          </div>

          <ReactFlow
            key={graphView}
            nodes={nodes}
            edges={edges}
            onNodeClick={(_ev, node) => setSelectedNodeId(node.id)}
            fitView
            fitViewOptions={{ padding: 0.22 }}
          >
            <Background color="var(--border-strong)" gap={24} />
            <Controls />
            <MiniMap
              nodeColor="var(--accent)"
              maskColor="rgba(0, 0, 0, 0.18)"
              style={{
                background: "var(--bg-surface)",
                border: "1px solid var(--border-subtle)",
              }}
            />
          </ReactFlow>

          {selectedNode && (
            <div
              style={{
                position: "absolute",
                left: 12,
                bottom: 52,
                width: 300,
                background: "var(--bg-surface)",
                border: "1px solid var(--border-strong)",
                borderRadius: "var(--radius-md)",
                padding: 12,
                display: "flex",
                flexDirection: "column",
                gap: 6,
                zIndex: 15,
              }}
            >
              <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                <span className="wb-pill accent mono">{selectedNode.kind.toLowerCase()}</span>
                <button
                  type="button"
                  className="wb-btn wb-btn-xs wb-btn-ghost"
                  onClick={() => setSelectedNodeId(null)}
                >
                  Close
                </button>
              </div>
              <strong className="mono" style={{ fontSize: "var(--text-xs)" }}>
                {selectedNode.label}
              </strong>
              <div
                className="mono"
                style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
              >
                {selectedNode.id}
              </div>
              {selectedNode.metadata && (
                <div className="penta-code-block" style={{ margin: 0 }}>
                  <pre>{selectedNode.metadata}</pre>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
