import { Background, Controls, type Edge, type Node, Position, ReactFlow } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { GitBranch, RefreshCw } from "lucide-react";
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
  // Clean 2-column layered layout: root/origin/goal on left, discovered endpoints/findings stacked on right
  return items.map((item, idx) => {
    const isRoot =
      idx === 0 || item.kind.toUpperCase() === "ORIGIN" || item.kind.toUpperCase() === "GOAL";
    const col = isRoot ? 0 : item.kind.toUpperCase() === "FINDING" ? 2 : 1;
    const row = isRoot ? 1 : idx - 1;
    const selected = item.id === selectedId;
    return {
      id: item.id,
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
      position: { x: 40 + col * 340, y: 36 + row * 92 },
      data: { label: `${item.kind.toUpperCase()} · ${item.label}` },
      style: {
        background: selected
          ? "rgba(29, 78, 216, 0.11)"
          : item.focal
            ? "rgba(29, 78, 216, 0.05)"
            : "#ffffff",
        border: selected || item.focal ? "1.5px solid #1d4ed8" : "1px solid #cbd5e1",
        borderRadius: "6px",
        color: "#1e293b",
        fontFamily: "JetBrains Mono, ui-monospace, monospace",
        fontSize: "11px",
        fontWeight: item.focal ? 600 : 500,
        padding: "9px 12px",
        width: 245,
        boxShadow: selected ? "0 2px 8px rgba(29, 78, 216, 0.12)" : "none",
      },
    };
  });
}

function toFlowEdges(items: GraphEdgeData[]): Edge[] {
  return items.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.label.toUpperCase(),
    style: { stroke: "#64748b", strokeWidth: 1.25 },
    labelStyle: {
      fill: "#475569",
      fontSize: 9.5,
      fontWeight: 600,
      fontFamily: "JetBrains Mono, ui-monospace, monospace",
    },
    labelBgStyle: { fill: "#f8fafc", fillOpacity: 0.92 },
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
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      <div className="penta-pane-header">
        <span className="penta-pane-title">
          <GitBranch size={14} strokeWidth={1.75} color="var(--penta-accent)" />
          Dual Graph Visualizer
        </span>
        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <div className="penta-tabs">
            <button
              type="button"
              className={`penta-tab ${graphView === "asset" ? "active" : ""}`}
              onClick={() => {
                setGraphView("asset");
                setSelectedNodeId(null);
              }}
            >
              Asset Graph ({assetNodes.length})
            </button>
            <button
              type="button"
              className={`penta-tab ${graphView === "exploration" ? "active" : ""}`}
              onClick={() => {
                setGraphView("exploration");
                setSelectedNodeId(null);
              }}
            >
              Exploration Graph ({explorationNodes.length})
            </button>
          </div>
          <button type="button" className="penta-btn penta-btn-sm" onClick={onRefreshGraphs}>
            <RefreshCw size={12} />
            Sync
          </button>
        </div>
      </div>

      <div
        style={{ flex: 1, minHeight: 0, position: "relative", background: "var(--penta-paper)" }}
      >
        <ReactFlow
          key={graphView}
          nodes={nodes}
          edges={edges}
          onNodeClick={(_ev, node) => setSelectedNodeId(node.id)}
          fitView
          fitViewOptions={{ padding: 0.22 }}
        >
          <Background color="#cbd5e1" gap={22} />
          <Controls />
        </ReactFlow>

        {selectedNode && (
          <div
            style={{
              position: "absolute",
              right: "14px",
              bottom: "14px",
              width: "280px",
              background: "var(--penta-surface)",
              border: "1px solid var(--penta-accent-border)",
              borderRadius: "6px",
              padding: "0.75rem",
              boxShadow: "0 6px 20px rgba(15, 23, 42, 0.08)",
              display: "flex",
              flexDirection: "column",
              gap: "0.35rem",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="penta-pill penta-pill-accent">{selectedNode.kind}</span>
              <button
                type="button"
                className="penta-btn penta-btn-sm penta-btn-ghost"
                onClick={() => setSelectedNodeId(null)}
              >
                Close
              </button>
            </div>
            <strong className="penta-mono" style={{ fontSize: "12px" }}>
              {selectedNode.label}
            </strong>
            <div className="penta-mono" style={{ fontSize: "10.5px", color: "var(--penta-soft)" }}>
              ID: {selectedNode.id}
            </div>
            {selectedNode.metadata && (
              <pre
                className="penta-mono"
                style={{
                  fontSize: "10.5px",
                  background: "var(--penta-paper)",
                  padding: "0.45rem",
                  borderRadius: "4px",
                  border: "1px solid var(--penta-rule)",
                  whiteSpace: "pre-wrap",
                }}
              >
                {selectedNode.metadata}
              </pre>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
