import { Background, Controls, type Edge, type Node, ReactFlow } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useState } from "react";
import type { GraphEdgeData, GraphNodeData } from "../lib/types";

interface Props {
  assetNodes: GraphNodeData[];
  assetEdges: GraphEdgeData[];
  explorationNodes: GraphNodeData[];
  explorationEdges: GraphEdgeData[];
}

function toFlowNodes(items: GraphNodeData[]): Node[] {
  return items.map((item, idx) => ({
    id: item.id,
    position: { x: idx === 0 ? 40 : 280, y: idx === 0 ? 120 : 24 + (idx - 1) * 92 },
    data: { label: `${item.kind}: ${item.label}` },
    style: {
      background: item.focal ? "rgba(29, 78, 216, 0.06)" : "#ffffff",
      border: item.focal ? "1.5px solid #1d4ed8" : "1px solid #1e293b",
      borderRadius: "6px",
      color: "#1e293b",
      fontFamily: "ui-monospace, monospace",
      fontSize: "11px",
      padding: "8px 12px",
      width: 240,
    },
  }));
}

function toFlowEdges(items: GraphEdgeData[]): Edge[] {
  return items.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.label,
    style: { stroke: "#475569", strokeWidth: 1.2 },
    labelStyle: { fill: "#526071", fontSize: 10, fontFamily: "ui-monospace, monospace" },
  }));
}

export function DualGraphPane({
  assetNodes,
  assetEdges,
  explorationNodes,
  explorationEdges,
}: Props) {
  const [graphView, setGraphView] = useState<"asset" | "exploration">("asset");
  const nodes = toFlowNodes(graphView === "asset" ? assetNodes : explorationNodes);
  const edges = toFlowEdges(graphView === "asset" ? assetEdges : explorationEdges);

  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        background: "#ffffff",
        border: "1px solid var(--penta-rule)",
        borderRadius: "6px",
        overflow: "hidden",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          padding: "0.5rem 0.75rem",
          background: "var(--penta-paper-2)",
          borderBottom: "1px solid var(--penta-rule)",
        }}
      >
        <strong style={{ fontSize: "12px" }}>
          Dual Graph Visualizer (petgraph · @xyflow/react)
        </strong>
        <div style={{ display: "flex", gap: "0.4rem" }}>
          <button
            type="button"
            className={`penta-btn ${graphView === "asset" ? "penta-btn-accent-ghost" : ""}`}
            onClick={() => setGraphView("asset")}
          >
            Asset Graph ({assetNodes.length})
          </button>
          <button
            type="button"
            className={`penta-btn ${graphView === "exploration" ? "penta-btn-accent-ghost" : ""}`}
            onClick={() => setGraphView("exploration")}
          >
            Exploration Graph ({explorationNodes.length})
          </button>
        </div>
      </div>
      <div style={{ flex: 1, minHeight: "360px", background: "#f8fafc" }}>
        <ReactFlow nodes={nodes} edges={edges} fitView>
          <Background color="#cbd5e1" gap={20} />
          <Controls />
        </ReactFlow>
      </div>
    </div>
  );
}
