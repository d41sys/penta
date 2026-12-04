import { Background, Controls, type Edge, type Node, Position, ReactFlow } from "@xyflow/react";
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
      position: { x: 40 + col * 340, y: 40 + row * 94 },
      data: { label: `${item.kind.toLowerCase()}: ${item.label}` },
      style: {
        background: selected || item.focal ? "var(--color-accent-tint)" : "var(--color-surface)",
        border:
          selected || item.focal
            ? "1.5px solid var(--color-accent)"
            : "1px solid var(--color-rule-strong)",
        borderRadius: "var(--radius-card)",
        color: "var(--color-ink)",
        fontSize: "var(--text-xs)",
        fontWeight: item.focal ? 600 : 500,
        padding: "var(--space-xs) var(--space-sm)",
        width: 248,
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
    style: { stroke: "var(--color-muted)", strokeWidth: 1.25 },
    labelStyle: {
      fill: "var(--color-ink-2)",
      fontSize: 11,
      fontWeight: 500,
    },
    labelBgStyle: { fill: "var(--color-paper)", fillOpacity: 0.96 },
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
      <div className="penta-subbar">
        <div className="penta-tabs">
          <button
            type="button"
            className={`penta-tab ${graphView === "asset" ? "active" : ""}`}
            onClick={() => {
              setGraphView("asset");
              setSelectedNodeId(null);
            }}
          >
            Asset graph ({assetNodes.length})
          </button>
          <button
            type="button"
            className={`penta-tab ${graphView === "exploration" ? "active" : ""}`}
            onClick={() => {
              setGraphView("exploration");
              setSelectedNodeId(null);
            }}
          >
            Exploration graph ({explorationNodes.length})
          </button>
        </div>

        <button type="button" className="penta-btn penta-btn-sm" onClick={onRefreshGraphs}>
          <RefreshCw size={12} />
          Sync graph
        </button>
      </div>

      <div
        style={{ flex: 1, minHeight: 0, position: "relative", background: "var(--color-paper)" }}
      >
        <ReactFlow
          key={graphView}
          nodes={nodes}
          edges={edges}
          onNodeClick={(_ev, node) => setSelectedNodeId(node.id)}
          fitView
          fitViewOptions={{ padding: 0.22 }}
        >
          <Background color="var(--color-rule-strong)" gap={24} />
          <Controls />
        </ReactFlow>

        {selectedNode && (
          <div
            style={{
              position: "absolute",
              right: "var(--space-md)",
              bottom: "var(--space-md)",
              width: "300px",
              background: "var(--color-surface)",
              border: "var(--rule-hair) solid var(--color-accent-border)",
              borderRadius: "var(--radius-card)",
              padding: "var(--space-md)",
              boxShadow: "var(--shadow-modal)",
              display: "flex",
              flexDirection: "column",
              gap: "var(--space-xs)",
            }}
          >
            <div className="penta-subbar-group" style={{ justifyContent: "space-between" }}>
              <span className="penta-tag penta-tag-accent">{selectedNode.kind.toLowerCase()}</span>
              <button
                type="button"
                className="penta-btn penta-btn-sm penta-btn-ghost"
                onClick={() => setSelectedNodeId(null)}
              >
                Close
              </button>
            </div>
            <strong className="penta-mono" style={{ fontSize: "var(--text-sm)" }}>
              {selectedNode.label}
            </strong>
            <div
              className="penta-mono"
              style={{ fontSize: "var(--text-xs)", color: "var(--color-muted)" }}
            >
              {selectedNode.id}
            </div>
            {selectedNode.metadata && (
              <div className="penta-code-block" style={{ marginBlock: 0 }}>
                <pre>{selectedNode.metadata}</pre>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
