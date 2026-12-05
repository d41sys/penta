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
import type { GraphEdgeData, GraphNodeData } from "../lib/types";
import { CodeViewer } from "./CodeViewer";
import { AddIcon, RefreshIcon, TrashBinMinimalisticIcon } from "./PentaIcons";
import { RuneBadge } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

interface Props {
  assetNodes: GraphNodeData[];
  assetEdges: GraphEdgeData[];
  explorationNodes: GraphNodeData[];
  explorationEdges: GraphEdgeData[];
  onRefreshGraphs: () => void;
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
}: Props) {
  const [graphView, setGraphView] = useState<"asset" | "exploration">("asset");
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

  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  const serverItems = graphView === "asset" ? assetNodes : explorationNodes;
  const serverEdges = graphView === "asset" ? assetEdges : explorationEdges;
  const userNodes = customNodes[graphView];
  const userEdges = customEdges[graphView];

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
        [graphView]: [...prev[graphView], edge],
      }));
    },
    [graphView, setEdges],
  );

  const handleAddNode = useCallback(() => {
    const n = nextCustomIdRef.current++;
    const kind = graphView === "asset" ? "ENDPOINT" : "HYPOTHESIS";
    const id = `wb-${graphView}-${n}`;
    const newNode: GraphNodeData = {
      id,
      kind,
      label: graphView === "asset" ? `/api/target-${n}` : `Step ${n}: test auth boundary`,
      focal: false,
    };
    setCustomNodes((prev) => ({
      ...prev,
      [graphView]: [...prev[graphView], newNode],
    }));
    setSelectedNodeId(id);
  }, [graphView]);

  const handleDeleteSelected = useCallback(() => {
    if (!selectedNodeId?.startsWith("wb-")) {
      return;
    }
    setCustomNodes((prev) => ({
      ...prev,
      [graphView]: prev[graphView].filter((n) => n.id !== selectedNodeId),
    }));
    setCustomEdges((prev) => ({
      ...prev,
      [graphView]: prev[graphView].filter(
        (e) => e.source !== selectedNodeId && e.target !== selectedNodeId,
      ),
    }));
    setSelectedNodeId(null);
  }, [graphView, selectedNodeId]);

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
            className={`wb-seg-btn ${graphView === "exploration" ? "active" : ""}`}
            onClick={() => {
              setGraphView("exploration");
              setSelectedNodeId(null);
            }}
          >
            Exploration graph ({explorationTotal})
          </button>
        </SlidingSeg>

        <div className="wb-toolbar-group">
          <button type="button" className="wb-btn" onClick={handleAddNode}>
            <AddIcon size={14} />
            Add node
          </button>
          <button type="button" className="wb-btn" onClick={onRefreshGraphs}>
            <RefreshIcon size={14} />
            Refresh
          </button>
        </div>
      </div>

      <div className="wb-graph-canvas">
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

        {nodes.length === 0 && (
          <div className="wb-graph-empty-hint">
            Click “Add node” to sketch attack paths, or probe a target to populate live nodes.
          </div>
        )}

        <ReactFlow
          key={graphView}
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
                    [graphView]: prev[graphView].map((n) =>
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
    </div>
  );
}
