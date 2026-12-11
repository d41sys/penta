export const GRAPH_NODE_WIDTH = 224;

const COLUMN_GAP = 300;
const ROW_GAP = 88;
const ORIGIN_X = 48;
const ORIGIN_Y = 64;

interface LayoutNode {
  id: string;
  kind: string;
}

interface LayoutEdge {
  source: string;
  target: string;
}

type Column = 0 | 1 | 2;

function columnOf(kind: string, idx: number): Column {
  const upper = kind.toUpperCase();
  if (idx === 0 || upper === "ORIGIN" || upper === "GOAL") return 0;
  return upper === "FINDING" ? 2 : 1;
}

/**
 * Places roots (origins, goals) in the first column, the nodes they link to beside them and
 * findings beside those. Every root owns a contiguous band of rows, so nodes that share a label
 * or path under different origins still get their own slot and no two boxes overlap.
 */
export function layoutGraph(
  nodes: readonly LayoutNode[],
  edges: readonly LayoutEdge[],
): Map<string, { x: number; y: number }> {
  const column = new Map<string, Column>();
  nodes.forEach((n, idx) => {
    column.set(n.id, columnOf(n.kind, idx));
  });

  const neighbours = new Map<string, string[]>();
  for (const { source, target } of edges) {
    if (!column.has(source) || !column.has(target) || source === target) continue;
    neighbours.set(source, [...(neighbours.get(source) ?? []), target]);
    neighbours.set(target, [...(neighbours.get(target) ?? []), source]);
  }

  const positions = new Map<string, { x: number; y: number }>();
  const place = (id: string, row: number) => {
    positions.set(id, {
      x: ORIGIN_X + (column.get(id) ?? 1) * COLUMN_GAP,
      y: ORIGIN_Y + row * ROW_GAP,
    });
  };
  const unplacedNeighbours = (id: string, col: Column) =>
    (neighbours.get(id) ?? []).filter(
      (other, i, all) =>
        column.get(other) === col && !positions.has(other) && all.indexOf(other) === i,
    );

  let row = 0;
  // Lays out one middle-column node and its findings; returns the rows it used.
  const placeBranch = (id: string) => {
    place(id, row);
    const findings = unplacedNeighbours(id, 2);
    findings.forEach((finding, i) => {
      place(finding, row + i);
    });
    row += Math.max(1, findings.length);
  };

  for (const root of nodes) {
    if (column.get(root.id) !== 0) continue;
    const start = row;
    for (const child of unplacedNeighbours(root.id, 1)) {
      placeBranch(child);
    }
    for (const finding of unplacedNeighbours(root.id, 2)) {
      place(finding, row);
      row += 1;
    }
    const height = Math.max(1, row - start);
    place(root.id, start + (height - 1) / 2);
    row = start + height;
  }

  for (const node of nodes) {
    if (positions.has(node.id)) continue;
    if (column.get(node.id) === 1) {
      placeBranch(node.id);
    } else {
      place(node.id, row);
      row += 1;
    }
  }

  return positions;
}
