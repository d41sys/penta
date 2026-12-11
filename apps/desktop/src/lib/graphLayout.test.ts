import { describe, expect, it } from "vitest";
import { GRAPH_NODE_WIDTH, layoutGraph } from "./graphLayout";

// Tallest rendered node: a label wrapped onto two lines plus padding.
const NODE_HEIGHT = 56;

function overlaps(a: { x: number; y: number }, b: { x: number; y: number }) {
  return (
    a.x < b.x + GRAPH_NODE_WIDTH &&
    b.x < a.x + GRAPH_NODE_WIDTH &&
    a.y < b.y + NODE_HEIGHT &&
    b.y < a.y + NODE_HEIGHT
  );
}

describe("layoutGraph", () => {
  it("gives every node its own box when origins expose the same paths", () => {
    const origins = ["http://127.0.0.1:54321", "http://127.0.0.1:3000", "http://127.0.0.1:18764"];
    const paths = ["GET /api/invoices/102", "GET /api/products/search", "GET /search"];
    const nodes: { id: string; kind: string }[] = [];
    const edges: { source: string; target: string }[] = [];
    // Interleave kinds the way the store returns them: origin, its endpoints, then findings.
    origins.forEach((origin, o) => {
      nodes.push({ id: `origin-${o}`, kind: "ORIGIN" });
      for (const path of paths) {
        const endpoint = `${origin} ${path}`;
        nodes.push({ id: endpoint, kind: "ENDPOINT" });
        edges.push({ source: `origin-${o}`, target: endpoint });
      }
      nodes.push(
        { id: `finding-${o}-a`, kind: "FINDING" },
        { id: `finding-${o}-b`, kind: "FINDING" },
      );
      edges.push(
        { source: `${origin} ${paths[0]}`, target: `finding-${o}-a` },
        { source: `${origin} ${paths[0]}`, target: `finding-${o}-b` },
      );
    });
    nodes.push({ id: "orphan-service", kind: "SERVICE" });

    const positions = layoutGraph(nodes, edges);

    expect(positions.size).toBe(nodes.length);
    const boxes = nodes.map(({ id }) => {
      const box = positions.get(id);
      if (!box) throw new Error(`no position for ${id}`);
      return { id, box };
    });
    boxes.forEach((a, i) => {
      for (const b of boxes.slice(i + 1)) {
        expect(overlaps(a.box, b.box), `${a.id} overlaps ${b.id}`).toBe(false);
      }
    });
  });

  it("keeps each origin's endpoints beside it and findings beside their endpoint", () => {
    const positions = layoutGraph(
      [
        { id: "a", kind: "ORIGIN" },
        { id: "b", kind: "ORIGIN" },
        { id: "b-ep", kind: "ENDPOINT" },
        { id: "a-ep", kind: "ENDPOINT" },
        { id: "a-finding", kind: "FINDING" },
      ],
      [
        { source: "a", target: "a-ep" },
        { source: "b", target: "b-ep" },
        { source: "a-ep", target: "a-finding" },
      ],
    );
    const at = (id: string) => positions.get(id) ?? { x: Number.NaN, y: Number.NaN };

    expect(at("a").x).toBeLessThan(at("a-ep").x);
    expect(at("a-ep").x).toBeLessThan(at("a-finding").x);
    expect(at("a").y).toBe(at("a-ep").y);
    expect(at("a-finding").y).toBe(at("a-ep").y);
    expect(at("b").y).toBe(at("b-ep").y);
    expect(at("b").y).toBeGreaterThan(at("a").y);
  });
});
