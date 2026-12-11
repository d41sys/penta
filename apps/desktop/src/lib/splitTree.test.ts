import { describe, expect, it } from "vitest";
import { PANE_ICONS } from "../components/PentaIcons";
import {
  applyDrop,
  closeLeaf,
  type DropTarget,
  type DropZone,
  dropPreviewBox,
  dropZoneAt,
  insertBeside,
  listLeaves,
  movePane,
  PANE_CATALOG,
  swapPanes,
} from "./splitTree";
import type { LeafPane, SplitNode, WorkspaceTab } from "./types";

const pane = (id: string): LeafPane => ({ id, kind: "terminal", title: id });
const leaf = (id: string): SplitNode => ({ type: "leaf", pane: pane(id) });
const split = (
  id: string,
  direction: "horizontal" | "vertical",
  first: SplitNode,
  second: SplitNode,
): SplitNode => ({ type: "split", id, direction, ratio: 0.3, first, second });

/** The tree as text, split ids left out: `h(a, v(b, c))`. */
function shape(node: SplitNode): string {
  if (node.type === "leaf") return node.pane.id;
  return `${node.direction[0]}(${shape(node.first)}, ${shape(node.second)})`;
}

// a | (b / c)
const tree = split("s1", "horizontal", leaf("a"), split("s2", "vertical", leaf("b"), leaf("c")));

describe("dropZoneAt", () => {
  const rect = { left: 100, top: 50, width: 400, height: 200 };

  it("picks the middle as center and the nearest edge elsewhere", () => {
    expect(dropZoneAt(rect, 300, 150)).toBe("center");
    expect(dropZoneAt(rect, 110, 150)).toBe("left");
    expect(dropZoneAt(rect, 490, 150)).toBe("right");
    expect(dropZoneAt(rect, 300, 55)).toBe("top");
    expect(dropZoneAt(rect, 300, 245)).toBe("bottom");
  });

  it("measures edges relative to the pane's size, not in pixels", () => {
    // 40px from the left is 10% of the width; 40px from the top is 20% of the height.
    expect(dropZoneAt(rect, 140, 90)).toBe("left");
  });

  it("picks an edge even in the middle when a swap is not possible", () => {
    expect(dropZoneAt(rect, 320, 150, false)).toBe("right");
  });
});

describe("dropPreviewBox", () => {
  it("covers the half of the target the pane will take, or all of it for a swap", () => {
    expect(dropPreviewBox("right")).toEqual({ left: 50, top: 0, width: 50, height: 100 });
    expect(dropPreviewBox("top")).toEqual({ left: 0, top: 0, width: 100, height: 50 });
    expect(dropPreviewBox("center")).toEqual({ left: 0, top: 0, width: 100, height: 100 });
  });
});

describe("insertBeside", () => {
  it("splits the target in half with the new node on the dropped side", () => {
    expect(shape(insertBeside(tree, "a", "left", leaf("x")))).toBe("h(h(x, a), v(b, c))");
    expect(shape(insertBeside(tree, "a", "right", leaf("x")))).toBe("h(h(a, x), v(b, c))");
    expect(shape(insertBeside(tree, "c", "top", leaf("x")))).toBe("h(a, v(b, v(x, c)))");
    expect(shape(insertBeside(tree, "c", "bottom", leaf("x")))).toBe("h(a, v(b, v(c, x)))");
  });

  it("keeps the other splits' sizes and returns the same tree for an unknown target", () => {
    const next = insertBeside(tree, "b", "right", leaf("x"));
    expect(next.type === "split" && next.ratio).toBe(0.3);
    expect(insertBeside(tree, "nope", "left", leaf("x"))).toBe(tree);
  });

  it("inserts a whole tab's tree beside a pane", () => {
    const other = split("o", "vertical", leaf("x"), leaf("y"));
    expect(shape(insertBeside(tree, "a", "bottom", other))).toBe("h(v(a, v(x, y)), v(b, c))");
  });
});

describe("swapPanes", () => {
  it("trades two panes' places and keeps the splits", () => {
    const next = swapPanes(tree, "a", "c");
    expect(shape(next)).toBe("h(c, v(b, a))");
    expect(next.type === "split" && next.id).toBe("s1");
  });

  it("changes nothing for an unknown pane or a pane with itself", () => {
    expect(swapPanes(tree, "a", "nope")).toBe(tree);
    expect(swapPanes(tree, "a", "a")).toBe(tree);
  });
});

describe("movePane", () => {
  it("moves a pane beside another and closes up its old place", () => {
    expect(shape(movePane(tree, "a", "c", "right"))).toBe("v(b, h(c, a))");
    expect(shape(movePane(tree, "c", "a", "top"))).toBe("h(v(c, a), b)");
  });

  it("moves a pane beside its own sibling", () => {
    expect(shape(movePane(tree, "c", "b", "left"))).toBe("h(a, h(c, b))");
  });

  it("swaps on a center drop", () => {
    expect(shape(movePane(tree, "a", "b", "center"))).toBe("h(b, v(a, c))");
  });

  it("keeps every pane exactly once", () => {
    for (const zone of ["left", "right", "top", "bottom", "center"] as const) {
      const ids = listLeaves(movePane(tree, "b", "a", zone)).map((p) => p.id);
      expect(ids.sort()).toEqual(["a", "b", "c"]);
    }
  });

  it("changes nothing for a drop on itself or on an unknown pane", () => {
    expect(movePane(tree, "a", "a", "left")).toBe(tree);
    expect(movePane(tree, "a", "nope", "left")).toBe(tree);
    expect(movePane(tree, "nope", "a", "left")).toBe(tree);
  });

  it("matches closing then splitting by hand", () => {
    const rest = closeLeaf(tree, "b");
    expect(rest && shape(insertBeside(rest, "a", "left", leaf("b")))).toBe(
      shape(movePane(tree, "b", "a", "left")),
    );
  });
});

describe("applyDrop", () => {
  const tab = (id: string, root: SplitNode, focusedPaneId: string): WorkspaceTab => ({
    id,
    root,
    focusedPaneId,
  });
  const tabs = [
    tab("t1", tree, "a"),
    tab("t2", split("s3", "vertical", leaf("x"), leaf("y")), "y"),
  ];

  it("moves a pane within its tab and focuses it", () => {
    const result = applyDrop(tabs, { tabId: "t1", paneId: "a" }, pane3("t1", "c", "right"), "n");
    expect(result && shape(result.tabs[0]?.root ?? leaf("?"))).toBe("v(b, h(c, a))");
    expect(result?.tabs[0]?.focusedPaneId).toBe("a");
    expect(result?.activeTabId).toBe("t1");
  });

  it("moves a pane into another tab and refocuses what it left", () => {
    const result = applyDrop(tabs, { tabId: "t1", paneId: "a" }, pane3("t2", "x", "left"), "n");
    expect(result?.tabs.map((t) => shape(t.root))).toEqual(["v(b, c)", "v(h(a, x), y)"]);
    expect(result?.tabs[0]?.focusedPaneId).toBe("b");
    expect(result?.activeTabId).toBe("t2");
  });

  it("closes a tab whose last pane moved out", () => {
    const solo = [tab("t1", leaf("a"), "a"), tab("t2", leaf("x"), "x")];
    const result = applyDrop(solo, { tabId: "t1", paneId: "a" }, pane3("t2", "x", "top"), "n");
    expect(result?.tabs.map((t) => t.id)).toEqual(["t2"]);
    expect(shape(result?.tabs[0]?.root ?? leaf("?"))).toBe("v(a, x)");
  });

  it("merges a whole tab beside a pane of another", () => {
    const result = applyDrop(tabs, { tabId: "t2" }, pane3("t1", "a", "bottom"), "n");
    expect(result?.tabs.map((t) => shape(t.root))).toEqual(["h(v(a, v(x, y)), v(b, c))"]);
    expect(result?.tabs[0]?.focusedPaneId).toBe("y");
  });

  it("gives a pane its own tab from the tab bar, but not a tab's only pane", () => {
    const result = applyDrop(tabs, { tabId: "t1", paneId: "b" }, { kind: "new-tab" }, "t9");
    expect(result?.tabs.map((t) => `${t.id}:${shape(t.root)}`)).toEqual([
      "t1:h(a, c)",
      "t2:v(x, y)",
      "t9:b",
    ]);
    expect(result?.activeTabId).toBe("t9");
    const solo = [tab("t1", leaf("a"), "a")];
    expect(applyDrop(solo, { tabId: "t1", paneId: "a" }, { kind: "new-tab" }, "t9")).toBeNull();
  });

  it("refuses drops that change nothing or cannot be made", () => {
    expect(applyDrop(tabs, { tabId: "t1", paneId: "a" }, pane3("t1", "a", "left"), "n")).toBeNull();
    expect(
      applyDrop(tabs, { tabId: "t1", paneId: "a" }, pane3("t2", "x", "center"), "n"),
    ).toBeNull();
    expect(applyDrop(tabs, { tabId: "t1" }, pane3("t1", "b", "left"), "n")).toBeNull();
    expect(
      applyDrop(tabs, { tabId: "t1", paneId: "zz" }, pane3("t2", "x", "left"), "n"),
    ).toBeNull();
  });
});

function pane3(tabId: string, paneId: string, zone: DropZone): DropTarget {
  return { kind: "pane", tabId, paneId, zone };
}

describe("pane catalog", () => {
  it("gives every pane kind an icon, and lists every kind that has one", () => {
    const kinds = PANE_CATALOG.map((item) => item.kind);
    expect(new Set(kinds).size).toBe(kinds.length);
    for (const kind of kinds) {
      expect(PANE_ICONS[kind], kind).toBeTruthy();
    }
    expect(Object.keys(PANE_ICONS).sort()).toEqual([...kinds].sort());
  });
});
