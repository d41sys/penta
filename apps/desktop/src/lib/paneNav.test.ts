import { describe, expect, it } from "vitest";
import { focusTarget, neighbourPane, paneRects, splitDirection } from "./paneNav";
import type { SplitNode, WorkspaceTab } from "./types";

const leaf = (id: string): SplitNode => ({
  type: "leaf",
  pane: { id, kind: "terminal", title: id },
});
const split = (
  direction: "horizontal" | "vertical",
  first: SplitNode,
  second: SplitNode,
  ratio = 0.5,
): SplitNode => ({ type: "split", id: `s-${direction}`, direction, ratio, first, second });

// ┌───┬───┐
// │ a │ b │
// │   ├───┤
// │   │ c │
// └───┴───┘
const abc = split("horizontal", leaf("a"), split("vertical", leaf("b"), leaf("c")));
const tab = (root: SplitNode, focusedPaneId: string, id = "t"): WorkspaceTab => ({
  id,
  root,
  focusedPaneId,
});

describe("splitDirection", () => {
  it("follows a fixed placement and turns it for the other way", () => {
    expect(splitDirection("right", { width: 100, height: 900 }, false)).toBe("horizontal");
    expect(splitDirection("right", null, true)).toBe("vertical");
    expect(splitDirection("below", { width: 900, height: 100 }, false)).toBe("vertical");
    expect(splitDirection("below", null, true)).toBe("horizontal");
  });

  it("splits along the longer side for room", () => {
    expect(splitDirection("room", { width: 800, height: 400 }, false)).toBe("horizontal");
    expect(splitDirection("room", { width: 400, height: 800 }, false)).toBe("vertical");
    expect(splitDirection("room", { width: 500, height: 500 }, false)).toBe("vertical");
    expect(splitDirection("room", { width: 400, height: 800 }, true)).toBe("horizontal");
  });
});

describe("paneRects", () => {
  it("lays leaves out by the split ratios", () => {
    const rects = paneRects(split("horizontal", leaf("a"), leaf("b"), 0.25));
    expect(rects).toEqual([
      { id: "a", left: 0, top: 0, right: 0.25, bottom: 1 },
      { id: "b", left: 0.25, top: 0, right: 1, bottom: 1 },
    ]);
  });
});

describe("neighbourPane", () => {
  const rects = paneRects(abc);

  it("finds the pane beyond each side", () => {
    expect(neighbourPane(rects, "b", "down")).toBe("c");
    expect(neighbourPane(rects, "c", "up")).toBe("b");
    expect(neighbourPane(rects, "c", "left")).toBe("a");
    expect(neighbourPane(rects, "b", "left")).toBe("a");
  });

  it("prefers the pane level with the focused one", () => {
    // a spans both rows; right from a reaches b (upper) and c (lower) equally: the first wins.
    expect(neighbourPane(rects, "a", "right")).toBe("b");
    const lowered = paneRects(
      split(
        "horizontal",
        split("vertical", leaf("x"), leaf("y"), 0.8),
        split("vertical", leaf("b"), leaf("c"), 0.3),
      ),
    );
    expect(neighbourPane(lowered, "y", "right")).toBe("c");
  });

  it("returns null at the tab's edge", () => {
    expect(neighbourPane(rects, "a", "left")).toBeNull();
    expect(neighbourPane(rects, "b", "up")).toBeNull();
    expect(neighbourPane(rects, "c", "right")).toBeNull();
  });
});

describe("focusTarget", () => {
  it("moves within the tab before the edge policy applies", () => {
    expect(focusTarget([tab(abc, "a")], 0, "right", "stay", "top")).toEqual({
      tabIndex: 0,
      paneId: "b",
    });
  });

  it("stays at the edge", () => {
    expect(focusTarget([tab(abc, "a")], 0, "left", "stay", "top")).toBeNull();
  });

  it("wraps to the opposite edge, and stays when nothing is across", () => {
    expect(focusTarget([tab(abc, "c")], 0, "right", "wrap", "top")).toEqual({
      tabIndex: 0,
      paneId: "a",
    });
    expect(focusTarget([tab(abc, "c")], 0, "down", "wrap", "top")).toEqual({
      tabIndex: 0,
      paneId: "b",
    });
    expect(focusTarget([tab(abc, "a")], 0, "up", "wrap", "top")).toBeNull();
    expect(focusTarget([tab(leaf("solo"), "solo")], 0, "left", "wrap", "top")).toBeNull();
  });

  it("goes on to the neighbouring tab along the tab list, entering at the near edge", () => {
    const tabs = [tab(leaf("p"), "p", "t1"), tab(abc, "c", "t2"), tab(abc, "a", "t3")];
    expect(focusTarget(tabs, 0, "right", "next-tab", "top")).toEqual({ tabIndex: 1, paneId: "a" });
    expect(focusTarget(tabs, 1, "right", "next-tab", "top")).toEqual({ tabIndex: 2, paneId: "a" });
    expect(focusTarget(tabs, 2, "left", "next-tab", "top")).toEqual({ tabIndex: 1, paneId: "b" });
    expect(focusTarget(tabs, 0, "left", "next-tab", "top")).toBeNull();
    const last = [tab(leaf("p"), "p", "t1"), tab(abc, "c", "t2")];
    expect(focusTarget(last, 1, "right", "next-tab", "top")).toBeNull();
    // Up and down stay inside the tab while the tabs run along the top.
    expect(focusTarget(tabs, 0, "down", "next-tab", "top")).toBeNull();
  });

  it("uses up and down with side tabs, and stops at the first and last tab", () => {
    const tabs = [tab(leaf("p"), "p", "t1"), tab(abc, "a", "t2")];
    expect(focusTarget(tabs, 0, "down", "next-tab", "side")).toEqual({ tabIndex: 1, paneId: "a" });
    expect(focusTarget(tabs, 0, "up", "next-tab", "side")).toBeNull();
    expect(focusTarget(tabs, 0, "right", "next-tab", "side")).toBeNull();
    expect(focusTarget([tab(abc, "c")], 0, "down", "next-tab", "side")).toBeNull();
  });
});
