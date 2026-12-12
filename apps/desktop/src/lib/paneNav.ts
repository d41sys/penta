import type { PaneFocusEdge, SplitPlacement, TabsPosition } from "./appearance";
import type { SplitNode, WorkspaceTab } from "./types";

export type SplitDirection = "horizontal" | "vertical";
export type PaneDirection = "left" | "right" | "up" | "down";

/** A pane's box in its tab, as fractions of the tab (0..1 on both axes). */
export interface PaneRect {
  id: string;
  left: number;
  top: number;
  right: number;
  bottom: number;
}

type Box = Omit<PaneRect, "id">;

const EPS = 1e-6;
const UNIT: Box = { left: 0, top: 0, right: 1, bottom: 1 };

/**
 * Where ⌘D puts a new pane: `right` beside, `below` under, `room` along the focused pane's longer
 * side by its pixel size (wider than tall: beside). `otherWay` (⌘⇧D) turns it a quarter.
 */
export function splitDirection(
  placement: SplitPlacement,
  size: { width: number; height: number } | null,
  otherWay: boolean,
): SplitDirection {
  const along: SplitDirection =
    placement === "right"
      ? "horizontal"
      : placement === "below"
        ? "vertical"
        : size === null || size.width > size.height
          ? "horizontal"
          : "vertical";
  if (!otherWay) {
    return along;
  }
  return along === "horizontal" ? "vertical" : "horizontal";
}

/** Every leaf's box, laid out from the split ratios (gutters left out). */
export function paneRects(node: SplitNode, box: Box = UNIT): PaneRect[] {
  if (node.type === "leaf") {
    return [{ id: node.pane.id, ...box }];
  }
  if (node.direction === "horizontal") {
    const cut = box.left + (box.right - box.left) * node.ratio;
    return [
      ...paneRects(node.first, { ...box, right: cut }),
      ...paneRects(node.second, { ...box, left: cut }),
    ];
  }
  const cut = box.top + (box.bottom - box.top) * node.ratio;
  return [
    ...paneRects(node.first, { ...box, bottom: cut }),
    ...paneRects(node.second, { ...box, top: cut }),
  ];
}

const isHorizontal = (dir: PaneDirection) => dir === "left" || dir === "right";

/** How much `a` and `b` share across the travel axis (negative when they don't meet). */
function crossOverlap(a: Box, b: Box, dir: PaneDirection): number {
  return isHorizontal(dir)
    ? Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top)
    : Math.min(a.right, b.right) - Math.max(a.left, b.left);
}

function crossCenterGap(a: Box, b: Box, dir: PaneDirection): number {
  return isHorizontal(dir)
    ? Math.abs(a.top + a.bottom - b.top - b.bottom) / 2
    : Math.abs(a.left + a.right - b.left - b.right) / 2;
}

/** How far `to` lies beyond `from` in `dir`; null when it isn't beyond it. */
function gapBeyond(from: Box, to: Box, dir: PaneDirection): number | null {
  const gap =
    dir === "right"
      ? to.left - from.right
      : dir === "left"
        ? from.left - to.right
        : dir === "down"
          ? to.top - from.bottom
          : from.top - to.bottom;
  return gap >= -EPS ? gap : null;
}

/** The candidate that scores lowest; ties keep the earlier one. */
function best<T>(items: readonly T[], score: (item: T) => readonly number[]): T | null {
  let pick: T | null = null;
  let pickScore: readonly number[] = [];
  for (const item of items) {
    const s = score(item);
    const lower = s.findIndex((v, i) => Math.abs(v - (pickScore[i] ?? 0)) > EPS);
    if (pick === null || (lower !== -1 && (s[lower] ?? 0) < (pickScore[lower] ?? 0))) {
      pick = item;
      pickScore = s;
    }
  }
  return pick;
}

/** The nearest pane beyond `fromId` in `dir` that shares some of its side; null at the edge. */
export function neighbourPane(
  rects: readonly PaneRect[],
  fromId: string,
  dir: PaneDirection,
): string | null {
  const from = rects.find((r) => r.id === fromId);
  if (!from) {
    return null;
  }
  const candidates = rects.filter(
    (r) => r.id !== fromId && crossOverlap(from, r, dir) > EPS && gapBeyond(from, r, dir) !== null,
  );
  return (
    best(candidates, (r) => [gapBeyond(from, r, dir) ?? 0, crossCenterGap(from, r, dir)])?.id ??
    null
  );
}

/**
 * The pane focus enters when it travels `dir` into this layout from outside it: the one along the
 * edge it comes in by (the left edge when moving right), nearest `ref` across the travel axis.
 */
function enteringPane(rects: readonly PaneRect[], ref: Box, dir: PaneDirection): string | null {
  const entry = (r: PaneRect) =>
    dir === "right" ? r.left : dir === "left" ? -r.right : dir === "down" ? r.top : -r.bottom;
  const overlapping = rects.filter((r) => crossOverlap(ref, r, dir) > EPS);
  const pool = overlapping.length > 0 ? overlapping : rects;
  return best(pool, (r) => [entry(r), crossCenterGap(ref, r, dir)])?.id ?? null;
}

export type FocusTarget = { tabIndex: number; paneId: string };

/**
 * Where moving focus `dir` from the focused pane of `tabs[tabIndex]` lands, or null when it stays.
 * At the tab's edge, `edge` decides: `stay`; `next-tab` goes on to the previous or next tab along
 * the tab list's axis (left/right for tabs on top, up/down for side tabs; the first and last tab
 * stop it); `wrap` comes back in at the tab's opposite edge.
 */
export function focusTarget(
  tabs: readonly WorkspaceTab[],
  tabIndex: number,
  dir: PaneDirection,
  edge: PaneFocusEdge,
  tabsPosition: TabsPosition,
): FocusTarget | null {
  const tab = tabs[tabIndex];
  if (!tab) {
    return null;
  }
  const rects = paneRects(tab.root);
  const from = rects.find((r) => r.id === tab.focusedPaneId);
  if (!from) {
    return null;
  }
  const near = neighbourPane(rects, from.id, dir);
  if (near !== null) {
    return { tabIndex, paneId: near };
  }
  if (edge === "wrap") {
    const wrapped = enteringPane(rects, from, dir);
    return wrapped !== null && wrapped !== from.id ? { tabIndex, paneId: wrapped } : null;
  }
  if (edge === "next-tab" && isHorizontal(dir) === (tabsPosition === "top")) {
    const nextIndex = tabIndex + (dir === "left" || dir === "up" ? -1 : 1);
    const next = tabs[nextIndex];
    const paneId = next ? enteringPane(paneRects(next.root), from, dir) : null;
    return paneId !== null ? { tabIndex: nextIndex, paneId } : null;
  }
  return null;
}
