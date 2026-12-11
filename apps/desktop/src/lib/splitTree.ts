import type { LeafPane, PaneKind, SplitNode, WorkspaceTab } from "./types";

export const PANE_CATALOG: Array<{
  kind: PaneKind;
  title: string;
  shortcut?: string;
  desc: string;
}> = [
  { kind: "terminal", title: "Terminal", shortcut: "⌘T", desc: "Interactive native OS terminal" },
  {
    kind: "history",
    title: "HTTP History",
    shortcut: "⌘1",
    desc: "Captured proxy traffic & FTS5 search",
  },
  {
    kind: "intercept",
    title: "Intercept",
    shortcut: "⌘2",
    desc: "Live request pause, rewrite rules, WebSockets",
  },
  {
    kind: "websockets",
    title: "WebSockets",
    desc: "Connections & frames, frame intercept, match & replace, WebSocket Repeater",
  },
  {
    kind: "repeater",
    title: "Repeater",
    shortcut: "⌘3",
    desc: "DNS-pinned replay, Role Diff, Tier-0 probe",
  },
  {
    kind: "decoder",
    title: "Decoder & JWT",
    desc: "Multi-step encoder/decoder, SHA-256/HMAC, JWT inspector",
  },
  {
    kind: "intruder",
    title: "Intruder",
    desc: "Scope-gated parameterized batch replay & anomaly table",
  },
  {
    kind: "comparer",
    title: "Comparer",
    desc: "Line, word and byte diff across traffic or text",
  },
  {
    kind: "sequencer",
    title: "Sequencer",
    desc: "Capture tokens live or paste them; FIPS tests and entropy verdict",
  },
  {
    kind: "logger",
    title: "Logger",
    desc: "Every request from every tool as it is recorded",
  },
  {
    kind: "sitemap",
    title: "Site Map",
    desc: "Host and path tree of recorded traffic, scope rules",
  },
  {
    kind: "scans",
    title: "Scans",
    desc: "Crawl, active audit, API and content discovery tasks with live issues",
  },
  {
    kind: "authz",
    title: "Authorization",
    desc: "Replay requests as other users and without a session; flag broken access control",
  },
  {
    kind: "poc",
    title: "CSRF & Clickjacking PoC",
    desc: "Generate, edit and test PoC pages from captured requests",
  },
  {
    kind: "organizer",
    title: "Organizer",
    desc: "Stashed requests in named collections, with status and notes",
  },
  {
    kind: "collaborator",
    title: "Collaborator",
    desc: "Callback catcher: payload identifiers and out-of-band interactions",
  },
  {
    kind: "sessions",
    title: "Session Handling",
    desc: "Ordered rules that keep scanner, intruder, repeater and sequencer requests logged in",
  },
  {
    kind: "findings",
    title: "Findings",
    shortcut: "⌘4",
    desc: "Verified vulnerabilities, Passive Scan, PoE triage, exports",
  },
  {
    kind: "graph",
    title: "Attack Graph",
    shortcut: "⌘5",
    desc: "Asset graph, Site Map, DSL search, API & scan import",
  },
  { kind: "agent", title: "Agent", shortcut: "⌘6", desc: "Mentor, Autonomous loop, ACP bridge" },
  {
    kind: "workflows",
    title: "Workflows & Suites",
    desc: "12 canonical DAG workflows across 6 suites, penta-bench & PQC CBOM",
  },
  {
    kind: "protect",
    title: "Protect & Vault",
    desc: "Posture review, secret/PII gate, export redaction, honeytokens & remediation",
  },
  {
    kind: "dashboard",
    title: "Analytics & Logs",
    desc: "Workspace metrics, LLM telemetry, audit log, goals & RSI",
  },
  {
    kind: "tools",
    title: "Tools & Guides",
    shortcut: "⌘7",
    desc: "Local $PATH tools, guides, and Remote MCP runner",
  },
  {
    kind: "extensions",
    title: "Extensions",
    desc: "Luau script library and custom YAML checks over saved history",
  },
  {
    kind: "notes",
    title: "Notes & Files",
    shortcut: "⌘8",
    desc: "Markdown notes, files, security pack & playbooks",
  },
  {
    kind: "settings",
    title: "Settings",
    shortcut: "⌘,",
    desc: "Scope, Vault, Noise Governor, LLM pool, Alerts, i18n",
  },
];

export function countLeaves(node: SplitNode): number {
  if (node.type === "leaf") {
    return 1;
  }
  return countLeaves(node.first) + countLeaves(node.second);
}

export function listLeaves(node: SplitNode): LeafPane[] {
  if (node.type === "leaf") {
    return [node.pane];
  }
  return [...listLeaves(node.first), ...listLeaves(node.second)];
}

export function findFirstTerminalId(node: SplitNode): string | null {
  return findLeafByKind(node, "terminal")?.id ?? null;
}

export function findLeafByKind(node: SplitNode, kind: PaneKind): LeafPane | null {
  for (const leaf of listLeaves(node)) {
    if (leaf.kind === kind) {
      return leaf;
    }
  }
  return null;
}

export function splitLeaf(
  node: SplitNode,
  targetPaneId: string,
  direction: "horizontal" | "vertical",
  newPane: LeafPane,
): SplitNode {
  if (node.type === "leaf") {
    if (node.pane.id === targetPaneId) {
      return {
        type: "split",
        id: newSplitId(),
        direction,
        ratio: 0.5,
        first: node,
        second: { type: "leaf", pane: newPane },
      };
    }
    return node;
  }
  return {
    ...node,
    first: splitLeaf(node.first, targetPaneId, direction, newPane),
    second: splitLeaf(node.second, targetPaneId, direction, newPane),
  };
}

export function closeLeaf(node: SplitNode, targetPaneId: string): SplitNode | null {
  if (node.type === "leaf") {
    return node.pane.id === targetPaneId ? null : node;
  }
  const nextFirst = closeLeaf(node.first, targetPaneId);
  const nextSecond = closeLeaf(node.second, targetPaneId);
  if (!nextFirst) {
    return nextSecond;
  }
  if (!nextSecond) {
    return nextFirst;
  }
  if (nextFirst === node.first && nextSecond === node.second) {
    return node;
  }
  return { ...node, first: nextFirst, second: nextSecond };
}

export function updateRatio(node: SplitNode, splitId: string, ratio: number): SplitNode {
  if (node.type === "leaf") {
    return node;
  }
  const clamped = Math.max(0.2, Math.min(0.8, ratio));
  if (node.id === splitId) {
    return { ...node, ratio: clamped };
  }
  return {
    ...node,
    first: updateRatio(node.first, splitId, clamped),
    second: updateRatio(node.second, splitId, clamped),
  };
}

function newSplitId(): string {
  return `split-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
}

/** Where a dragged pane lands on another: beside one of its edges, or in its place. */
export type DropZone = "left" | "right" | "top" | "bottom" | "center";
type EdgeZone = Exclude<DropZone, "center">;

/**
 * The zone a pointer at (`x`, `y`) picks over a pane: the middle swaps (when `center` allows it),
 * elsewhere the nearest edge.
 */
export function dropZoneAt(
  rect: { left: number; top: number; width: number; height: number },
  x: number,
  y: number,
  center = true,
): DropZone {
  const rx = rect.width > 0 ? (x - rect.left) / rect.width : 0.5;
  const ry = rect.height > 0 ? (y - rect.top) / rect.height : 0.5;
  if (center && Math.abs(rx - 0.5) < 0.2 && Math.abs(ry - 0.5) < 0.2) {
    return "center";
  }
  const edges: [EdgeZone, number][] = [
    ["left", rx],
    ["right", 1 - rx],
    ["top", ry],
    ["bottom", 1 - ry],
  ];
  return edges.reduce((best, edge) => (edge[1] < best[1] ? edge : best))[0];
}

/** The part of the target pane a drop on `zone` fills, in percent of the pane. */
export function dropPreviewBox(zone: DropZone): {
  left: number;
  top: number;
  width: number;
  height: number;
} {
  switch (zone) {
    case "left":
      return { left: 0, top: 0, width: 50, height: 100 };
    case "right":
      return { left: 50, top: 0, width: 50, height: 100 };
    case "top":
      return { left: 0, top: 0, width: 100, height: 50 };
    case "bottom":
      return { left: 0, top: 50, width: 100, height: 50 };
    case "center":
      return { left: 0, top: 0, width: 100, height: 100 };
  }
}

/** Puts `node` beside the pane `targetPaneId`, on its `zone` side, splitting that pane in half. */
export function insertBeside(
  root: SplitNode,
  targetPaneId: string,
  zone: EdgeZone,
  node: SplitNode,
): SplitNode {
  if (root.type === "leaf") {
    if (root.pane.id !== targetPaneId) {
      return root;
    }
    const before = zone === "left" || zone === "top";
    return {
      type: "split",
      id: newSplitId(),
      direction: zone === "left" || zone === "right" ? "horizontal" : "vertical",
      ratio: 0.5,
      first: before ? node : root,
      second: before ? root : node,
    };
  }
  const first = insertBeside(root.first, targetPaneId, zone, node);
  const second = insertBeside(root.second, targetPaneId, zone, node);
  return first === root.first && second === root.second ? root : { ...root, first, second };
}

/** Trades the places of two panes; the splits around them stay as they are. */
export function swapPanes(root: SplitNode, a: string, b: string): SplitNode {
  const leaves = listLeaves(root);
  const paneA = leaves.find((p) => p.id === a);
  const paneB = leaves.find((p) => p.id === b);
  if (!paneA || !paneB || a === b) {
    return root;
  }
  const swap = (node: SplitNode): SplitNode => {
    if (node.type === "leaf") {
      if (node.pane.id === a) return { type: "leaf", pane: paneB };
      if (node.pane.id === b) return { type: "leaf", pane: paneA };
      return node;
    }
    return { ...node, first: swap(node.first), second: swap(node.second) };
  };
  return swap(root);
}

/**
 * Drops pane `paneId` on pane `targetPaneId`: the middle swaps the two, an edge moves the pane
 * beside the target (its old place closes up). Unknown panes or a drop on itself change nothing.
 */
export function movePane(
  root: SplitNode,
  paneId: string,
  targetPaneId: string,
  zone: DropZone,
): SplitNode {
  if (paneId === targetPaneId) {
    return root;
  }
  if (zone === "center") {
    return swapPanes(root, paneId, targetPaneId);
  }
  const pane = listLeaves(root).find((p) => p.id === paneId);
  const rest = closeLeaf(root, paneId);
  if (!pane || !rest || !listLeaves(rest).some((p) => p.id === targetPaneId)) {
    return root;
  }
  return insertBeside(rest, targetPaneId, zone, { type: "leaf", pane });
}

/** What is being dragged: one pane (by its header), or a whole tab (by its tab) when no `paneId`. */
export interface DragSource {
  tabId: string;
  paneId?: string;
}

/** Where it is dropped: on a pane's edge or middle, or on the tab strip (a tab of its own). */
export type DropTarget =
  | { kind: "pane"; tabId: string; paneId: string; zone: DropZone }
  | { kind: "new-tab" };

/**
 * The tabs after a drop, and the tab to show: a pane moves within its tab or into another (its
 * old tab closes when it empties), a tab's whole layout merges beside a pane of another tab, and a
 * pane dropped on the tab strip gets a tab of its own (`newTabId`). Null when nothing would change.
 */
export function applyDrop(
  tabs: readonly WorkspaceTab[],
  source: DragSource,
  target: DropTarget,
  newTabId: string,
): { tabs: WorkspaceTab[]; activeTabId: string } | null {
  const from = tabs.find((t) => t.id === source.tabId);
  const moved =
    from && source.paneId ? listLeaves(from.root).find((p) => p.id === source.paneId) : undefined;
  if (!from || (source.paneId && !moved)) {
    return null;
  }
  const rest = moved ? closeLeaf(from.root, moved.id) : null;
  const shrunk = (): WorkspaceTab[] => {
    if (!rest) {
      return [];
    }
    const left = listLeaves(rest);
    const keepsFocus = left.some((p) => p.id === from.focusedPaneId);
    return [
      { ...from, root: rest, focusedPaneId: keepsFocus ? from.focusedPaneId : (left[0]?.id ?? "") },
    ];
  };

  if (target.kind === "new-tab") {
    if (!moved || !rest) {
      return null;
    }
    const own: WorkspaceTab = {
      id: newTabId,
      root: { type: "leaf", pane: moved },
      focusedPaneId: moved.id,
    };
    return {
      tabs: [...tabs.flatMap((t) => (t === from ? shrunk() : [t])), own],
      activeTabId: newTabId,
    };
  }

  const to = tabs.find((t) => t.id === target.tabId);
  if (!to) {
    return null;
  }
  if (to === from) {
    if (!moved) {
      return null;
    }
    const root = movePane(from.root, moved.id, target.paneId, target.zone);
    return root === from.root
      ? null
      : {
          tabs: tabs.map((t) => (t === from ? { ...t, root, focusedPaneId: moved.id } : t)),
          activeTabId: from.id,
        };
  }
  if (target.zone === "center" || !listLeaves(to.root).some((p) => p.id === target.paneId)) {
    return null;
  }
  const node: SplitNode = moved ? { type: "leaf", pane: moved } : from.root;
  const merged: WorkspaceTab = {
    ...to,
    root: insertBeside(to.root, target.paneId, target.zone, node),
    focusedPaneId: moved?.id ?? from.focusedPaneId,
  };
  return {
    tabs: tabs.flatMap((t) => (t === from ? shrunk() : t === to ? [merged] : [t])),
    activeTabId: to.id,
  };
}

export function tabDisplayTitle(root: SplitNode): string {
  const leaves = listLeaves(root);
  if (leaves.length === 1 && leaves[0]) {
    return leaves[0].title;
  }
  if (leaves.length === 2 && leaves[0] && leaves[1]) {
    return `${leaves[0].title} · ${leaves[1].title}`;
  }
  return `${leaves[0]?.title ?? "workspace"} +${leaves.length - 1}`;
}
