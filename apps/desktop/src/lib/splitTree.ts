import type { LeafPane, PaneKind, SplitNode } from "./types";

export const PANE_CATALOG: Array<{
  kind: PaneKind;
  title: string;
  shortcut?: string;
  desc: string;
}> = [
  { kind: "terminal", title: "Shell", shortcut: "⌘T", desc: "Interactive native OS terminal" },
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
    kind: "repeater",
    title: "Repeater",
    shortcut: "⌘3",
    desc: "DNS-pinned replay, Role Diff, Tier-0 probe",
  },
  {
    kind: "findings",
    title: "Findings",
    shortcut: "⌘4",
    desc: "Verified vulnerabilities, PoCs, SARIF/MD export",
  },
  {
    kind: "graph",
    title: "Attack Graph",
    shortcut: "⌘5",
    desc: "Asset & Exploration dependency graphs",
  },
  { kind: "agent", title: "Agent", shortcut: "⌘6", desc: "Mentor, Autonomous loop, ACP bridge" },
  {
    kind: "tools",
    title: "Tools & Guides",
    shortcut: "⌘7",
    desc: "Local $PATH tools & usage guides",
  },
  { kind: "notes", title: "Notes", shortcut: "⌘8", desc: "Engagement Markdown notes" },
  {
    kind: "settings",
    title: "Settings",
    shortcut: "⌘,",
    desc: "Scope allowlist, Vault, LLM, BLAKE3",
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
        id: `split-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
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
