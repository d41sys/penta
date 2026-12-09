import type { LeafPane, PaneKind, SplitNode } from "./types";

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
