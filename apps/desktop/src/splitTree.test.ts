import { describe, expect, it } from "vitest";
import {
  closeLeaf,
  countLeaves,
  findFirstTerminalId,
  findLeafByKind,
  listLeaves,
  PANE_CATALOG,
  splitLeaf,
  tabDisplayTitle,
  updateRatio,
} from "./lib/splitTree";
import type { LeafPane, PaneKind, SplitNode } from "./lib/types";

// A Record keyed by PaneKind fails typecheck when a new kind is not listed here.
const PANE_KINDS: Record<PaneKind, true> = {
  terminal: true,
  history: true,
  intercept: true,
  websockets: true,
  repeater: true,
  decoder: true,
  intruder: true,
  comparer: true,
  sequencer: true,
  logger: true,
  sitemap: true,
  scans: true,
  authz: true,
  findings: true,
  graph: true,
  agent: true,
  workflows: true,
  protect: true,
  dashboard: true,
  tools: true,
  notes: true,
  settings: true,
  poc: true,
  organizer: true,
  collaborator: true,
  sessions: true,
  extensions: true,
};
const ALL_PANE_KINDS = Object.keys(PANE_KINDS) as PaneKind[];

function leaf(id: string, kind: PaneKind, title: string): SplitNode {
  return { type: "leaf", pane: { id, kind, title } };
}

describe("splitTree layout primitives", () => {
  it("covers every PaneKind in PANE_CATALOG without duplicates", () => {
    const catalogKinds = PANE_CATALOG.map((entry) => entry.kind);
    expect(new Set(catalogKinds).size).toBe(ALL_PANE_KINDS.length);
    for (const kind of ALL_PANE_KINDS) {
      const entry = PANE_CATALOG.find((item) => item.kind === kind);
      expect(entry, `missing PANE_CATALOG entry for ${kind}`).toBeDefined();
      expect(entry?.title.trim().length).toBeGreaterThan(0);
      expect(entry?.desc.trim().length).toBeGreaterThan(0);
    }
  });

  it("clamps updateRatio strictly to [0.2, 0.8] across nested splits", () => {
    const nested: SplitNode = {
      type: "split",
      id: "root-split",
      direction: "horizontal",
      ratio: 0.5,
      first: leaf("shell-1", "terminal", "zsh 1"),
      second: {
        type: "split",
        id: "child-split",
        direction: "vertical",
        ratio: 0.5,
        first: leaf("findings-1", "findings", "Findings"),
        second: leaf("protect-1", "protect", "Protect & Vault"),
      },
    };

    const tooSmall = updateRatio(nested, "root-split", 0.02);
    expect(tooSmall.type).toBe("split");
    if (tooSmall.type === "split") {
      expect(tooSmall.ratio).toBe(0.2);
    }

    const tooLarge = updateRatio(nested, "child-split", 0.99);
    expect(tooLarge.type).toBe("split");
    if (tooLarge.type === "split" && tooLarge.second.type === "split") {
      expect(tooLarge.second.ratio).toBe(0.8);
    }

    const valid = updateRatio(nested, "child-split", 0.65);
    if (valid.type === "split" && valid.second.type === "split") {
      expect(valid.second.ratio).toBe(0.65);
    }

    const single = leaf("only", "terminal", "zsh 1");
    expect(updateRatio(single, "missing", 0.7)).toBe(single);
  });

  it("formats tabDisplayTitle for 1, 2, and 3+ leaves", () => {
    const one = leaf("shell-1", "terminal", "zsh 1");
    expect(tabDisplayTitle(one)).toBe("zsh 1");

    const two = splitLeaf(one, "shell-1", "horizontal", {
      id: "wf-1",
      kind: "workflows",
      title: "Workflows & Suites",
    });
    expect(tabDisplayTitle(two)).toBe("zsh 1 · Workflows & Suites");

    const three = splitLeaf(two, "wf-1", "vertical", {
      id: "pr-1",
      kind: "protect",
      title: "Protect & Vault",
    });
    expect(tabDisplayTitle(three)).toBe("zsh 1 +2");
  });

  it("finds the first terminal leaf across nested trees and returns null when absent", () => {
    const noTerminal: SplitNode = {
      type: "split",
      id: "s-1",
      direction: "horizontal",
      ratio: 0.5,
      first: leaf("f-1", "findings", "Findings"),
      second: leaf("p-1", "protect", "Protect & Vault"),
    };
    expect(findFirstTerminalId(noTerminal)).toBeNull();

    const nestedTerminal = splitLeaf(noTerminal, "p-1", "vertical", {
      id: "shell-9",
      kind: "terminal",
      title: "zsh 9",
    });
    expect(findFirstTerminalId(nestedTerminal)).toBe("shell-9");
  });

  it("handles closing the last leaf, non-existent leaves, and multi-level nested splits", () => {
    const root = leaf("shell-1", "terminal", "zsh 1");
    expect(closeLeaf(root, "shell-1")).toBeNull();

    const p2: LeafPane = { id: "wf-2", kind: "workflows", title: "Workflows & Suites" };
    const p3: LeafPane = { id: "pr-3", kind: "protect", title: "Protect & Vault" };
    const p4: LeafPane = { id: "fn-4", kind: "findings", title: "Findings" };

    const tree2 = splitLeaf(root, "shell-1", "horizontal", p2);
    const tree3 = splitLeaf(tree2, "wf-2", "vertical", p3);
    const tree4 = splitLeaf(tree3, "pr-3", "horizontal", p4);

    expect(countLeaves(tree4)).toBe(4);
    expect(listLeaves(tree4).map((l) => l.id)).toEqual(["shell-1", "wf-2", "pr-3", "fn-4"]);

    // Closing an unknown pane preserves tree identity
    expect(closeLeaf(tree4, "does-not-exist")).toBe(tree4);

    // Closing nested leaves collapses parent split nodes cleanly
    const afterClose3 = closeLeaf(tree4, "pr-3");
    expect(afterClose3).not.toBeNull();
    if (afterClose3) {
      expect(countLeaves(afterClose3)).toBe(3);
      expect(findLeafByKind(afterClose3, "protect")).toBeNull();
      expect(findLeafByKind(afterClose3, "findings")?.id).toBe("fn-4");
      expect(listLeaves(afterClose3).map((l) => l.id)).toEqual(["shell-1", "wf-2", "fn-4"]);
    }
  });
});
