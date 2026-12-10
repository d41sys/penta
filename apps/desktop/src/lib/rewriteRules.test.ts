import { describe, expect, it } from "vitest";
import {
  draftFromRule,
  EMPTY_REWRITE_DRAFT,
  moveRewriteRule,
  ruleFromDraft,
  sortRewriteRules,
} from "./rewriteRules";
import type { RewriteRuleItem } from "./types";

const rule = (id: string, priority: number): RewriteRuleItem => ({
  id,
  name: id,
  enabled: true,
  priority,
  phase: "request",
  matcher: {},
  actions: [{ kind: "remove_header", name: "X-Debug" }],
});

describe("moveRewriteRule", () => {
  const rules = [rule("c", 30), rule("a", 10), rule("b", 20)];

  it("swaps with the neighbour and returns only rules whose priority changed", () => {
    const changed = moveRewriteRule(rules, "c", -1);
    expect(changed.map((r) => [r.id, r.priority])).toEqual([
      ["c", 20],
      ["b", 30],
    ]);
    const merged = rules.map((r) => changed.find((c) => c.id === r.id) ?? r);
    expect(sortRewriteRules(merged).map((r) => r.id)).toEqual(["a", "c", "b"]);
  });

  it("does nothing past either end", () => {
    expect(moveRewriteRule(rules, "a", -1)).toEqual([]);
    expect(moveRewriteRule(rules, "c", 1)).toEqual([]);
  });

  it("renumbers tied or sparse priorities into a strict order", () => {
    const tied = [rule("x", 100), rule("y", 100), rule("z", 500)];
    const changed = moveRewriteRule(tied, "z", -1);
    const merged = tied.map((r) => changed.find((c) => c.id === r.id) ?? r);
    expect(sortRewriteRules(merged).map((r) => [r.id, r.priority])).toEqual([
      ["x", 10],
      ["z", 20],
      ["y", 30],
    ]);
  });
});

describe("ruleFromDraft", () => {
  it("keeps id and priority when editing and round-trips through the draft", () => {
    const saved: RewriteRuleItem = {
      ...rule("r1", 40),
      phase: "response",
      matcher: { host_regex: "api\\.test", status_code: 200 },
      actions: [
        { kind: "replace_header_regex", pattern: "^Server:.*$", replacement: "", literal: false },
      ],
    };
    expect(ruleFromDraft(draftFromRule(saved), [saved], "new-id")).toEqual({
      ...saved,
      matcher: { host_regex: "api\\.test", status_code: 200 },
    });
  });

  it("puts a new rule last and rejects a bad status matcher", () => {
    const draft = {
      ...EMPTY_REWRITE_DRAFT,
      name: "Literal",
      kind: "replace_body_regex" as const,
      target: "a.b",
      value: "x",
      literal: true,
    };
    const created = ruleFromDraft(draft, [rule("a", 10), rule("b", 70)], "n1");
    expect(created.priority).toBe(80);
    expect(created.actions[0]).toEqual({
      kind: "replace_body_regex",
      pattern: "a.b",
      replacement: "x",
      literal: true,
    });
    expect(() => ruleFromDraft({ ...draft, statusCode: "abc" }, [], "n2")).toThrow(
      /Status matcher/,
    );
  });
});
