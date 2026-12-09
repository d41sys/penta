import { describe, expect, it } from "vitest";
import { TspDocument } from "./document";
import type { TspOp } from "./protocol";

const REGIONS: TspOp[] = [
  ["add", "main", "s:1", null, { id: "main", k: "col" }],
  ["add", "dock", "s:1", null, { id: "dock", k: "col" }],
  ["add", "layer", "s:1", null, { id: "layer", k: "col" }],
];

function doc(): TspDocument {
  const d = new TspDocument({ id: "s:1", mode: "inline" });
  expect(d.applyFrame(1, REGIONS)).toEqual([]);
  return d;
}

describe("TspDocument", () => {
  it("rejects bad ops one by one and applies the rest of the frame", () => {
    const d = doc();
    const errors = d.applyFrame(2, [
      ["add", "a", "main", null, { id: "a", k: "text", p: { text: "hi" } }],
      ["add", "b", "main", null, { id: "b", k: "nope" }],
      ["text", "main", "append", "x"],
      ["splice", "a", 1, 5, "y"],
      ["add", "a2", "main", "zz", { id: "a2", k: "text" }],
      ["text", "a", "append", "!"],
    ]);
    expect(errors.map((error) => error.op)).toEqual([1, 2, 3, 4]);
    expect(d.get("a")?.p.text).toBe("hi!");
    expect(d.get("main")?.c).toEqual(["a"]);
  });

  it("refuses to move a node into its own subtree and leaves the tree as it was", () => {
    const d = doc();
    d.applyFrame(2, [
      ["add", "box", "main", null, { id: "box", k: "col", c: [{ id: "inner", k: "col" }] }],
    ]);
    expect(d.applyFrame(3, [["move", "box", "inner", null]])).toHaveLength(1);
    expect(d.get("main")?.c).toEqual(["box"]);
    expect(d.get("box")?.parent).toBe("main");
  });

  it("puts a node back when its move names a missing sibling", () => {
    const d = doc();
    d.applyFrame(2, [
      ["add", "a", "main", null, { id: "a", k: "text" }],
      ["add", "b", "dock", null, { id: "b", k: "text" }],
    ]);
    expect(d.applyFrame(3, [["move", "a", "dock", "ghost"]])).toHaveLength(1);
    expect(d.get("main")?.c).toEqual(["a"]);
    expect(d.get("dock")?.c).toEqual(["b"]);
  });

  it("replaces only the records a frame touched, so unchanged views keep their snapshot", () => {
    const d = doc();
    d.applyFrame(2, [
      ["add", "a", "main", null, { id: "a", k: "text", p: { text: "1" } }],
      ["add", "b", "main", null, { id: "b", k: "text", p: { text: "2" } }],
    ]);
    const before = { a: d.get("a"), b: d.get("b"), main: d.get("main") };
    d.applyFrame(3, [["set", "a", { text: "3", tone: null }]]);
    expect(d.get("a")).not.toBe(before.a);
    expect(d.get("b")).toBe(before.b);
    expect(d.get("main")).toBe(before.main);
  });

  it("deletes a subtree and clears program focus inside it", () => {
    const d = doc();
    d.applyFrame(2, [
      ["add", "card", "main", null, { id: "card", k: "card", c: [{ id: "ed", k: "editor" }] }],
      ["focus", "ed"],
    ]);
    expect(d.meta.focus).toBe("ed");
    d.applyFrame(3, [["del", "card"]]);
    expect(d.get("ed")).toBeUndefined();
    expect(d.meta.focus).toBeNull();
  });

  it("keeps main and drops the live regions when closed with keep", () => {
    const d = doc();
    d.close();
    expect(d.region("main")).toBeDefined();
    expect(d.region("dock")).toBeUndefined();
    expect(d.region("layer")).toBeUndefined();
    expect(d.meta.closed).toBe(true);
  });
});
