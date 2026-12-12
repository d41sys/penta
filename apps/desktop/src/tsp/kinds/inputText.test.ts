import { describe, expect, it } from "vitest";
import {
  buildRuns,
  clampOffset,
  type DomNodeLike,
  domPointOfOffset,
  lineRange,
  markdownMarks,
  offsetOfDomPoint,
  snapToAtoms,
  widenToAtoms,
  wordRange,
} from "./inputText";

interface FakeNode extends DomNodeLike {
  parentNode: FakeNode | null;
  childNodes: FakeNode[];
}

/** The node's only text child. */
function inner(node: FakeNode): FakeNode {
  const [child] = node.childNodes;
  if (!child) throw new Error("no text child");
  return child;
}

function text(value: string): FakeNode {
  return { nodeType: 3, parentNode: null, childNodes: [], textContent: value };
}

function el(attrs: Record<string, string>, ...kids: FakeNode[]): FakeNode {
  const node: FakeNode = {
    nodeType: 1,
    parentNode: null,
    childNodes: kids,
    get textContent() {
      return kids.map((kid) => kid.textContent ?? "").join("");
    },
    getAttribute: (name: string) => attrs[name] ?? null,
  };
  for (const kid of kids) kid.parentNode = node;
  return node;
}

/** A field drawing "ab\ncd" with a prompt, a gutter, the caret at 1 and a hint at line 0's end. */
function field() {
  const runA = el({ "data-o": "0" }, text("a"));
  const caret = el({ "data-at": "1" });
  const runB = el({ "data-o": "1" }, text("b"));
  const virt = el({ "data-at": "2" }, text(" ◀ hint"));
  const newline = el({ "data-o": "2" }, text("\n"));
  const gutter1 = el({ "data-at": "3" }, text("2 "));
  const runCd = el({ "data-o": "3" }, text("cd"));
  const prompt = el({ "data-at": "0" }, text("› "));
  const flow0 = el({}, prompt, runA, caret, runB, virt, newline);
  const line0 = el({}, el({ "data-at": "0" }, text("1 ")), flow0);
  const flow1 = el({}, runCd);
  const line1 = el({}, gutter1, flow1);
  const root = el({}, line0, line1);
  return { root, runB, runCd, virt, prompt, flow0, flow1, gutter1 };
}

describe("offsetOfDomPoint", () => {
  it("maps a point in a run's text to the run's offset plus the point", () => {
    const f = field();
    expect(offsetOfDomPoint(f.root, inner(f.runCd), 1)).toBe(4);
    expect(offsetOfDomPoint(f.root, inner(f.runB), 1)).toBe(2);
  });

  it("maps a point in a part that is not text to where the part stands", () => {
    const f = field();
    expect(offsetOfDomPoint(f.root, inner(f.prompt), 1)).toBe(0);
    expect(offsetOfDomPoint(f.root, inner(f.virt), 3)).toBe(2);
    expect(offsetOfDomPoint(f.root, inner(f.gutter1), 1)).toBe(3);
  });

  it("maps a point between children to the next child's start, else the last's end", () => {
    const f = field();
    expect(offsetOfDomPoint(f.root, f.flow0, 1)).toBe(0);
    expect(offsetOfDomPoint(f.root, f.flow1, 1)).toBe(5);
    expect(offsetOfDomPoint(f.root, f.runCd, 1)).toBe(5);
  });

  it("rejects a point outside the root", () => {
    const f = field();
    expect(offsetOfDomPoint(f.root, text("x"), 0)).toBeNull();
  });
});

describe("domPointOfOffset", () => {
  it("puts a boundary offset at the start of the later run and the end at the last run", () => {
    const f = field();
    expect(domPointOfOffset(f.root, 1)).toEqual({ node: inner(f.runB), offset: 0 });
    expect(domPointOfOffset(f.root, 4)).toEqual({ node: inner(f.runCd), offset: 1 });
    expect(domPointOfOffset(f.root, 5)).toEqual({ node: inner(f.runCd), offset: 2 });
  });

  it("round-trips with offsetOfDomPoint for every offset", () => {
    const f = field();
    for (let at = 0; at <= 5; at += 1) {
      const point = domPointOfOffset(f.root, at);
      expect(point).not.toBeNull();
      if (point) expect(offsetOfDomPoint(f.root, point.node, point.offset)).toBe(at);
    }
  });
});

describe("buildRuns", () => {
  it("covers the text without gaps, cut at marks, cuts and around line breaks", () => {
    const value = "hello\nworld";
    const runs = buildRuns(value, [{ from: 2, to: 8, cls: "sel" }], [4]);
    expect(runs.map((run) => [run.from, run.to])).toEqual([
      [0, 2],
      [2, 4],
      [4, 5],
      [5, 6],
      [6, 8],
      [8, 11],
    ]);
    expect(runs.map((run) => run.marks.length)).toEqual([0, 1, 1, 1, 1, 0]);
  });

  it("clamps marks to the text and drops empty ones", () => {
    const runs = buildRuns(
      "abc",
      [
        { from: 2, to: 99 },
        { from: 1, to: 1 },
      ],
      [],
    );
    expect(runs.map((run) => [run.from, run.to, run.marks.length])).toEqual([
      [0, 2, 0],
      [2, 3, 1],
    ]);
  });
});

describe("offsets", () => {
  it("rounds an offset inside a surrogate pair down and clamps past the end", () => {
    const value = "a😀b";
    expect(clampOffset(value, 2)).toBe(1);
    expect(clampOffset(value, 3)).toBe(3);
    expect(clampOffset(value, 99)).toBe(4);
    expect(clampOffset(value, undefined)).toBe(4);
  });

  it("selects the word under a double click, or the word just before a space", () => {
    expect(wordRange("ship the notes", 6)).toEqual([5, 8]);
    expect(wordRange("ship the notes", 8)).toEqual([5, 8]);
    expect(lineRange("one\ntwo\nthree", 5)).toEqual([4, 7]);
  });

  it("snaps the caret out of an atom and widens a selection over it", () => {
    const atoms = [{ from: 4, to: 10 }];
    expect(snapToAtoms(5, atoms)).toBe(4);
    expect(snapToAtoms(8, atoms)).toBe(10);
    expect(snapToAtoms(8, atoms, -1)).toBe(4);
    expect(widenToAtoms(2, 6, atoms)).toEqual([2, 10]);
  });
});

describe("markdownMarks", () => {
  const classesAt = (value: string, at: number) =>
    markdownMarks(value)
      .filter((mark) => mark.from <= at && mark.to > at)
      .map((mark) => mark.cls)
      .join(" ");

  it("styles inline syntax in place and dims its markers", () => {
    const value = "a **bold** and `x*y*` *em*";
    expect(classesAt(value, 2)).toContain("md-mark");
    expect(classesAt(value, 4)).toBe("md-strong");
    expect(classesAt(value, 17)).toBe("md-code");
    expect(classesAt(value, 23)).toBe("md-em");
  });

  it("marks headings, quotes and fenced code by line", () => {
    const value = "# Title\n> said\n```\ncode\n```\nafter";
    expect(classesAt(value, 3)).toBe("md-h md-h1");
    expect(classesAt(value, 10)).toBe("md-quote");
    expect(classesAt(value, 20)).toBe("md-pre");
    expect(classesAt(value, 30)).toBe("");
  });
});
