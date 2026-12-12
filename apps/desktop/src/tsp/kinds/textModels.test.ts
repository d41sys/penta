import { describe, expect, it } from "vitest";
import { codeRows, lineEms, parseMarks } from "./codeModel";
import { diffModel, splitRows, wordDiff } from "./diffModel";
import { highlightLines, rangesToLines } from "./highlight";
import { markRuns, parseBlocks, pathRuns, Slugger } from "./mdparse";
import { cutSpans, fitSpans } from "./textFit";

const texts = (runs: ReadonlyArray<{ t: string }>) => runs.map((run) => run.t);

describe("markRuns", () => {
  it("draws a ranged mark over the text its source range produced", () => {
    // The source `**@bob** hi` renders as the value `@bob hi`; the mark covers source 2..6.
    const runs = markRuns("@bob", "@bob", 2, [{ t: "@bob", s: "accent", from: 2, to: 6 }]);
    expect(runs).toEqual([{ t: "@bob", mark: { t: "@bob", s: "accent", from: 2, to: 6 } }]);
  });

  it("maps ranged marks through escapes in the source", () => {
    const runs = markRuns("a*b c", "a\\*b c", 0, [{ t: "c", from: 5, to: 6 }]);
    expect(texts(runs)).toEqual(["a*b ", "c"]);
  });

  it("matches literal marks, earliest first and the longest on a tie", () => {
    const runs = markRuns("ping @al and @alice", "ping @al and @alice", 0, [
      { t: "@al" },
      { t: "@alice" },
    ]);
    expect(runs.map((run) => [run.t, Boolean(run.mark)])).toEqual([
      ["ping ", false],
      ["@al", true],
      [" and ", false],
      ["@alice", true],
    ]);
  });
});

describe("parseBlocks", () => {
  it("keeps settled blocks when text is appended", () => {
    const first = parseBlocks("# Title\n\nOne para.\n\nTwo", false);
    const next = parseBlocks("# Title\n\nOne para.\n\nTwo more", false, first);
    expect(next.blocks[0]).toBe(first.blocks[0]);
    expect(next.blocks[1]).toBe(first.blocks[1]);
    expect(next.blocks).toHaveLength(3);
  });

  it("reparses everything when a link definition appears", () => {
    const first = parseBlocks("See [docs].\n\nMore", false);
    const next = parseBlocks("See [docs].\n\nMore\n\n[docs]: https://example.com", false, first);
    const para = next.blocks[0]?.node;
    expect(para?.type).toBe("paragraph");
    expect(JSON.stringify(para)).toContain("linkReference");
    expect(next.blocks[0]).not.toBe(first.blocks[0]);
  });
});

describe("pathRuns", () => {
  it("finds file paths with positions and skips plain words", () => {
    const runs = pathRuns("Edit crates/x/y.rs:10-20 or a.ts#L4, not ui.now or and/or.");
    expect(runs.filter((run) => run.path).map((run) => run.t)).toEqual([
      "crates/x/y.rs:10-20",
      "a.ts#L4",
    ]);
  });
});

describe("Slugger", () => {
  it("numbers repeated headings", () => {
    const slugger = new Slugger();
    expect([slugger.slug("Set up!"), slugger.slug("Set up"), slugger.slug("Set up")]).toEqual([
      "h-set-up",
      "h-set-up-1",
      "h-set-up-2",
    ]);
  });
});

describe("rangesToLines", () => {
  it("breaks a line once when a token ends at the line break", () => {
    const text = "a // c\nb";
    const lines = rangesToLines(text, [{ from: 2, to: 6, tk: "comment" }]);
    expect(lines.map((line) => line.map((run) => run.t).join(""))).toEqual(["a // c", "b"]);
  });

  it("highlights each line of a fence", () => {
    const lines = highlightLines("const x = 1; // c\nlet y = 2;", "ts");
    expect(lines).toHaveLength(2);
    expect(lines[0]?.some((run) => run.tk === "keyword" && run.t === "const")).toBe(true);
  });
});

describe("code rows", () => {
  it("adds gap rows between non-consecutive numbers except between two matches", () => {
    const marks = parseMarks([{ line: 10, tone: "accent" }, { line: 11 }]);
    const model = codeRows(4, 1, [3, 10, 11, 40], marks, []);
    expect(model.rows.map((row) => row.kind)).toEqual([
      "line",
      "gap",
      "line",
      "line",
      "gap",
      "line",
    ]);
  });

  it("folds a range of lines into one row", () => {
    const model = codeRows(5, 1, undefined, new Map(), [{ from: 2, to: 4 }]);
    expect(model.rows).toEqual([
      { kind: "line", index: 0 },
      { kind: "fold", fold: { from: 2, to: 4 }, indexes: [1, 2, 3] },
      { kind: "line", index: 4 },
    ]);
  });

  it("converts UTF-8 byte ranges to string offsets", () => {
    // "é" is two bytes, "😀" four bytes and two UTF-16 units.
    expect(lineEms("é😀x", [[2, 6]])).toEqual([[1, 3]]);
    expect(lineEms("é😀x", [[6, 7]])).toEqual([[3, 4]]);
  });
});

describe("diffModel", () => {
  it("numbers unified hunks and pairs changed words", () => {
    const model = diffModel("@@ -3,2 +3,2 @@ fn\n-let a = 1;\n+let a = 2;\n ctx", undefined);
    const lines = model.hunks[0]?.lines ?? [];
    expect(lines.map((line) => [line.kind, line.old, line.new])).toEqual([
      ["del", 3, undefined],
      ["add", undefined, 3],
      ["ctx", 4, 4],
    ]);
    expect(model.hunks[0]?.fn).toBe("fn");
    expect(lines[0]?.em).toEqual([[8, 9]]);
  });

  it("reads omp's compact diff with its elisions as separate hunks", () => {
    const model = diffModel("-12|a = 1\n+12|a = 2\n 13|b\n…\n-40|old()\n+40|new()", undefined);
    expect(model.hunks).toHaveLength(2);
    expect(model.hunks[1]?.lines[0]).toMatchObject({ kind: "del", old: 40, text: "old()" });
  });

  it("pairs removals with additions side by side", () => {
    const model = diffModel("@@ -1,2 +1,3 @@\n-a\n+b\n+c\n d", undefined);
    const rows = splitRows(model.hunks[0]?.lines ?? []);
    expect(rows.map((row) => [row.left?.text, row.right?.text])).toEqual([
      ["a", "b"],
      [undefined, "c"],
      ["d", "d"],
    ]);
  });

  it("skips word emphasis on rewritten lines", () => {
    expect(wordDiff("alpha beta gamma", "one two three")).toBeUndefined();
  });
});

describe("text fitting", () => {
  it("cuts the middle and drops path directories first", () => {
    const spans = [{ t: "Edited " }, { t: "app/server/src/users.ts", s: "path" }];
    const fit = fitSpans(spans, "middle", (cut) => texts(cut).join("").length <= 22);
    expect(texts(fit ?? spans).join("")).toBe("Edited …/src/users.ts");
  });

  it("keeps the end of the text when cutting the start", () => {
    expect(texts(cutSpans([{ t: "abcdef" }], 3, "start")).join("")).toBe("…def");
  });
});
