import { describe, expect, it } from "vitest";
import { FOLD_EDGE_LINES, planFold, retentionCap, rewrapRows, type WrapRow } from "./foldPlan";

describe("planFold", () => {
  const range = { start: 100, end: 5100, limit: 10_000, foldLines: 200, scrollback: 10_000 };

  it("leaves output of at most foldLines rows, and everything when foldLines is 0", () => {
    expect(planFold({ ...range, end: 300 })).toBeNull();
    expect(planFold({ ...range, foldLines: 0 })).toBeNull();
  });

  it("shows the first and last rows and keeps up to the retention cap", () => {
    // 5000 rows; the cap is max(200, 10000 / 8) = 1250 rows, 10 of them shown.
    const plan = planFold(range);
    expect(plan).toEqual({
      hideStart: 100 + FOLD_EDGE_LINES,
      hideEnd: 5100 - FOLD_EDGE_LINES,
      keepBefore: 620,
      keepAfter: 620,
      dropped: 4990 - 1240,
    });
  });

  it("keeps every hidden row while the output fits the cap", () => {
    const plan = planFold({ ...range, end: 1100 });
    expect(plan).toMatchObject({ keepBefore: 990, keepAfter: 0, dropped: 0 });
  });

  it("keeps foldLines rows when that is more than an eighth of the scrollback", () => {
    expect(retentionCap(5000, 10_000)).toBe(5000);
    expect(retentionCap(50, 1000)).toBe(125);
    // Never more than the scrollback holds.
    expect(retentionCap(100_000, 10_000)).toBe(10_000);
  });

  it("never hides rows still on the screen; they join the tail", () => {
    const plan = planFold({ ...range, limit: 5000 });
    expect(plan).toMatchObject({ hideStart: 105, hideEnd: 5000 });
  });

  it("does not fold when a single row would hide", () => {
    expect(planFold({ ...range, limit: 106 })).toBeNull();
  });

  it("shows fewer edge rows for a tiny foldLines", () => {
    expect(
      planFold({ start: 0, end: 10, limit: 100, foldLines: 3, scrollback: 1000 }),
    ).toMatchObject({ hideStart: 1, hideEnd: 9 });
  });
});

/** A row of single characters; `*` is a wide character's second cell. */
class FakeRow implements WrapRow {
  cells: string[];
  constructor(
    text: string,
    public isWrapped = false,
  ) {
    this.cells = [...text];
  }
  get length() {
    return this.cells.length;
  }
  getTrimmedLength() {
    let n = this.cells.length;
    while (n > 0 && this.cells[n - 1] === " ") {
      n--;
    }
    return n;
  }
  getWidth(col: number) {
    return this.cells[col] === "*" ? 0 : this.cells[col + 1] === "*" ? 2 : 1;
  }
  hasContent(col: number) {
    return this.cells[col] !== " ";
  }
  copyCellsFrom(src: FakeRow, srcCol: number, destCol: number, length: number) {
    for (let i = 0; i < length; i++) {
      this.cells[destCol + i] = src.cells[srcCol + i] ?? " ";
    }
  }
}

const show = (rows: FakeRow[]) =>
  rows.map((row) => `${row.isWrapped ? "+" : "|"}${row.cells.join("")}`);

describe("rewrapRows", () => {
  const blank = (cols: number) => () => new FakeRow(" ".repeat(cols));

  it("returns rows already at the width unchanged", () => {
    const rows = [new FakeRow("abcd"), new FakeRow("ef  ")];
    expect(rewrapRows(rows, 4, blank(4))).toEqual(rows);
  });

  it("re-wraps a wrapped line to a narrower and a wider width", () => {
    const rows = [new FakeRow("abcdef"), new FakeRow("gh    ", true), new FakeRow("x     ")];
    expect(show(rewrapRows(rows, 4, blank(4)))).toEqual(["|abcd", "+efgh", "|x   "]);
    expect(show(rewrapRows(rows, 10, blank(10)))).toEqual(["|abcdefgh  ", "|x         "]);
  });

  it("moves a wide character to the next row instead of splitting it", () => {
    const rows = [new FakeRow("abW*cd")];
    expect(show(rewrapRows(rows, 3, blank(3)))).toEqual(["|ab ", "+W*c", "+d  "]);
  });

  it("drops the empty cell a wide character left at a row's end", () => {
    const rows = [new FakeRow("abc "), new FakeRow("W*d ", true)];
    expect(show(rewrapRows(rows, 8, blank(8)))).toEqual(["|abcW*d  "]);
  });

  it("keeps blank lines", () => {
    const rows = [new FakeRow("ab  "), new FakeRow("    "), new FakeRow("cd  ")];
    expect(show(rewrapRows(rows, 3, blank(3)))).toEqual(["|ab ", "|   ", "|cd "]);
  });
});
