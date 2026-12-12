import { describe, expect, it } from "vitest";
import {
  compactNumber,
  filterRanges,
  fitColumns,
  flowUp,
  formatElapsed,
  markRuns,
  mountedSpan,
  type PickerEntry,
  spanNeedsLoad,
  windowRows,
} from "./listModel";

const item = (id: string): PickerEntry => ({ kind: "item", item: { id } });
const group = (id: string): PickerEntry => ({ kind: "group", group: { group: id, label: id } });
const ids = (entries: readonly PickerEntry[]) =>
  entries.map((entry) => (entry.kind === "item" ? entry.item.id : `#${entry.group.group}`));

describe("filterRanges", () => {
  it("marks the first contiguous match, ignoring case", () => {
    expect(filterRanges("Session Lifecycle", "LIFE")).toEqual([[8, 12]]);
  });

  it("falls back to a fuzzy subsequence with adjacent hits merged", () => {
    expect(filterRanges("session-lifecycle", "sl")).toEqual([
      [0, 1],
      [8, 9],
    ]);
    expect(filterRanges("abcdef", "bcf")).toEqual([
      [1, 3],
      [5, 6],
    ]);
  });

  it("marks nothing when the query does not match", () => {
    expect(filterRanges("main", "zz")).toEqual([]);
    expect(filterRanges("main", "  ")).toEqual([]);
  });
});

describe("markRuns", () => {
  it("cuts styled spans at the ranges and keeps each span's style", () => {
    const runs = markRuns(
      [
        { t: "blog-", s: "muted" },
        { t: "post", s: "strong" },
      ],
      [[1, 7]],
    );
    expect(runs).toEqual([
      { span: { t: "b", s: "muted" }, mark: false },
      { span: { t: "log-", s: "muted" }, mark: true },
      { span: { t: "po", s: "strong" }, mark: true },
      { span: { t: "st", s: "strong" }, mark: false },
    ]);
  });
});

describe("number facts", () => {
  it("compacts large counts", () => {
    expect(compactNumber(3)).toBe("3");
    expect(compactNumber(1500)).toBe("1.5k");
    expect(compactNumber(272_000)).toBe("272k");
    expect(compactNumber(1_600_000)).toBe("1.6M");
    expect(compactNumber(1_000_000)).toBe("1M");
  });

  it("formats elapsed time by its largest units", () => {
    expect(formatElapsed(12_300)).toBe("12.3s");
    expect(formatElapsed(132_000)).toBe("2m12s");
    expect(formatElapsed(3_900_000)).toBe("1h5m");
    expect(formatElapsed(266_400_000)).toBe("3d2h");
  });
});

describe("flowUp", () => {
  it("reverses groups and their items but keeps each header over its items", () => {
    const entries = [group("a"), item("a1"), item("a2"), group("b"), item("b1")];
    expect(ids(flowUp(entries))).toEqual(["#b", "b1", "#a", "a2", "a1"]);
  });

  it("reverses an ungrouped list", () => {
    expect(ids(flowUp([item("1"), item("2"), item("3")]))).toEqual(["3", "2", "1"]);
  });
});

describe("windowRows", () => {
  const loaded = Array.from({ length: 60 }, (_, index) => item(`s${100 + index}`));
  const rows = windowRows(loaded, 100, 5000, "rows", false);

  it("lays out the whole list at one height with the loaded rows in place", () => {
    expect(rows.count).toBe(5000);
    expect(rows.height).toBe(5000 * 36);
    expect(rows.indexOf("s130")).toBe(130);
    expect(rows.slot(99)).toEqual({ kind: "hole" });
    expect(ids([rows.slot(100) as PickerEntry])).toEqual(["s100"]);
  });

  it("needs a load only when the drawn span leaves the loaded rows", () => {
    const inside = mountedSpan(rows, 110 * 36, 360, 4);
    expect(inside).toEqual({ from: 106, to: 124 });
    expect(spanNeedsLoad(inside.from, inside.to, 100, 60)).toBe(false);
    const below = mountedSpan(rows, 2000 * 36, 360, 4);
    expect(spanNeedsLoad(below.from, below.to, 100, 60)).toBe(true);
  });

  it("caps a window's size", () => {
    expect(windowRows([], 0, 5e9, "rows", false).count).toBe(1_048_576);
  });
});

describe("fitColumns", () => {
  const columns = [
    { format: "num", priority: 50, wants: 0 },
    { format: "text", priority: 10, wants: 200 },
    { format: "price", priority: 80, wants: 0 },
  ] as const;

  it("grows text columns to their widest value when there is room", () => {
    expect(fitColumns(columns, 1000)).toEqual([52, 200, 76]);
  });

  it("narrows text columns before hiding any", () => {
    expect(fitColumns(columns, 260 + 52 + 96 + 76 + 20)).toEqual([52, 116, 76]);
  });

  it("hides the lowest priority columns first", () => {
    expect(fitColumns(columns, 260 + 52 + 76)).toEqual([52, 0, 76]);
    expect(fitColumns(columns, 260 + 76)).toEqual([0, 0, 76]);
  });
});
