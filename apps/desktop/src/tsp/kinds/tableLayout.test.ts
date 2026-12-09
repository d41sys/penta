import { describe, expect, it } from "vitest";
import { layoutColumns, truncateMiddle, truncateStart } from "./tableLayout";

const fitsChars = (max: number) => (candidate: string) => [...candidate].length <= max;

describe("layoutColumns", () => {
  it("gives spare width to grow columns by share", () => {
    const widths = layoutColumns(
      [
        { natural: 100, grow: 1, priority: 0 },
        { natural: 50, grow: 0, priority: 0 },
        { natural: 100, grow: 3, priority: 0 },
      ],
      450,
      120,
    );
    expect(widths).toEqual([150, 50, 250]);
  });

  it("hides the lowest priority first, the rightmost on a tie", () => {
    const cols = [
      { natural: 200, grow: 0, priority: 2 },
      { natural: 100, grow: 0, priority: 1 },
      { natural: 100, grow: 0, priority: 1 },
    ];
    expect(layoutColumns(cols, 320, 120)).toEqual([200, 100, null]);
    expect(layoutColumns(cols, 220, 120)).toEqual([200, null, null]);
  });

  it("keeps the last column and shrinks it when nothing fits", () => {
    const widths = layoutColumns([{ natural: 300, grow: 0, priority: 0 }], 200, 120);
    expect(widths).toEqual([200]);
  });

  it("shrinks a grow column toward its cap before hiding anything", () => {
    const widths = layoutColumns(
      [
        { natural: 400, grow: 1, priority: 0 },
        { natural: 100, grow: 0, priority: 0 },
      ],
      300,
      120,
    );
    expect(widths).toEqual([200, 100]);
  });
});

describe("truncation", () => {
  it("keeps the end for start truncation", () => {
    expect(truncateStart("abcdefghij", fitsChars(5))).toBe("…ghij");
    expect(truncateStart("abc", fitsChars(5))).toBe("abc");
  });

  it("drops whole directories from the middle of a path first", () => {
    const out = truncateMiddle("packages/agent/src/modes/view.ts", fitsChars(26));
    expect(out).toBe("packages/…/modes/view.ts");
  });

  it("keeps both ends of plain text", () => {
    const out = truncateMiddle("worker-5c8d7f9b4-m7lzt", fitsChars(11));
    expect(out).toBe("worke…m7lzt");
  });
});
