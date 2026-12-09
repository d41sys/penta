import { describe, expect, it } from "vitest";
import { fitStatus, placeAnchored, type StatusItem } from "./chromeMath";

const seg = (side: "l" | "r", priority: number, natural: number, min?: number): StatusItem => ({
  side,
  seg: true,
  priority,
  natural,
  ...(min !== undefined ? { min } : {}),
});

describe("fitStatus", () => {
  it("drops the lowest priority first", () => {
    const items = [seg("l", 3, 50), seg("l", 5, 50), seg("r", 1, 50)];
    expect([...fitStatus(items, 110, 0).dropped]).toEqual([2]);
    expect([...fitStatus(items, 60, 0).dropped].sort()).toEqual([0, 2]);
  });

  it("on a tie drops the segment farthest from its edge, the right side first on an exact tie", () => {
    // Edge order: l0, r1 (rightmost), l1, r0. The later goes first: r0, then l1.
    const items = [seg("l", 1, 50), seg("l", 1, 50), seg("r", 1, 50), seg("r", 1, 50)];
    expect([...fitStatus(items, 150, 0).dropped]).toEqual([2]);
    expect([...fitStatus(items, 100, 0).dropped]).toEqual([2, 1]);
  });

  it("truncates a segment with a minimum instead of dropping it", () => {
    const items = [seg("l", 9, 200, 60), seg("l", 1, 50)];
    const fit = fitStatus(items, 130, 0);
    expect([...fit.dropped]).toEqual([]);
    expect([...fit.shrinks]).toEqual([0]);
  });

  it("keeps the last segment standing and lets it truncate", () => {
    const fit = fitStatus([seg("l", 1, 300), seg("r", 2, 300)], 100, 4);
    expect([...fit.dropped]).toEqual([0]);
    expect([...fit.shrinks]).toEqual([1]);
  });

  it("counts gaps between shown children and between the groups", () => {
    const items = [seg("l", 1, 40), seg("l", 2, 40), seg("r", 3, 40)];
    expect(fitStatus(items, 128, 4).dropped.size).toBe(0);
    expect([...fitStatus(items, 127, 4).dropped]).toEqual([0]);
  });
});

describe("placeAnchored", () => {
  const layer = { width: 800, height: 600 };

  it("goes on the preferred side when it fits", () => {
    const at = placeAnchored(
      layer,
      { left: 100, top: 100, width: 50, height: 20 },
      { width: 300, height: 200 },
      "below",
      4,
      100,
    );
    expect(at).toEqual({ left: 100, top: 124, above: false });
  });

  it("flips when the other side has more room, and caps the height", () => {
    const at = placeAnchored(
      layer,
      { left: 100, top: 500, width: 50, height: 20 },
      { width: 300, height: 700 },
      "below",
      4,
      100,
    );
    expect(at.above).toBe(true);
    expect(at.maxHeight).toBe(488);
    expect(at.top).toBe(8);
  });

  it("stays on its side when that side has at least as much room", () => {
    const at = placeAnchored(
      layer,
      { left: 0, top: 290, width: 10, height: 20 },
      { width: 100, height: 400 },
      "below",
      0,
      0,
    );
    expect(at.above).toBe(false);
    expect(at.maxHeight).toBe(282);
  });

  it("clamps 8px inside the layer horizontally", () => {
    expect(
      placeAnchored(
        layer,
        { left: 780, top: 10, width: 10, height: 10 },
        { width: 300, height: 50 },
        "below",
        4,
        780,
      ).left,
    ).toBe(492);
    expect(
      placeAnchored(
        layer,
        { left: 0, top: 10, width: 10, height: 10 },
        { width: 300, height: 50 },
        "below",
        4,
        -10,
      ).left,
    ).toBe(8);
  });
});
