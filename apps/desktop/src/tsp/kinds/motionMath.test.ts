import { describe, expect, it } from "vitest";
import {
  blockShares,
  clampParts,
  formatDuration,
  formatRate,
  lineDomain,
  paretoFront,
  shortNumber,
  thinLabels,
  withUnit,
} from "./motionMath";

describe("formatDuration", () => {
  it("shows tenths below a minute, rounded down so it never runs ahead", () => {
    expect(formatDuration(0, "short")).toBe("0.0s");
    expect(formatDuration(12_345, "short")).toBe("12.3s");
    expect(formatDuration(59_999, "short")).toBe("59.9s");
  });

  it("switches to minutes and hours with padded parts", () => {
    expect(formatDuration(60_000, "short")).toBe("1m 00s");
    expect(formatDuration(245_900, "short")).toBe("4m 05s");
    expect(formatDuration(3_723_000, "short")).toBe("1h 02m");
  });

  it("reads as a clock", () => {
    expect(formatDuration(12_900, "clock")).toBe("0:12");
    expect(formatDuration(245_000, "clock")).toBe("4:05");
    expect(formatDuration(3_723_000, "clock")).toBe("1:02:03");
  });

  it("shows negative and non-finite times as zero", () => {
    expect(formatDuration(-5_000, "short")).toBe("0.0s");
    expect(formatDuration(-5_000, "clock")).toBe("0:00");
    expect(formatDuration(Number.NaN, "short")).toBe("0.0s");
  });
});

describe("formatRate", () => {
  it("keeps one decimal below 100 and none from 100 up", () => {
    expect(formatRate(42.26, "tok/s")).toBe("42.3 tok/s");
    expect(formatRate(7)).toBe("7.0");
    expect(formatRate(99.96)).toBe("100");
    expect(formatRate(1234.4)).toBe("1234");
  });
});

describe("chart numbers", () => {
  it("prints three significant digits with k/M/B and a true minus", () => {
    expect(shortNumber(1200)).toBe("1.2k");
    expect(shortNumber(12.34)).toBe("12.3");
    expect(shortNumber(1.23456)).toBe("1.23");
    expect(shortNumber(-2_500_000)).toBe("−2.5M");
    expect(shortNumber(999_999)).toBe("1M");
  });

  it("places units by kind", () => {
    expect(withUnit(51.42, "$")).toBe("$51.4");
    expect(withUnit(64, "%")).toBe("64%");
    expect(withUnit(182, "ms")).toBe("182 ms");
  });

  it("rounds the line domain out to a nice value above the largest value or mark", () => {
    expect(lineDomain([12, 182, 90], undefined, undefined)).toEqual([0, 200]);
    expect(lineDomain([-30, 40], undefined, undefined)).toEqual([-30, 50]);
    expect(lineDomain([5], 0, 10)).toEqual([0, 10]);
  });

  it("thins more than eight labels evenly, keeping both ends", () => {
    expect(thinLabels(5)).toEqual([0, 1, 2, 3, 4]);
    const kept = thinLabels(30);
    expect(kept).toHaveLength(8);
    expect(kept[0]).toBe(0);
    expect(kept[7]).toBe(29);
  });
});

describe("meter parts", () => {
  it("cuts the part that overflows and zeroes later ones", () => {
    expect(clampParts([0.6, 0.6, 0.2])).toEqual([0.6, 0.4, 0]);
  });

  it("gives each part its rounded share so the total matches the rounded sum", () => {
    const shares = blockShares([0.33, 0.33, 0.33], 20);
    expect(shares.reduce((a, b) => a + b, 0)).toBe(Math.round(0.99 * 20));
    expect(shares).toEqual([7, 6, 7]);
  });
});

describe("paretoFront", () => {
  const points = [
    { x: 30, y: 72 },
    { x: 0.4, y: 48 },
    { x: 0.6, y: 55 },
    { x: 1.2, y: 50 },
    { x: 0.6, y: 55 },
  ];

  it("keeps points no other beats toward the corner, equal points included, in x order", () => {
    expect(paretoFront(points, "up-left")).toEqual([1, 2, 4, 0]);
  });

  it("flips with the corner", () => {
    expect(paretoFront(points, "down-right")).toEqual([1, 3, 0]);
    expect(paretoFront(points, "up-right")).toEqual([0]);
  });
});
