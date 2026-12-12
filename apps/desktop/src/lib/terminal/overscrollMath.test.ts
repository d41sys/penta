import { describe, expect, it } from "vitest";
import {
  overscrollEdge,
  rubberBand,
  rubberBandDistance,
  SPRING_REST_PX,
  springBack,
} from "./overscrollMath";

describe("overscrollEdge", () => {
  it("is the top while scrolling up with the first row shown", () => {
    expect(overscrollEdge(0, 40, -3)).toBe(-1);
  });

  it("is the bottom while scrolling down with the screen shown", () => {
    expect(overscrollEdge(40, 40, 3)).toBe(1);
  });

  it("is neither while the viewport still has rows to scroll that way", () => {
    expect(overscrollEdge(10, 40, -3)).toBe(0);
    expect(overscrollEdge(10, 40, 3)).toBe(0);
    expect(overscrollEdge(0, 40, 3)).toBe(0);
    expect(overscrollEdge(40, 40, -3)).toBe(0);
    expect(overscrollEdge(0, 0, 0)).toBe(0);
  });

  it("is both ends without scrollback", () => {
    expect(overscrollEdge(0, 0, -1)).toBe(-1);
    expect(overscrollEdge(0, 0, 1)).toBe(1);
  });
});

describe("rubberBand", () => {
  const limit = 60;

  it("follows each pixel less than the last and never reaches the limit", () => {
    let last = 0;
    let step = Number.POSITIVE_INFINITY;
    for (let d = 20; d <= 2000; d += 20) {
      const shift = rubberBand(d, limit);
      expect(shift).toBeGreaterThan(last);
      expect(shift - last).toBeLessThan(step);
      expect(shift).toBeLessThan(limit);
      step = shift - last;
      last = shift;
    }
  });

  it("keeps the sign of the push and stays put without one", () => {
    expect(rubberBand(-100, limit)).toBeCloseTo(-rubberBand(100, limit));
    expect(rubberBand(0, limit)).toBe(0);
    expect(rubberBand(100, 0)).toBe(0);
  });

  it("is undone by rubberBandDistance, so a push mid-spring continues from the shift", () => {
    for (const d of [-500, -30, 1, 45, 300]) {
      expect(rubberBandDistance(rubberBand(d, limit), limit)).toBeCloseTo(d, 6);
    }
    expect(rubberBandDistance(0, limit)).toBe(0);
  });
});

describe("springBack", () => {
  it("starts at the shift and eases back towards rest without crossing it", () => {
    expect(springBack(40, 0)).toBe(40);
    let last = 40;
    for (let ms = 16; ms <= 600; ms += 16) {
      const at = springBack(40, ms);
      expect(at).toBeLessThan(last);
      expect(at).toBeGreaterThan(0);
      last = at;
    }
    expect(springBack(-40, 100)).toBeCloseTo(-springBack(40, 100));
  });

  it("settles within half a second", () => {
    expect(Math.abs(springBack(60, 500))).toBeLessThan(SPRING_REST_PX);
  });
});
