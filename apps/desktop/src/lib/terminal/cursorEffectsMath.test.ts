import { describe, expect, it } from "vitest";
import {
  classifyMove,
  cometStreak,
  coverRadius,
  cursorShapeRect,
  echoes,
  glideRect,
  moveCells,
  PULSE_MIN_CELLS,
  particleAt,
  REST_MS,
  type Rect,
  spawnParticles,
  warpQuad,
} from "./cursorEffectsMath";

const cell = { w: 8, h: 16 };
const at = (col: number, row: number): Rect => ({ x: col * cell.w, y: row * cell.h, ...cell });

/** A seeded generator, so particle tests are deterministic. */
function mulberry32(seed: number): () => number {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("which moves animate", () => {
  it("never trails typing, trails a rested jump, and pulses only far jumps", () => {
    const typing = moveCells(at(4, 2), at(5, 2), cell.w);
    expect(classifyMove(typing, 500)).toEqual({ trail: false, pulse: false });
    expect(classifyMove(moveCells(at(4, 2), at(4, 3), cell.w), 500)).toEqual({
      trail: true,
      pulse: false,
    });
    const far = moveCells(at(0, 0), at(PULSE_MIN_CELLS, 0), cell.w);
    expect(classifyMove(far, 500)).toEqual({ trail: true, pulse: true });
    expect(classifyMove(PULSE_MIN_CELLS - 0.5, 500).pulse).toBe(false);
  });

  it("stays still while the cursor streams with output", () => {
    expect(classifyMove(40, REST_MS - 1)).toEqual({ trail: false, pulse: false });
  });
});

describe("trail shapes", () => {
  const from = at(2, 2);
  const to = at(30, 2);

  it("warps from the old cursor to the new one, leading corners first", () => {
    const start = warpQuad(from, to, 0);
    expect(start[0]).toEqual({ x: from.x, y: from.y });
    const end = warpQuad(from, to, 1);
    expect(end[2]).toEqual({ x: to.x + to.w, y: to.y + to.h });
    // Moving right: the right corners lead the left ones mid-flight.
    const mid = warpQuad(from, to, 0.2);
    const [topLeft, topRight] = mid;
    expect(topRight && topLeft && topRight.x - topLeft.x).toBeGreaterThan(cell.w * 4);
  });

  it("runs the comet's head ahead of its tail until both land", () => {
    const mid = cometStreak(from, to, 0.2);
    expect(mid.head.x).toBeGreaterThan(mid.tail.x);
    const end = cometStreak(from, to, 1);
    expect(end.tail.x).toBeCloseTo(end.head.x, 5);
  });

  it("leaves echoes that are all gone at the end", () => {
    expect(echoes(from, to, 0.3, 6).length).toBeGreaterThan(0);
    expect(echoes(from, to, 1, 6)).toEqual([]);
  });
});

describe("particles", () => {
  it("spawns more for longer moves, within bounds, deterministically", () => {
    const short = spawnParticles("sparks", at(0, 0), at(3, 0), cell.w, cell.h, mulberry32(1));
    const long = spawnParticles("sparks", at(0, 0), at(60, 0), cell.w, cell.h, mulberry32(1));
    expect(long.length).toBeGreaterThan(short.length);
    expect(
      spawnParticles("blaze", at(0, 0), at(500, 40), cell.w, cell.h, mulberry32(2)).length,
    ).toBe(140);
    expect(spawnParticles("blaze", at(0, 0), at(9, 0), cell.w, cell.h, mulberry32(3))).toEqual(
      spawnParticles("blaze", at(0, 0), at(9, 0), cell.w, cell.h, mulberry32(3)),
    );
  });

  it("embers rise, sparks fall, and both fade out by the end of their life", () => {
    const [ember] = spawnParticles("blaze", at(0, 4), at(10, 4), cell.w, cell.h, mulberry32(4));
    const [spark] = spawnParticles("sparks", at(0, 4), at(10, 4), cell.w, cell.h, mulberry32(4));
    if (!ember || !spark) throw new Error("no particles");
    const emberLate = particleAt("blaze", ember, ember.delay + ember.life * 0.9, cell.h);
    expect(emberLate?.y).toBeLessThan(ember.y);
    expect(particleAt("blaze", ember, ember.delay + ember.life + 0.01, cell.h)).toBeNull();
    expect(particleAt("sparks", spark, spark.delay - 0.01, cell.h)).toBeNull();
    const early = particleAt("sparks", spark, spark.delay + spark.life * 0.1, cell.h);
    const late = particleAt("sparks", spark, spark.delay + spark.life * 0.95, cell.h);
    expect(late && early && late.alpha).toBeLessThan(early?.alpha ?? 0);
  });
});

describe("bell ripple", () => {
  it("reaches the pane's farthest corner from the cursor", () => {
    expect(coverRadius({ x: 0, y: 0 }, 300, 400)).toBe(500);
    expect(coverRadius({ x: 150, y: 200 }, 300, 400)).toBe(250);
  });
});

describe("glideRect", () => {
  const from = at(2, 3);
  const to = at(12, 5);

  it("starts where the cursor was and ends in its new cell", () => {
    expect(glideRect(from, to, 0)).toEqual(from);
    expect(glideRect(from, to, 1)).toEqual(to);
    expect(glideRect(from, to, 1.5)).toEqual(to);
  });

  it("eases out: most of the way is covered early, and it never overshoots", () => {
    const half = glideRect(from, to, 0.5);
    expect(half.x - from.x).toBeGreaterThan((to.x - from.x) * 0.5);
    let last = from.x;
    for (let t = 0.1; t <= 1; t += 0.1) {
      const x = glideRect(from, to, t).x;
      expect(x).toBeGreaterThanOrEqual(last);
      expect(x).toBeLessThanOrEqual(to.x);
      last = x;
    }
  });

  it("morphs the size when the cells differ (a wide character)", () => {
    const wide = { ...to, w: cell.w * 2 };
    expect(glideRect(from, wide, 0.5).w).toBeGreaterThan(cell.w);
    expect(glideRect(from, wide, 0.5).w).toBeLessThan(cell.w * 2);
  });
});

describe("cursorShapeRect", () => {
  const box = at(4, 1);

  it("draws a bar its width on the cell's left, at least a pixel", () => {
    expect(cursorShapeRect("bar", box, 3)).toEqual({ x: box.x, y: box.y, w: 3, h: cell.h });
    expect(cursorShapeRect("bar", box, 0).w).toBe(1);
  });

  it("draws an underline as the cell's bottom pixel row", () => {
    expect(cursorShapeRect("underline", box, 3)).toEqual({
      x: box.x,
      y: box.y + cell.h - 1,
      w: cell.w,
      h: 1,
    });
  });

  it("covers the whole cell for a block or an outline", () => {
    expect(cursorShapeRect("block", box, 3)).toEqual(box);
    expect(cursorShapeRect("outline", box, 3)).toEqual(box);
  });
});
