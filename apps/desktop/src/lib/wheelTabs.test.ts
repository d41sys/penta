import { describe, expect, it } from "vitest";
import {
  feedWheel,
  IDLE_WHEEL_GATE,
  WHEEL_QUIET_MS,
  type WheelGate,
  wheelTravel,
} from "./wheelTabs";

/** Feeds `[travel, at]` events in order; returns the steps they made. */
function run(events: ReadonlyArray<readonly [number, number]>): number[] {
  let gate: WheelGate = IDLE_WHEEL_GATE;
  const steps: number[] = [];
  for (const [travel, at] of events) {
    const out = feedWheel(gate, travel, at);
    gate = out.gate;
    if (out.step !== 0) steps.push(out.step);
  }
  return steps;
}

describe("feedWheel", () => {
  it("moves one tab for a whole trackpad swipe, momentum included", () => {
    const swipe = Array.from({ length: 60 }, (_, i) => [12 - i * 0.18, 1000 + i * 16] as const);
    expect(run(swipe)).toEqual([1]);
  });

  it("moves again after the gesture pauses, and backwards for negative travel", () => {
    expect(
      run([
        [30, 0],
        [-30, WHEEL_QUIET_MS + 50],
        [-30, 2 * WHEEL_QUIET_MS + 100],
      ]),
    ).toEqual([1, -1, -1]);
  });

  it("waits for enough travel before stepping", () => {
    expect(
      run([
        [5, 0],
        [5, 10],
      ]),
    ).toEqual([]);
    expect(
      run([
        [10, 0],
        [10, 10],
        [10, 20],
      ]),
    ).toEqual([1]);
  });

  it("forgets travel from an earlier gesture", () => {
    expect(
      run([
        [20, 0],
        [20, WHEEL_QUIET_MS + 1],
      ]),
    ).toEqual([]);
  });
});

describe("wheelTravel", () => {
  it("reads the dominant axis and scales lines and pages to px", () => {
    expect(wheelTravel(0, 3, 1)).toBe(48);
    expect(wheelTravel(-40, 5, 0)).toBe(-40);
    expect(wheelTravel(0, 1, 2)).toBe(400);
  });
});
